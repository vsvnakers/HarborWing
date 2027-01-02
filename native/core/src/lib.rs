//! HarborWing embedded networking engine. The desktop executable owns its stdio transport.
mod engine;
mod ffi;
pub use engine::{Core, PacketPort};
mod datagram;
mod dialer;
mod dns;
mod geo;
mod geo_dat;
mod grpc;
mod hysteria2;
mod process;
mod protocol;
mod reality;
mod route;
mod sniff;
mod tun;
mod tunnel;
mod upstream;
mod ws;
use protocol::Mode;
use route::{Config, Exit};
use serde_json::{json, Value};
use std::{
    collections::{HashMap, VecDeque},
    io,
    net::IpAddr,
    pin::Pin,
    sync::{
        atomic::{AtomicU64, Ordering::Relaxed},
        Arc, Mutex,
    },
    task::{Context, Poll},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::{
    io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader, ReadBuf},
    net::{TcpListener, TcpStream},
    time::timeout,
};

const MAX_ACTIVE_CONNS: usize = 2048;
const MAX_INCIDENTS: usize = 48;
const LOW_MEMORY: bool = cfg!(any(target_os = "ios", feature = "low-memory"));
const RELAY_BLOCK: usize = 64 * 1024;

fn bad() -> io::Error {
    io::ErrorKind::InvalidData.into()
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct Endpoint {
    host: String,
    port: u16,
}

impl Endpoint {
    fn new(raw: &str, port: u16) -> io::Result<Self> {
        let name = raw
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(raw);
        let host = name.strip_suffix('.').unwrap_or(name).to_ascii_lowercase();
        if port == 0 || host.is_empty() || host.len() > 253 {
            return Err(bad());
        }
        if let Ok(ip) = host.parse::<std::net::IpAddr>() {
            return Ok(Self {
                host: ip.to_string(),
                port,
            });
        }
        if host
            .split('.')
            .all(|s| s.parse::<u64>().is_ok() || s.starts_with("0x"))
            || host.split('.').any(|s| {
                s.is_empty()
                    || s.len() > 63
                    || s.starts_with('-')
                    || s.ends_with('-')
                    || !s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            })
        {
            return Err(bad());
        }
        Ok(Self { host, port })
    }

    fn authority(&self) -> String {
        if self.host.contains(':') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }
}

#[derive(Default)]
struct Traffic {
    up: AtomicU64,
    down: AtomicU64,
}

#[derive(Clone)]
pub(crate) struct ConnMeta {
    pub host: String,
    pub dst_port: u16,
    pub src_ip: String,
    pub src_port: u16,
    pub network: &'static str,
    pub rule: &'static str,
    // Capture the decision before dialing. The active chain can later change.
    pub requested: Exit,
    pub rule_index: usize,
    pub chain: String,
    pub process: process::Owner,
}

struct IncidentKey {
    truncated: bool,
    host: String,
    port: u16,
    rule: &'static str,
    exit: String,
    stage: &'static str,
    reason: &'static str,
    recovered: bool,
    recovered_by: Option<String>,
}

#[derive(Clone)]
struct Incident {
    key: Arc<IncidentKey>,
    ts: u64,
    elapsed_ms: u64,
}

struct IncidentGroup {
    last: Incident,
    started: Instant,
    first_ts: u64,
    count: u64,
}

#[derive(Default)]
struct IncidentLog {
    recent: VecDeque<Incident>,
    groups: VecDeque<IncidentGroup>,
}

impl Incident {
    fn json(&self) -> Value {
        let k = &self.key;
        json!({
            "ts": self.ts, "host": k.host, "port": k.port, "rule": k.rule,
            "exit": k.exit, "stage": k.stage, "reason": k.reason,
            "recovered": k.recovered, "recoveredBy": k.recovered_by,
            "elapsedMs": self.elapsed_ms,
        })
    }
}

fn classify_io_err(error: &io::Error) -> &'static str {
    use io::ErrorKind::*;
    match error.kind() {
        TimedOut => "timeout",
        ConnectionRefused => "refused",
        NetworkUnreachable | HostUnreachable | AddrNotAvailable => "unreachable",
        ConnectionReset | BrokenPipe | UnexpectedEof | ConnectionAborted => "reset",
        NotFound => "resolution",
        PermissionDenied => "denied",
        InvalidData | InvalidInput => "protocol",
        _ => "other",
    }
}

// Only completed segments are stored in the ledger. A re-dial starts a new
// segment without resetting the connection's public cumulative counters.
struct Flow {
    meta: Arc<ConnMeta>,
    traffic: Arc<Traffic>,
    base: (u64, u64),
    reported: (u64, u64),
}

type ExitTotals = HashMap<String, [u64; 2]>;

// A single desktop sampler drains these deltas. Cumulative exit totals remain
// authoritative if a poll is lost or a burst exceeds the destination budget.
type Destinations = HashMap<(String, String, Option<String>), [u64; 2]>;
const MAX_DESTINATIONS: usize = if LOW_MEMORY { 256 } else { 2048 };

impl Flow {
    fn report(&mut self, pending: &mut Destinations, now: (u64, u64)) {
        let (up, down) = std::mem::replace(&mut self.reported, now);
        if now == (up, down) || self.meta.host.len() > 253 {
            return;
        }
        let key = (self.meta.chain.clone(), self.meta.host.clone(), self.meta.process.name().cloned());
        if pending.len() >= MAX_DESTINATIONS && !pending.contains_key(&key) {
            return;
        }
        let sum = pending.entry(key).or_default();
        sum[0] += now.0 - up;
        sum[1] += now.1 - down;
    }

    fn account(&self, totals: &mut ExitTotals) -> (u64, u64) {
        let up = self.traffic.up.load(Relaxed);
        let down = self.traffic.down.load(Relaxed);
        let sum = match totals.get_mut(&self.meta.chain) {
            Some(sum) => sum,
            None => totals.entry(self.meta.chain.clone()).or_default(),
        };
        sum[0] += up - self.base.0;
        sum[1] += down - self.base.1;
        (up, down)
    }
}

// Both directions together stay within 46 MiB at MAX_ACTIVE_CONNS.
// Low-memory targets keep a uniform 8 KiB per direction.
const LARGE_RELAYS: usize = if LOW_MEMORY { 0 } else { 64 };
const MEDIUM_RELAYS: usize = if LOW_MEMORY { 0 } else { 960 };
const SMALL_BLOCK: usize = if LOW_MEMORY { 8192 } else { 4096 };
const MEDIUM_BLOCK: usize = 16 * 1024;

fn relay_sizes(direct: bool, block: usize) -> (usize, usize) {
    // Raw TCP can use the whole block. Keep encoded writes aligned to
    // 0x3fff-byte AEAD chunks, also below the 0xffff SS-2022 limit.
    let up = if direct || block < MEDIUM_BLOCK { block } else { block / MEDIUM_BLOCK * 0x3fff };
    (up, block)
}

const ACTIVE_SHARDS: usize = 16;
type FlowTable = HashMap<u64, Flow>;
type ClosedFlow = (u64, String, String, u64, u64);

struct Stats {
    total: Traffic,
    seq: AtomicU64,
    total_conns: AtomicU64,
    peak_active: AtomicU64,
    rejected: AtomicU64,
    failed_dials: AtomicU64,
    dial_errors: Mutex<HashMap<&'static str, u64>>,
    udp_drops: AtomicU64,
    started: Instant,
    active: [Mutex<FlowTable>; ACTIVE_SHARDS],
    active_count: AtomicU64,
    settled: Mutex<ExitTotals>,
    pending: Mutex<Destinations>,
    large_relays: tokio::sync::Semaphore,
    medium_relays: tokio::sync::Semaphore,
    closed: Mutex<Vec<ClosedFlow>>,
    incidents: Mutex<IncidentLog>,
}

impl Default for Stats {
    fn default() -> Self {
        Self {
            total: Traffic::default(),
            seq: AtomicU64::new(0),
            total_conns: AtomicU64::new(0),
            peak_active: AtomicU64::new(0),
            rejected: AtomicU64::new(0),
            failed_dials: AtomicU64::new(0),
            dial_errors: Mutex::default(),
            udp_drops: AtomicU64::new(0),
            started: Instant::now(),
            active: Default::default(),
            active_count: AtomicU64::new(0),
            settled: Mutex::default(),
            pending: Mutex::default(),
            large_relays: tokio::sync::Semaphore::new(LARGE_RELAYS),
            medium_relays: tokio::sync::Semaphore::new(MEDIUM_RELAYS),
            closed: Mutex::new(Vec::new()),
            incidents: Mutex::default(),
        }
    }
}

impl Stats {
    #[allow(clippy::too_many_arguments)]
    fn record_incident(
        &self,
        host: &str,
        port: u16,
        rule: &'static str,
        exit: String,
        stage: &'static str,
        reason: &'static str,
        recovered: bool,
        recovered_by: Option<String>,
        elapsed_ms: u64,
    ) {
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let mut log = self.incidents.lock().unwrap();
        let now = Instant::now();
        // Keep distinct outcomes and routes separate. Never merge two names
        // just because their display prefixes happen to be identical.
        let matched = log.groups.iter().rposition(|g| {
            let k = &g.last.key;
            !k.truncated && k.port == port && k.host == host && k.exit == exit && k.rule == rule
                && k.stage == stage && k.reason == reason && k.recovered == recovered
                && k.recovered_by == recovered_by
                && now.duration_since(g.started) < Duration::from_secs(30)
        });
        let group = if let Some(i) = matched {
            let mut g = log.groups.remove(i).unwrap();
            g.last.ts = ts;
            g.last.elapsed_ms = elapsed_ms;
            g.count = g.count.saturating_add(1);
            g
        } else {
            if log.groups.len() == MAX_INCIDENTS {
                log.groups.pop_front();
            }
            let label: String = host.chars().take(120).collect();
            let key = Arc::new(IncidentKey {
                truncated: label.len() != host.len(),
                host: label,
                port, rule, exit, stage, reason, recovered, recovered_by,
            });
            IncidentGroup {
                last: Incident { key, ts, elapsed_ms },
                started: now,
                first_ts: ts,
                count: 1,
            }
        };
        if log.recent.len() == MAX_INCIDENTS {
            log.recent.pop_front();
        }
        log.recent.push_back(group.last.clone());
        log.groups.push_back(group);
    }

    fn incidents_json(&self) -> Value {
        // Keep allocation and serialization of the JSON object off the writer lock.
        let rows: Vec<_> = self.incidents.lock().unwrap().recent.iter().rev().cloned().collect();
        let values = rows.iter().map(Incident::json).collect();
        Value::Object([("incidents".into(), Value::Array(values))].into_iter().collect())
    }

    fn grouped_incidents_json(&self) -> Value {
        let groups: Vec<_> = self.incidents.lock().unwrap().groups.iter().rev()
            .map(|g| (g.last.clone(), g.first_ts, g.count)).collect();
        let values = groups.into_iter().map(|(last, first, count)| {
            let mut row = last.json();
            row["firstTs"] = first.into();
            row["count"] = count.into();
            row
        }).collect();
        Value::Object([("incidents".into(), Value::Array(values))].into_iter().collect())
    }

    // Count final failures once across HTTP, SOCKS and TUN. Never retain
    // destination names, server credentials or OS error messages.
    async fn dial_datagram(
        &self,
        c: &Config,
        d: &Endpoint,
        exit: Exit,
        rule: &'static str,
    ) -> io::Result<(tunnel::Datagram, Exit, upstream::DialPlan)> {
        let start = Instant::now();
        let result = self.dial(6, tunnel::udp(c, d, exit)).await;
        if let (Err(err), Exit::Pinned(idx)) = (&result, exit) {
            self.record_incident(
                &d.host,
                d.port,
                rule,
                format!("N{idx}"),
                "dial",
                classify_io_err(err),
                false,
                None,
                start.elapsed().as_millis() as u64,
            );
        }
        result
    }

    async fn dial<T>(
        &self,
        seconds: u64,
        job: impl std::future::Future<Output = io::Result<T>>,
    ) -> io::Result<T> {
        let result = timeout(Duration::from_secs(seconds), job)
            .await
            .unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into()));
        if let Err(error) = &result {
            let reason = classify_io_err(error);
            *self.dial_errors.lock().unwrap().entry(reason).or_default() += 1;
            self.failed_dials.fetch_add(1, Relaxed);
        }
        result
    }

    fn shard(&self, id: u64) -> std::sync::MutexGuard<'_, FlowTable> {
        self.active[id as usize % ACTIVE_SHARDS].lock().unwrap()
    }

    // Snapshot all shards in index order before reading settled counters.
    // A concurrent close must appear exactly once, either live or settled.
    fn all_flows(&self) -> [std::sync::MutexGuard<'_, FlowTable>; ACTIVE_SHARDS] {
        self.active.each_ref().map(|table| table.lock().unwrap())
    }

    fn insert(&self, id: u64, meta: ConnMeta, traffic: Arc<Traffic>) -> bool {
        let meta = Arc::new(meta);
        let mut active = self.shard(id);
        let Ok(previous) = self.active_count.fetch_update(Relaxed, Relaxed, |n| {
            (n < MAX_ACTIVE_CONNS as u64).then_some(n + 1)
        }) else {
            return false;
        };
        active.insert(id, Flow { meta, traffic, base: (0, 0), reported: (0, 0) });
        let len = previous + 1;
        drop(active);
        self.total_conns.fetch_add(1, Relaxed);
        self.peak_active.fetch_max(len, Relaxed);
        true
    }

    fn update_chain(&self, id: u64, chain: String) {
        if let Some(flow) = self.shard(id).get_mut(&id) {
            if flow.meta.chain != chain {
                flow.base = flow.account(&mut self.settled.lock().unwrap());
                flow.report(&mut self.pending.lock().unwrap(), flow.base);
                Arc::make_mut(&mut flow.meta).chain = chain;
            }
        }
    }

    fn remove(&self, id: u64) {
        let mut active = self.shard(id);
        if let Some(mut flow) = active.remove(&id) {
            self.active_count.fetch_sub(1, Relaxed);
            let (up, down) = flow.account(&mut self.settled.lock().unwrap());
            flow.report(&mut self.pending.lock().unwrap(), (up, down));
            drop(active);
            if up > 0 || down > 0 {
                let mut closed = self.closed.lock().unwrap();
                if closed.len() < 512 {
                    let meta = Arc::unwrap_or_clone(flow.meta);
                    closed.push((id, meta.host, meta.chain, up, down));
                }
            }
        }
    }

    fn usage(&self) -> ExitTotals {
        let active = self.all_flows();
        let mut totals = self.settled.lock().unwrap().clone();
        for flow in active.iter().flat_map(|table| table.values()) {
            flow.account(&mut totals);
        }
        totals
    }

    fn snapshot(&self, details: bool) -> Value {
        self.collect(details, false)
    }

    // Both views advance the same byte cursors. A switch never replays old traffic.
    fn collect(&self, details: bool, compact: bool) -> Value {
        let mut closed = std::mem::take(&mut *self.closed.lock().unwrap());
        if compact {
            closed.clear();
        }
        let closed_rows: Vec<_> = closed.into_iter()
            .map(|(id, host, chain, up, down)| {
                json!({
                    "id": id.to_string(),
                    "host": host,
                    "chains": [chain],
                    "upload": up,
                    "download": down,
                })
            })
            .collect();
        // Drop the registry lock before serializing thousands of rows.
        let mut active = self.all_flows();
        let mut totals = self.settled.lock().unwrap().clone();
        let mut pending = Destinations::default();
        if details {
            pending = std::mem::take(&mut *self.pending.lock().unwrap());
        }
        let mut sample = Vec::with_capacity(active.iter().map(|table| table.len()).sum());
        for (&id, flow) in active.iter_mut().flat_map(|table| table.iter_mut()) {
            let (up, down) = flow.account(&mut totals);
            if details {
                flow.report(&mut pending, (up, down));
            }
            sample.push((id, flow.meta.clone(), up, down));
        }
        drop(active);
        let destinations: Vec<_> = pending.into_iter()
            .map(|((chain, host, process), [up, down])| (chain, host, process, up, down))
            .collect();
        if compact {
            let mut counts = HashMap::new();
            for (_, m, _, _) in &sample {
                *counts.entry((&m.host, &m.chain)).or_insert(0usize) += 1;
            }
            let groups: Vec<_> = counts.into_iter()
                .map(|((host, chain), n)| (host, chain, n))
                .collect();
            return json!({
                "uploadTotal": self.total.up.load(Relaxed),
                "downloadTotal": self.total.down.load(Relaxed),
                "activeCount": sample.len(),
                "activeDestinations": groups,
                "exitTotals": totals,
                "destinationDeltas": destinations,
            });
        }
        let rows: Vec<_> = sample.into_iter().map(|(id, m, up, down)| {
                json!({
                    "id": id.to_string(),
                    "metadata": {
                        "host": m.host,
                        "destinationPort": m.dst_port,
                        "sourceIP": m.src_ip,
                        "sourcePort": m.src_port,
                        "network": m.network,
                        "process": m.process.name().map_or("", String::as_str),
                    },
                    "rule": m.rule,
                    "ruleIndex": if m.rule == "SYSTEM-DNS" { None } else { m.rule_index.checked_add(1) },
                    "policy": m.requested.policy(),
                    "requested": m.requested.chain(),
                    "chains": [m.chain],
                    "upload": up,
                    "download": down,
                })
            })
            .collect();
        json!({
            "uploadTotal": self.total.up.load(Relaxed),
            "downloadTotal": self.total.down.load(Relaxed),
            "connections": rows,
            "exitTotals": totals,
            "destinationDeltas": destinations,
            "closed": closed_rows,
        })
    }

    fn metrics(&self, c: &Config) -> Value {
        let active = self.all_flows();
        let (mut tcp_active, mut udp_active) = (0usize, 0usize);
        for flow in active.iter().flat_map(|table| table.values()) {
            match flow.meta.network {
                "tcp" => tcp_active += 1,
                "udp" => udp_active += 1,
                _ => {}
            }
        }
        drop(active);
        json!({
            "uptimeSec": self.started.elapsed().as_secs(),
            "activeTcp": tcp_active,
            "activeUdp": udp_active,
            "peakActive": self.peak_active.load(Relaxed),
            "totalConnections": self.total_conns.load(Relaxed),
            "rejected": self.rejected.load(Relaxed),
            "failedDials": self.failed_dials.load(Relaxed),
            "dialErrors": self.dial_errors.lock().unwrap().clone(),
            "grpcDials": c.grpc.dials.load(Relaxed),
            "grpcReused": c.grpc.reused.load(Relaxed),
            "circuitsOpened": c.failover.opened.load(Relaxed),
            "circuitsPending": c.failover.open_count(),
            "coalescedFailures": c.failover.coalesced.load(Relaxed),
            "suppressedTargetRetries": c.failover.suppressed_retries.load(Relaxed),
            "fallbackAttempts": c.failover.attempts.load(Relaxed),
            "fallbackRecovered": c.failover.recovered.load(Relaxed),
            "udpDrops": self.udp_drops.load(Relaxed),
            "largeRelays": LARGE_RELAYS - self.large_relays.available_permits(),
            "mediumRelays": MEDIUM_RELAYS - self.medium_relays.available_permits(),
            "addressRecovered": dialer::RECOVERED.load(Relaxed),
            "addressRefresh": dialer::REFRESHED.load(Relaxed),
            "addressV4": dialer::V4_WINS.load(Relaxed),
            "addressV6": dialer::V6_WINS.load(Relaxed),
            "uploadTotal": self.total.up.load(Relaxed),
            "downloadTotal": self.total.down.load(Relaxed),
            "dns": c.dns.metrics(),
            "tun": {
                "enabled": c.tun.enable,
                "device": c.tun.device,
                "outboundIf": c.outbound_if.load(Relaxed),
            },
        })
    }
}

struct Meter {
    first_read: Option<(Arc<route::FailoverMemory>, String, route::Attempt)>,
    pipe: Box<dyn upstream::Stream>,
    stats: Arc<Stats>,
    id: u64,
    t: Arc<Traffic>,
}

impl Meter {
    // Half-open connections should become healthy on first downstream data,
    // not when a long-running stream finally closes.
    fn monitor(&mut self, plan: &mut upstream::DialPlan, c: &Config, d: &Endpoint) {
        self.first_read = plan
            .current
            .take()
            .map(|a| (c.failover.clone(), d.host.clone(), a));
    }
}

impl Drop for Meter {
    fn drop(&mut self) {
        self.stats.remove(self.id);
    }
}

impl AsyncRead for Meter {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let result = Pin::new(&mut self.pipe).poll_read(cx, buf);
        let n = (buf.filled().len() - before) as u64;
        if n > 0 {
            if let Some((health, host, attempt)) = self.first_read.take() {
                health.success(&host, &attempt);
            }
            self.stats.total.down.fetch_add(n, Relaxed);
            self.t.down.fetch_add(n, Relaxed);
        } else if result.is_ready() && buf.remaining() != 0 {
            if let Some((health, host, attempt)) = self.first_read.take() {
                health.cool(&host, attempt.index, attempt.network);
            }
        }
        result
    }
}

impl AsyncWrite for Meter {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut self.pipe).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = result {
            if n > 0 {
                self.stats.total.up.fetch_add(n as u64, Relaxed);
                self.t.up.fetch_add(n as u64, Relaxed);
            }
        }
        result
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.pipe).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.pipe).poll_shutdown(cx)
    }
}

impl Stats {
    fn relay_block(&self) -> (usize, Option<tokio::sync::SemaphorePermit<'_>>) {
        if LOW_MEMORY {
            return (SMALL_BLOCK, None);
        }
        if let Ok(slot) = self.large_relays.try_acquire() {
            return (RELAY_BLOCK, Some(slot));
        }
        if let Ok(slot) = self.medium_relays.try_acquire() {
            return (MEDIUM_BLOCK, Some(slot));
        }
        (SMALL_BLOCK, None)
    }
}

// Short exchanges borrow the first-flight scratch space. Only a partially
// written block must stay with its task while the opposite direction runs.
enum RelayStart {
    Reading,
    Writing(Flight, usize),
    Flushing(usize),
    Closing,
    Closed,
}

impl RelayStart {
    fn step<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
        &mut self,
        cx: &mut Context<'_>,
        reader: &mut R,
        writer: &mut W,
        limit: usize,
    ) -> Poll<io::Result<usize>> {
        if matches!(self, Self::Reading) {
            let mut data = Flight(SCRATCH.take());
            data.0.reserve_exact(FLIGHT_WINDOW);
            let mut buf = bytes::BufMut::limit(&mut data.0, limit.min(FLIGHT_WINDOW));
            let n = std::task::ready!(tokio_util::io::poll_read_buf(Pin::new(reader), cx, &mut buf))?;
            *self = if n == 0 { Self::Closing } else { Self::Writing(data, 0) };
        }
        if let Self::Writing(data, pos) = self {
            let n = std::task::ready!(Pin::new(&mut *writer).poll_write(cx, &data.0[*pos..]))?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            *pos += n;
            if *pos < data.0.len() {
                return Poll::Ready(Ok(0));
            }
            *self = Self::Flushing(*pos);
        }
        if let Self::Flushing(len) = *self {
            std::task::ready!(Pin::new(writer).poll_flush(cx))?;
            *self = Self::Reading;
            return Poll::Ready(Ok(len));
        }
        if let Self::Closing = self {
            std::task::ready!(Pin::new(writer).poll_shutdown(cx))?;
            *self = Self::Closed;
            return Poll::Ready(Ok(0));
        }
        Poll::Pending
    }

    fn drained(&self) -> bool {
        matches!(self, Self::Reading | Self::Closed)
    }
}

async fn relay_stream<C: AsyncRead + AsyncWrite + Unpin>(
    client: &mut C,
    remote: &mut Meter,
    direct: bool,
) -> io::Result<()> {
    // Never queue an established connection behind a bulk transfer.
    let stats = remote.stats.clone();
    let (block, _permit) = stats.relay_block();
    let (size, down) = relay_sizes(direct, block);
    if !LOW_MEMORY && !direct && block >= MEDIUM_BLOCK {
        let (mut up, mut back) = (RelayStart::Reading, RelayStart::Reading);
        let mut budget = SMALL_BLOCK;
        std::future::poll_fn(|cx| {
            // Bound work per poll and drain both directions before switching.
            for _ in 0..8 {
                let a = up.step(cx, client, remote, size)?;
                let b = back.step(cx, remote, client, down)?;
                if a.is_pending() && b.is_pending() {
                    return Poll::Pending;
                }
                for n in [a, b] {
                    if let Poll::Ready(n) = n {
                        budget = budget.saturating_sub(n);
                    }
                }
                if (budget == 0 && up.drained() && back.drained())
                    || matches!((&up, &back), (RelayStart::Closed, RelayStart::Closed))
                {
                    return Poll::Ready(Ok::<_, io::Error>(()));
                }
            }
            cx.waker().wake_by_ref();
            Poll::Pending
        }).await?;
        match (up, back) {
            (RelayStart::Closed, RelayStart::Closed) => return Ok(()),
            (RelayStart::Closed, _) => {
                tokio::io::copy_buf(&mut BufReader::with_capacity(down, remote), client).await?;
                return client.shutdown().await;
            }
            (_, RelayStart::Closed) => {
                tokio::io::copy_buf(&mut BufReader::with_capacity(size, client), remote).await?;
                return remote.shutdown().await;
            }
            _ => {}
        }
    }
    tokio::io::copy_bidirectional_with_sizes(client, remote, size, down).await?;
    Ok(())
}

fn tls_client_hello_expected_len(buf: &[u8]) -> Option<usize> {
    if buf.len() < 5 || buf[0] != 0x16 || buf[1] != 0x03 || buf[2] > 0x04 {
        return None;
    }
    if buf.len() >= 6 && buf[5] != 0x01 {
        return None;
    }
    let rec_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
    let total = 5 + rec_len;
    if rec_len >= 4 && total <= 16 * 1024 {
        Some(total)
    } else {
        None
    }
}

fn is_replayable_first_flight(buf: &[u8]) -> bool {
    // A tunnel read can include pipelined requests or a body, even if
    // the first method looks safe. Only one complete TLS handshake is eligible.
    let Some(expected) = tls_client_hello_expected_len(buf) else {
        return false;
    };
    buf.len() == expected
        && buf.len() >= 9
        && buf[5] == 1
        && u32::from_be_bytes([0, buf[6], buf[7], buf[8]]) as usize == expected - 9
}

pub(crate) fn is_public_domain_host(host: &str) -> bool {
    host.contains('.')
        && host.parse::<IpAddr>().is_err()
        && !host.ends_with(".local")
        && !host.ends_with(".lan")
        && !host.ends_with(".internal")
        && !host.ends_with(".arpa")
}

// Keep the full read window: shrinking it could split a pipelined payload
// exactly after ClientHello and incorrectly make that read replayable.
// A pending read returns the scratch space before yielding to another task.
const FLIGHT_WINDOW: usize = 16 * 1024;
thread_local! {
    static SCRATCH: std::cell::Cell<Vec<u8>> = const { std::cell::Cell::new(Vec::new()) };
}

struct Flight(Vec<u8>);

impl Drop for Flight {
    fn drop(&mut self) {
        if self.0.capacity() == FLIGHT_WINDOW {
            self.0.clear();
            let _ = SCRATCH.try_with(|slot| slot.set(std::mem::take(&mut self.0)));
        }
    }
}

async fn read_flight<R: AsyncRead + Unpin>(reader: &mut R) -> io::Result<Flight> {
    std::future::poll_fn(|cx| {
        let mut buf = Flight(SCRATCH.take());
        buf.0.reserve_exact(FLIGHT_WINDOW);
        std::task::ready!(tokio_util::io::poll_read_buf(Pin::new(&mut *reader), cx, &mut buf.0))?;
        Poll::Ready(Ok(buf))
    }).await
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn relay_with_handshake_failover<C>(
    client: &mut C,
    remote: &mut Meter,
    initial: Vec<u8>,
    c: &Config,
    d: &Endpoint,
    rule: &'static str,
    exit: Exit,
    used_exit: Exit,
    mut plan: upstream::DialPlan,
) -> io::Result<()>
where
    C: AsyncRead + AsyncWrite + Unpin,
{
    let direct_rescue_eligible = upstream::direct_rescue_allowed(c, d, used_exit, rule);

    let mut active_idx = match used_exit {
        Exit::Node(i) => Some(i),
        Exit::Direct if direct_rescue_eligible => None,
        _ => {
            if !initial.is_empty() {
                remote.write_all(&initial).await?;
            }
            drop(initial);
            return relay_stream(client, remote, used_exit == Exit::Direct).await;
        }
    };

    let mut first_flight = if !initial.is_empty() {
        Flight(initial)
    } else {
        tokio::select! {
            res = read_flight(client) => {
                let data = res?;
                if data.0.is_empty() { return Ok(()); }
                data
            },
            res = read_flight(remote) => match res {
                Ok(data) => {
                    if data.0.is_empty() { return Ok(()); }
                    plan.delivered(c, d);
                    client.write_all(&data.0).await?;
                    drop(data);
                    return relay_stream(client, remote, active_idx.is_none()).await;
                }
                Err(e) => {
                    plan.target_failed(c, d);
                    return Err(e);
                }
            }
        }
    };

    // Reassemble fragmented TLS ClientHello records (e.g. Chrome/Edge post-quantum ML-KEM).
    if let Some(expected) = tls_client_hello_expected_len(&first_flight.0) {
        let mut filled = first_flight.0.len();
        if filled < expected {
            let deadline = tokio::time::Instant::now() + Duration::from_millis(200);
            first_flight.0.resize(expected, 0);
            while filled < expected {
                let left = deadline.saturating_duration_since(tokio::time::Instant::now());
                if left.is_zero() {
                    break;
                }
                let end = expected.min(filled + 4096);
                match timeout(left, client.read(&mut first_flight.0[filled..end])).await {
                    Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
                    Ok(Ok(n)) => filled += n,
                }
            }
            first_flight.0.truncate(filled);
        }
    }

    if !is_replayable_first_flight(&first_flight.0) {
        remote.monitor(&mut plan, c, d);
        remote.write_all(&first_flight.0).await?;
        drop(first_flight);
        return relay_stream(client, remote, active_idx.is_none()).await;
    }

    let first_exit_label = match active_idx {
        Some(i) => format!("N{i}"),
        None => "DIRECT".to_string(),
    };
    let mut first_fail_reason: Option<&'static str> = None;
    let total_started = tokio::time::Instant::now();
    let mut active_exit_policy = exit;
    loop {
        let attempt_started = tokio::time::Instant::now();
        let remaining = plan.remaining;
        let wait = remaining.min(Duration::from_secs(6));
        let first_resp = timeout(wait, async {
            remote.write_all(&first_flight.0).await?;
            remote.flush().await?;
            read_flight(remote).await
        })
        .await;

        plan.remaining = remaining.saturating_sub(attempt_started.elapsed());
        match first_resp {
            Ok(Ok(data)) if !data.0.is_empty() => {
                if let Some(attempt) = &plan.current {
                    c.failover.observe(attempt, attempt_started.elapsed());
                    plan.delivered(c, d);
                }
                if let Some(reason) = first_fail_reason {
                    c.failover.recovered.fetch_add(1, Relaxed);
                    let by = active_idx.map(|i| format!("N{i}"));
                    remote.stats.record_incident(
                        &d.host,
                        d.port,
                        rule,
                        first_exit_label,
                        "tls_handshake",
                        reason,
                        true,
                        by,
                        total_started.elapsed().as_millis() as u64,
                    );
                }
                client.write_all(&data.0).await?;
                drop(data);
                drop(first_flight);
                return relay_stream(client, remote, active_idx.is_none()).await;
            }
            outcome => {
                let reason = match &outcome {
                    Ok(Ok(_)) => if active_idx.is_none() { "direct_reset" } else { "reset" },
                    Ok(Err(e)) => {
                        let k = classify_io_err(e);
                        if active_idx.is_none() && k == "reset" { "direct_reset" } else { k }
                    }
                    Err(_) => if active_idx.is_none() { "direct_timeout" } else { "timeout" },
                };
                if first_fail_reason.is_none() {
                    first_fail_reason = Some(reason);
                }
                // A destination reset after a successful tunnel handshake
                // only cools this host. The session driver handles transport loss.
                plan.target_failed(c, d);
                let rem_after = plan.remaining;
                let can_retry = if active_idx.is_none() {
                    c.fallback && !c.nodes.is_empty()
                } else {
                    c.fallback
                        && !matches!(active_exit_policy, Exit::Pinned(_))
                        && c.nodes.len() > 1
                };
                if !can_retry || plan.tried.len() >= 4 || rem_after < Duration::from_millis(300) {
                    remote.stats.record_incident(
                        &d.host,
                        d.port,
                        rule,
                        first_exit_label,
                        "tls_handshake",
                        first_fail_reason.unwrap_or(reason),
                        false,
                        None,
                        total_started.elapsed().as_millis() as u64,
                    );
                    return match outcome {
                        Ok(Ok(_)) => Ok(()),
                        Ok(Err(e)) => Err(e),
                        Err(_) => Err(io::ErrorKind::TimedOut.into()),
                    };
                }
                if active_idx.is_none() {
                    active_exit_policy = Exit::Node(c.active_index());
                    c.failover.attempts.fetch_add(1, Relaxed);
                }
                let next_res = plan
                    .next(c, d, active_exit_policy, false, |idx| {
                        upstream::dial_node(c, d, idx)
                    })
                    .await;
                match next_res {
                    Ok((next_pipe, next_idx)) => {
                        remote.pipe = next_pipe;
                        active_idx = Some(next_idx);
                        remote.stats.update_chain(remote.id, format!("N{next_idx}"));
                    }
                    Err(e) => {
                        remote.stats.record_incident(
                            &d.host,
                            d.port,
                            rule,
                            first_exit_label,
                            "tls_handshake",
                            first_fail_reason.unwrap_or(reason),
                            false,
                            None,
                            total_started.elapsed().as_millis() as u64,
                        );
                        return Err(e);
                    }
                }
            }
        }
    }
}

async fn connection(stream: TcpStream, c: Arc<Config>, stats: Arc<Stats>) -> io::Result<()> {
    let peer = stream.peer_addr()?;
    upstream::configure_tcp(&stream);
    let mut client = BufReader::with_capacity(4096, stream);
    let (mut d, mode) = timeout(Duration::from_secs(10), async {
        if client.fill_buf().await?.first() == Some(&5) {
            return protocol::socks(&mut client).await;
        }
        match protocol::header(&mut client, protocol::http_request).await? {
            Ok(v) => Ok(v),
            Err(e) => {
                client
                    .write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
                    .await?;
                Err(e)
            }
        }
    })
    .await??;
    if matches!(mode, Mode::Associate) {
        return datagram::associate(client, peer, d.port, c, stats).await;
    }
    c.dns.restore(&mut d)?;
    let ((exit, rule, rule_index), proc_name) = c.route_connection_async(&d, false, peer, Some(client.get_ref().local_addr()?)).await;
    if exit == Exit::Reject {
        stats.rejected.fetch_add(1, Relaxed);
        if matches!(mode, Mode::Socks) {
            client.write_all(&[5, 2, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
        } else {
            client
                .write_all(b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n")
                .await?;
        }
        return Ok(());
    }
    let dial_started = Instant::now();
    let (pipe, used_exit, mut plan) =
        match stats.dial(12, upstream::dial_resolved_for_rule(&c, &d, exit, rule)).await {
            Ok(pair) => {
                if exit == Exit::Direct {
                    if let Exit::Node(idx) = pair.1 {
                        stats.record_incident(
                            &d.host,
                            d.port,
                            rule,
                            "DIRECT".into(),
                            "dial",
                            "direct_failed",
                            true,
                            Some(format!("N{idx}")),
                            dial_started.elapsed().as_millis() as u64,
                        );
                    }
                }
                pair
            }
            Err(err) => {
                let exit_lbl = match exit {
                    Exit::Node(i) | Exit::Pinned(i) | Exit::Regional(i) | Exit::Ai(i) => {
                        format!("N{i}")
                    }
                    _ => "DIRECT".into(),
                };
                stats.record_incident(
                    &d.host,
                    d.port,
                    rule,
                    exit_lbl,
                    "dial",
                    classify_io_err(&err),
                    false,
                    None,
                    dial_started.elapsed().as_millis() as u64,
                );
                if matches!(mode, Mode::Socks) {
                    client.write_all(&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
                } else {
                    client
                        .write_all(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
                        .await?;
                }
                return Ok(());
            }
        };
    let id = stats.seq.fetch_add(1, Relaxed);
    let t = Arc::new(Traffic::default());
    let chain = used_exit.chain();
    let meta = ConnMeta {
        host: d.host.clone(),
        dst_port: d.port,
        src_ip: peer.ip().to_string(),
        src_port: peer.port(),
        network: "tcp",
        rule,
        rule_index,
        requested: exit,
        chain,
        process: proc_name,
    };
    if !stats.insert(id, meta, t.clone()) {
        return Err(bad());
    }
    let mut remote = Meter {
        pipe,
        stats,
        id,
        t,
        first_read: None,
    };
    match mode {
        Mode::Associate => return Err(bad()),
        Mode::Socks => client.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await?,
        Mode::Connect => {
            client
                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await?
        }
        Mode::Http(head, len) => {
            remote.write_all(&head).await?;
            if len > 0 && tokio::io::copy(&mut (&mut client).take(len), &mut remote).await? != len {
                return Err(bad());
            }
            remote.flush().await?;
            remote.monitor(&mut plan, &c, &d);
            tokio::io::copy(&mut remote, &mut client).await?;
            return Ok(());
        }
        Mode::HttpChunked(head) => {
            remote.write_all(&head).await?;
            protocol::forward_chunked(&mut client, &mut remote).await?;
            remote.flush().await?;
            remote.monitor(&mut plan, &c, &d);
            tokio::io::copy(&mut remote, &mut client).await?;
            return Ok(());
        }
    }
    let leftover = client.buffer().to_vec();
    let mut raw_client = client.into_inner();
    relay_with_handshake_failover(
        &mut raw_client,
        &mut remote,
        leftover,
        &c,
        &d,
        rule,
        exit,
        used_exit,
        plan,
    )
    .await?;
    Ok(())
}

#[cfg(test)]
mod stats_tests {
    use super::*;

    #[test]
    fn live_route_keeps_original_policy_and_exit_after_retry() {
        let stats = Stats::default();
        let meta = ConnMeta {
            host: "sample.example".into(), dst_port: 443, src_ip: "127.0.0.1".into(),
            src_port: 42, network: "tcp", rule: "DOMAIN-SUFFIX", rule_index: 3,
            requested: Exit::Ai(0), chain: "N0".into(), process: Default::default(),
        };
        assert!(stats.insert(1, meta, Arc::new(Traffic::default())));
        stats.update_chain(1, "N1".into());
        let snapshot = stats.snapshot(true);
        let row = &snapshot["connections"][0];
        assert_eq!(row["ruleIndex"], 4);
        assert_eq!(row["policy"], "ai");
        assert_eq!(row["requested"], "N0");
        assert_eq!(row["chains"][0], "N1");
    }

    #[test]
    fn stats_closed_drain_captures_short_connections() {
        let stats = Stats::default();
        let tr = Arc::new(Traffic::default());
        let meta = ConnMeta {
            host: "gemini.google.com".into(),
            dst_port: 443,
            src_ip: "127.0.0.1".into(),
            src_port: 50000,
            network: "tcp",
            rule: "DOMAIN-SUFFIX", rule_index: 0, requested: Exit::Node(0),
            chain: "N0".into(),
            process: Default::default(),
        };
        assert!(stats.insert(1, meta, tr.clone()));
        tr.up.fetch_add(120, Relaxed);
        tr.down.fetch_add(480, Relaxed);
        stats.remove(1);

        let snap1 = stats.snapshot(true);
        assert_eq!(snap1["connections"].as_array().unwrap().len(), 0);
        let closed = snap1["closed"].as_array().unwrap();
        assert_eq!(closed.len(), 1);
        assert_eq!(closed[0]["host"], "gemini.google.com");
        assert_eq!(closed[0]["upload"], 120);
        assert_eq!(closed[0]["download"], 480);

        let snap2 = stats.snapshot(true);
        assert_eq!(snap2["closed"].as_array().unwrap().len(), 0);
    }

    #[test]
    fn concurrent_registry_preserves_global_capacity_and_byte_totals() {
        let stats = Stats::default();
        let add = |id| {
            let meta = ConnMeta {
                host: "test.example".into(), dst_port: 443, src_ip: "127.0.0.1".into(),
                src_port: 42, network: "tcp", rule: "MATCH", rule_index: 0,
                requested: Exit::Node(0), chain: "N0".into(), process: Default::default(),
            };
            let t = Arc::new(Traffic::default());
            t.up.store(1, Relaxed);
            stats.insert(id, meta, t)
        };
        std::thread::scope(|s| {
            for lane in 0..8 {
                let add = &add;
                s.spawn(move || {
                    for id in (lane..MAX_ACTIVE_CONNS).step_by(8) {
                        assert!(add(id as u64));
                    }
                });
            }
        });
        assert!(!add(9999));
        std::thread::scope(|s| {
            s.spawn(|| {
                for id in 0..MAX_ACTIVE_CONNS {
                    stats.remove(id as u64);
                }
            });
            for _ in 0..8 {
                assert_eq!(stats.usage()["N0"][0], MAX_ACTIVE_CONNS as u64);
            }
        });
        assert_eq!(stats.active_count.load(Relaxed), 0);
        assert!(add(9999));
    }

    #[test]
    fn compact_and_full_samples_share_a_cursor() {
        let stats = Stats::default();
        let mut streams = Vec::new();
        for id in 0..64 {
            let t = Arc::new(Traffic::default());
            let meta = ConnMeta {
                host: "test.example".into(), dst_port: 443,
                src_ip: "127.0.0.1".into(), src_port: 42, network: "tcp",
                rule: "MATCH", rule_index: 0, requested: Exit::Node(0), chain: "N0".into(), process: process::Owner::known("test"),
            };
            assert!(stats.insert(id, meta, t.clone()));
            t.up.fetch_add(10, Relaxed);
            streams.push(t);
        }
        let first = stats.collect(true, true);
        assert!(first.get("connections").is_none());
        assert_eq!(first["activeDestinations"], json!([["test.example", "N0", 64]]));
        assert_eq!(first["destinationDeltas"][0][3], 640);
        streams[1].up.fetch_add(8, Relaxed);
        stats.remove(1);
        let full = stats.snapshot(true);
        assert_eq!(full["connections"].as_array().unwrap().len(), 63);
        assert_eq!(full["destinationDeltas"][0][3], 8);
        let next = stats.collect(true, true);
        assert_eq!(next["destinationDeltas"], json!([]));
        assert_eq!(next["exitTotals"]["N0"], json!([648,0]));
    }

    #[test]
    fn destination_deltas_split_active_reroute_and_close() {
        let stats = Stats::default();
        let tr = Arc::new(Traffic::default());
        let meta = ConnMeta {
            host: "daily-cloudcode-pa.googleapis.com".into(), dst_port: 443,
            src_ip: "127.0.0.1".into(), src_port: 1, network: "tcp",
            rule: "MATCH", rule_index: 0, requested: Exit::Node(0), chain: "N0".into(), process: process::Owner::known("antigravity"),
        };
        assert!(stats.insert(1, meta, tr.clone()));
        tr.up.fetch_add(40, Relaxed);
        assert_eq!(stats.snapshot(false)["destinationDeltas"], json!([]));
        assert_eq!(stats.snapshot(true)["destinationDeltas"][0][3], 40);
        tr.up.fetch_add(7, Relaxed);
        stats.update_chain(1, "N1".into());
        tr.down.fetch_add(17, Relaxed);
        stats.remove(1);
        let result = stats.snapshot(true);
        let rows = result["destinationDeltas"].as_array().unwrap();
        assert_eq!(rows.len(), 2);
        assert!(rows.contains(&json!(["N0","daily-cloudcode-pa.googleapis.com","antigravity",7,0])));
        assert!(rows.contains(&json!(["N1","daily-cloudcode-pa.googleapis.com","antigravity",0,17])));
    }

    #[test]
    fn exit_accounting_survives_reroutes_and_closed_queue_overflow() {
        let stats = Stats::default();
        for id in 0..800 {
            let tr = Arc::new(Traffic::default());
            let meta = ConnMeta {
                host: "traffic.example".into(), dst_port: 443,
                src_ip: "127.0.0.1".into(), src_port: 1, network: "tcp",
                rule: "MATCH", rule_index: 0, requested: Exit::Node(0), chain: "N0".into(), process: Default::default(),
            };
            assert!(stats.insert(id, meta, tr.clone()));
            tr.up.fetch_add(7, Relaxed);
            stats.update_chain(id, "N1".into());
            tr.up.fetch_add(2, Relaxed);
            tr.down.fetch_add(11, Relaxed);
            assert_eq!(stats.usage()["N0"], [7 * (id + 1), 0]);
            assert_eq!(stats.usage()["N1"], [2 * (id + 1), 11 * (id + 1)]);
            stats.remove(id);
        }
        let first = stats.snapshot(true);
        assert_eq!(first["closed"].as_array().unwrap().len(), 512);
        assert_eq!(first["exitTotals"]["N1"], json!([1600, 8800]));
        let mut rows = first["destinationDeltas"].as_array().unwrap().clone();
        rows.sort_by_key(|row| row[0].as_str().unwrap().to_owned());
        assert_eq!(rows, vec![json!(["N0","traffic.example",null,5600,0]),
                              json!(["N1","traffic.example",null,1600,8800])]);
        let next = stats.snapshot(true);
        assert_eq!(first["exitTotals"], next["exitTotals"]);
        assert_eq!(next["destinationDeltas"], json!([]));
    }

    #[test]
    fn relay_budget_is_bounded_and_permits_return_on_drop() {
        let stats = Stats::default();
        let held: Vec<_> = (0..MAX_ACTIVE_CONNS).map(|_| stats.relay_block()).collect();
        assert_eq!(stats.large_relays.available_permits(), 0);
        assert_eq!(stats.medium_relays.available_permits(), 0);
        assert_eq!(held.iter().filter(|(n, _)| *n == RELAY_BLOCK).count(), LARGE_RELAYS);
        assert_eq!(held.iter().filter(|(n, _)| *n == MEDIUM_BLOCK).count(), MEDIUM_RELAYS);
        assert_eq!(held.last().unwrap().0, SMALL_BLOCK);
        let maximum: usize = held.iter().map(|(n, _)| 2 * n).sum();
        drop(held);
        assert_eq!(stats.large_relays.available_permits(), LARGE_RELAYS);
        assert_eq!(stats.medium_relays.available_permits(), MEDIUM_RELAYS);
        assert_eq!(relay_sizes(true, RELAY_BLOCK), (65536, 65536));
        assert_eq!(relay_sizes(false, RELAY_BLOCK), (65532, 65536));
        assert_eq!(relay_sizes(true, MEDIUM_BLOCK), (16384, 16384));
        assert_eq!(relay_sizes(false, MEDIUM_BLOCK), (16383, 16384));
        assert_eq!(relay_sizes(false, SMALL_BLOCK), (SMALL_BLOCK, SMALL_BLOCK));
        assert!(maximum <= 46 * 1024 * 1024);
    }

    #[tokio::test]
    async fn flight_window_reuses_storage_without_truncating_following_bytes() {
        let mut data = vec![0; FLIGHT_WINDOW + 1];
        data[..9].copy_from_slice(&[22, 3, 3, 7, 251, 1, 0, 7, 247]);
        assert!(is_replayable_first_flight(&data[..2048]));
        let mut input = data.as_slice();
        let first = read_flight(&mut input).await.unwrap();
        assert_eq!(first.0.len(), FLIGHT_WINDOW);
        assert!(!is_replayable_first_flight(&first.0));
        let ptr = first.0.as_ptr();
        drop(first);
        let last = read_flight(&mut input).await.unwrap();
        assert_eq!(last.0, &[0]);
        assert_eq!(last.0.as_ptr(), ptr);
    }

    #[test]
    fn replayable_first_flight_classifier() {
        let mut ch = vec![0x16, 0x03, 0x01, 0x00, 0x08, 0x01, 0, 0, 4, 3, 3, 1, 2];
        assert!(is_replayable_first_flight(&ch));
        // Trailing 0-RTT application data (0x17) must NOT be replayed
        ch.extend_from_slice(&[0x17, 0x03, 0x03, 0x00, 0x02, 0xaa, 0xbb]);
        assert!(!is_replayable_first_flight(&ch));

        assert!(!is_replayable_first_flight(
            b"GET / HTTP/1.1\r\nHost: example.org\r\n\r\n"
        ));
        assert!(!is_replayable_first_flight(
            b"POST /pay HTTP/1.1\r\nHost: example.org\r\n\r\n"
        ));
        assert!(!is_replayable_first_flight(b"GET /partial"));
        assert!(!is_replayable_first_flight(
            b"GET / HTTP/1.1\r\n\r\nHEAD / HTTP/1.1\r\n\r\n"
        ));
        assert!(!is_replayable_first_flight(&[
            0x16, 3, 1, 0, 5, 1, 0, 0, 0, 0
        ]));
    }

    #[tokio::test]
    async fn relay_preserves_split_writes_half_closes_and_bulk_handoff() {
        for (capacity, upload, download) in [(7, 73, 113), (128, 1, 65537), (8192, 33001, 66001)] {
            let (client, mut incoming) = tokio::io::duplex(capacity);
            let (pipe, server) = tokio::io::duplex(capacity);
            let traffic = Arc::new(Traffic::default());
            let mut remote = Meter {
                first_read: None,
                pipe: Box::new(pipe),
                stats: Arc::new(Stats::default()),
                id: 1,
                t: traffic.clone(),
            };
            let exchange = |stream, sent: Vec<u8>, expected: Vec<u8>| async move {
                let (mut rx, mut tx) = tokio::io::split::<tokio::io::DuplexStream>(stream);
                let write = async {
                    tx.write_all(&sent).await.unwrap();
                    tx.shutdown().await.unwrap();
                };
                let read = async {
                    let mut reply = Vec::new();
                    rx.read_to_end(&mut reply).await.unwrap();
                    assert_eq!(reply, expected);
                };
                tokio::join!(read, write);
            };
            let up: Vec<_> = (0..upload).map(|n| n as u8).collect();
            let down: Vec<_> = (0..download).map(|n| !(n as u8)).collect();
            timeout(Duration::from_secs(5), async {
                let (relay, _, _) = tokio::join!(
                    relay_stream(&mut incoming, &mut remote, false),
                    exchange(client, up.clone(), down.clone()),
                    exchange(server, down, up)
                );
                relay.unwrap();
            }).await.unwrap();
            assert_eq!(traffic.up.load(Relaxed), upload as u64);
            assert_eq!(traffic.down.load(Relaxed), download as u64);
        }
    }

    #[tokio::test]
    async fn tls_handshake_reset_transparently_fails_over_without_client_reset() {
        check_fragmented_failover(69, 20).await;
    }

    #[tokio::test]
    async fn large_fragmented_hello_replays_the_complete_record() {
        check_fragmented_failover(6144, 1460).await;
    }

    async fn check_fragmented_failover(size: usize, split: usize) {
        // Node 0: accepts CONNECT, reads ClientHello, and immediately drops with 0 response bytes.
        let bad_node = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let bad_port = bad_node.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut s, _) = bad_node.accept().await.unwrap();
            let mut req = [0u8; 512];
            let _ = s.read(&mut req).await;
            let _ = s
                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await;
            let mut ch = vec![0u8; size];
            s.read_exact(&mut ch).await.unwrap();
            drop(s);
        });

        // Node 1: accepts CONNECT, verifies replayed ClientHello, replies with TLS ServerHello.
        let good_node = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let good_port = good_node.local_addr().unwrap().port();
        let mut client_hello = vec![0x16, 0x03, 0x01];
        client_hello.extend_from_slice(&((size - 5) as u16).to_be_bytes());
        client_hello.extend_from_slice(&[0x01, 0]);
        client_hello.extend_from_slice(&((size - 9) as u16).to_be_bytes());
        client_hello.resize(size, 0x5a);
        let expected_hello = client_hello.clone();
        let server_hello = b"\x16\x03\x03\x00\x06\x02ok!!".to_vec();
        let reply_bytes = server_hello.clone();
        tokio::spawn(async move {
            let (mut s, _) = good_node.accept().await.unwrap();
            let mut req = [0u8; 512];
            let _ = s.read(&mut req).await;
            let _ = s
                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await;
            let mut got = vec![0u8; expected_hello.len()];
            s.read_exact(&mut got).await.unwrap();
            assert_eq!(got, expected_hello);
            s.write_all(&reply_bytes).await.unwrap();
            let _ = s.shutdown().await;
        });

        let c = Arc::new(
            Config::read(&json!({
                "fallback": true,
                "proxies": [
                    {"name": "N0", "type": "http", "server": "127.0.0.1", "port": bad_port},
                    {"name": "N1", "type": "http", "server": "127.0.0.1", "port": good_port}
                ],
                "rules": ["MATCH,N0"]
            }))
            .unwrap(),
        );
        let stats = Arc::new(Stats::default());
        let proxy = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let proxy_port = proxy.local_addr().unwrap().port();
        let (c_srv, s_srv) = (c.clone(), stats.clone());
        tokio::spawn(async move {
            let (stream, _) = proxy.accept().await.unwrap();
            let _ = connection(stream, c_srv, s_srv).await;
        });

        let mut client = TcpStream::connect(("127.0.0.1", proxy_port)).await.unwrap();
        client
            .write_all(b"CONNECT reset-test.example:443 HTTP/1.1\r\nHost: reset-test.example:443\r\n\r\n")
            .await
            .unwrap();
        let mut hdr = [0u8; 64];
        let n = client.read(&mut hdr).await.unwrap();
        assert!(std::str::from_utf8(&hdr[..n]).unwrap().contains("200"));

        // Send ClientHello split across two writes to verify fragment reassembly.
        client.write_all(&client_hello[..split]).await.unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;
        client.write_all(&client_hello[split..]).await.unwrap();

        let mut resp = Vec::new();
        client.read_to_end(&mut resp).await.unwrap();
        assert_eq!(resp, server_hello);
        assert!(c.failover.is_cooling("reset-test.example", 0));
        assert!(c.failover.recovered.load(Relaxed) >= 1);
    }

    #[tokio::test]
    async fn server_speaks_first_does_not_hang() {
        let banner_node = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let banner_port = banner_node.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut s, _) = banner_node.accept().await.unwrap();
            let mut req = [0u8; 512];
            let _ = s.read(&mut req).await;
            let _ = s
                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await;
            let _ = s.write_all(b"SSH-2.0-HarborWing\r\n").await;
            let _ = s.shutdown().await;
        });

        let c = Arc::new(
            Config::read(&json!({
                "fallback": true,
                "proxies": [
                    {"name": "N0", "type": "http", "server": "127.0.0.1", "port": banner_port}
                ],
                "rules": ["MATCH,N0"]
            }))
            .unwrap(),
        );
        let stats = Arc::new(Stats::default());
        let proxy = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let proxy_port = proxy.local_addr().unwrap().port();
        let (c_srv, s_srv) = (c.clone(), stats.clone());
        tokio::spawn(async move {
            let (stream, _) = proxy.accept().await.unwrap();
            let _ = connection(stream, c_srv, s_srv).await;
        });

        let mut client = TcpStream::connect(("127.0.0.1", proxy_port)).await.unwrap();
        client
            .write_all(b"CONNECT ssh.example:22 HTTP/1.1\r\nHost: ssh.example:22\r\n\r\n")
            .await
            .unwrap();
        let mut raw = Vec::new();
        timeout(Duration::from_secs(3), client.read_to_end(&mut raw))
            .await
            .unwrap()
            .unwrap();
        let text = String::from_utf8_lossy(&raw);
        assert!(text.contains("200 Connection Established"));
        assert!(text.contains("SSH-2.0-HarborWing"));
    }

    #[tokio::test]
    async fn direct_tls_reset_auto_rescues_via_proxy_and_records_incident() {
        // Rescue proxy node N0: accepts CONNECT, reads replayed ClientHello, sends TLS ServerHello.
        let rescue_node = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let rescue_port = rescue_node.local_addr().unwrap().port();
        let mut client_hello = vec![0x16, 0x03, 0x01, 0x00, 0x40, 0x01, 0, 0, 60];
        client_hello.resize(5 + 0x40, 0x3c);
        let expected_hello = client_hello.clone();
        let server_hello = b"\x16\x03\x03\x00\x06\x02ok!!".to_vec();
        let reply_bytes = server_hello.clone();
        tokio::spawn(async move {
            let (mut s, _) = rescue_node.accept().await.unwrap();
            let mut req = [0u8; 512];
            let _ = s.read(&mut req).await;
            let _ = s
                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await;
            let mut got = vec![0u8; expected_hello.len()];
            s.read_exact(&mut got).await.unwrap();
            assert_eq!(got, expected_hello);
            s.write_all(&reply_bytes).await.unwrap();
            let _ = s.shutdown().await;
        });

        // Simulate a DIRECT remote that drops connection right after receiving ClientHello.
        let direct_rst = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let direct_port = direct_rst.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut s, _) = direct_rst.accept().await.unwrap();
            let mut ch = [0u8; 2048];
            let _ = s.read(&mut ch).await;
            drop(s);
        });

        let c = Arc::new(
            Config::read(&json!({
                "fallback": true,
                "proxies": [
                    {"name": "N0", "type": "http", "server": "127.0.0.1", "port": rescue_port}
                ],
                "rules": ["MATCH,DIRECT"]
            }))
            .unwrap(),
        );
        let stats = Arc::new(Stats::default());
        let tr = Arc::new(Traffic::default());
        let direct_sock = TcpStream::connect(("127.0.0.1", direct_port))
            .await
            .unwrap();
        let mut remote = Meter {
            first_read: None,
            pipe: Box::new(direct_sock),
            stats: stats.clone(),
            id: 1,
            t: tr,
        };
        let (mut browser, mut relay_client) = tokio::io::duplex(8192);
        let d = Endpoint {
            host: "blocked-direct.example".into(),
            port: 443,
        };
        let c_task = c.clone();
        let relay = tokio::spawn(async move {
            relay_with_handshake_failover(
                &mut relay_client,
                &mut remote,
                Vec::new(),
                &c_task,
                &d,
                "MATCH",
                Exit::Direct,
                Exit::Direct,
                upstream::DialPlan::new(),
            )
            .await
        });

        browser.write_all(&client_hello).await.unwrap();
        let mut resp = Vec::new();
        browser.read_to_end(&mut resp).await.unwrap();
        drop(browser);
        relay.await.unwrap().unwrap();

        assert_eq!(resp, server_hello);
        assert!(c.failover.recovered.load(Relaxed) >= 1);
        let inc = stats.incidents_json();
        let rows = inc["incidents"].as_array().unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["host"], "blocked-direct.example");
        assert_eq!(rows[0]["exit"], "DIRECT");
        assert_eq!(rows[0]["reason"], "direct_reset");
        assert_eq!(rows[0]["recovered"], true);
        assert_eq!(rows[0]["recoveredBy"], "N0");
    }

    #[test]
    fn incident_groups_keep_routes_outcomes_and_legacy_history_distinct() {
        let stats = Stats::default();
        let push = |exit: &str, recovered, elapsed| stats.record_incident(
            "x.test", 443, "MATCH", exit.into(), "tls_handshake", "reset",
            recovered, recovered.then(|| "N2".to_owned()), elapsed,
        );
        push("N0", false, 1);
        push("N1", false, 2);
        push("N0", true, 3);
        for elapsed in 4..104 {
            push("N0", false, elapsed);
        }
        let rows = stats.incidents_json();
        assert_eq!(rows["incidents"].as_array().unwrap().len(), MAX_INCIDENTS);
        assert!(rows["incidents"][0].get("count").is_none());
        let groups = stats.grouped_incidents_json();
        let rows = groups["incidents"].as_array().unwrap();
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[0]["count"], 101);
        assert_eq!(rows[0]["elapsedMs"], 103);
        assert_eq!(rows[1]["recoveredBy"], "N2");
        assert_eq!(rows[2]["exit"], "N1");
        stats.incidents.lock().unwrap().groups.back_mut().unwrap().started -= Duration::from_secs(31);
        push("N0", false, 104);
        let rows = stats.grouped_incidents_json();
        assert_eq!(rows["incidents"][0]["count"], 1);
        assert_eq!(rows["incidents"][1]["count"], 101);
    }

    #[test]
    fn incident_groups_count_concurrent_writers_without_truncation_collisions() {
        let stats = Stats::default();
        let push = |host: &str| stats.record_incident(
            host, 443, "MATCH", "N1".into(), "dial", "refused", false, None, 1,
        );
        let prefix = "x".repeat(120);
        push(&format!("{prefix}.test"));
        push(&prefix);
        std::thread::scope(|s| {
            for _ in 0..8 {
                s.spawn(|| for _ in 0..128 { push("many.test"); });
            }
        });
        let groups = stats.grouped_incidents_json();
        assert_eq!(groups["incidents"].as_array().unwrap().len(), 3);
        assert_eq!(groups["incidents"][0]["count"], 1024);
    }

    #[test]
    fn incident_ring_buffer_is_bounded_and_classifies_errors() {
        let stats = Stats::default();
        for i in 0..64 {
            stats.record_incident(
                &format!("h{i}.example"),
                443,
                "MATCH",
                "N0".into(),
                "dial",
                classify_io_err(&io::Error::new(io::ErrorKind::ConnectionReset, "rst")),
                false,
                None,
                12,
            );
        }
        let rows = stats.incidents_json();
        let arr = rows["incidents"].as_array().unwrap();
        assert_eq!(arr.len(), MAX_INCIDENTS);
        assert_eq!(stats.incidents.lock().unwrap().groups.len(), MAX_INCIDENTS);
        // Newest-first order
        assert_eq!(arr[0]["host"], "h63.example");
        assert_eq!(arr[0]["reason"], "reset");
        assert!(is_public_domain_host("example.com"));
        assert!(!is_public_domain_host("127.0.0.1"));
        assert!(!is_public_domain_host("nas.local"));
    }
}
