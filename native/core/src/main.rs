//! HarborWing Core: high-performance loopback proxy with private stdio control channel.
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
    io::{self, BufRead, Write},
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
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader, ReadBuf},
    net::{TcpListener, TcpStream},
    time::timeout,
};

const MAX_ACTIVE_CONNS: usize = 2048;
const MAX_INCIDENTS: usize = 48;
// 4 * 0x3FFF (SS AEAD max chunk) and <= 0xFFFF (SS-2022 max chunk) to avoid 1-4 byte tail frames.
const COPY_BUF_SIZE: usize = 65532;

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

pub(crate) struct ConnMeta {
    pub host: String,
    pub dst_port: u16,
    pub src_ip: String,
    pub src_port: u16,
    pub network: &'static str,
    pub rule: &'static str,
    pub chain: String,
    pub process: Option<String>,
}

struct Incident {
    ts: u64,
    host: String,
    port: u16,
    rule: &'static str,
    exit: String,
    stage: &'static str,
    reason: &'static str,
    recovered: bool,
    recovered_by: Option<String>,
    elapsed_ms: u64,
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
    active: Mutex<HashMap<u64, (ConnMeta, Arc<Traffic>)>>,
    closed: Mutex<Vec<(u64, String, String, u64, u64)>>,
    incidents: Mutex<VecDeque<Incident>>,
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
            active: Mutex::new(HashMap::new()),
            closed: Mutex::new(Vec::new()),
            incidents: Mutex::new(VecDeque::with_capacity(MAX_INCIDENTS)),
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
        let mut list = self.incidents.lock().unwrap();
        if list.len() >= MAX_INCIDENTS {
            list.pop_front();
        }
        list.push_back(Incident {
            ts,
            host: host.chars().take(120).collect(),
            port,
            rule,
            exit,
            stage,
            reason,
            recovered,
            recovered_by,
            elapsed_ms,
        });
    }

    fn incidents_json(&self) -> Value {
        let rows: Vec<_> = self
            .incidents
            .lock()
            .unwrap()
            .iter()
            .rev()
            .map(|x| {
                json!({
                    "ts": x.ts,
                    "host": x.host,
                    "port": x.port,
                    "rule": x.rule,
                    "exit": x.exit,
                    "stage": x.stage,
                    "reason": x.reason,
                    "recovered": x.recovered,
                    "recoveredBy": x.recovered_by,
                    "elapsedMs": x.elapsed_ms,
                })
            })
            .collect();
        json!({ "incidents": rows })
    }

    // Count final failures once across HTTP, SOCKS and TUN. Never retain
    // destination names, server credentials or OS error messages.
    async fn dial<T>(&self, seconds: u64, job: impl std::future::Future<Output = io::Result<T>>) -> io::Result<T> {
        let result = timeout(Duration::from_secs(seconds), job)
            .await.unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into()));
        if let Err(error) = &result {
            let reason = classify_io_err(error);
            *self.dial_errors.lock().unwrap().entry(reason).or_default() += 1;
            self.failed_dials.fetch_add(1, Relaxed);
        }
        result
    }

    fn insert(&self, id: u64, meta: ConnMeta, traffic: Arc<Traffic>) -> bool {
        let mut active = self.active.lock().unwrap();
        if active.len() >= MAX_ACTIVE_CONNS {
            return false;
        }
        active.insert(id, (meta, traffic));
        let len = active.len() as u64;
        drop(active);
        self.total_conns.fetch_add(1, Relaxed);
        self.peak_active.fetch_max(len, Relaxed);
        true
    }

    fn update_chain(&self, id: u64, chain: String) {
        if let Some((meta, _)) = self.active.lock().unwrap().get_mut(&id) {
            meta.chain = chain;
        }
    }

    fn remove(&self, id: u64) {
        if let Some((meta, traffic)) = self.active.lock().unwrap().remove(&id) {
            let up = traffic.up.load(Relaxed);
            let down = traffic.down.load(Relaxed);
            if up > 0 || down > 0 {
                let mut closed = self.closed.lock().unwrap();
                if closed.len() < 512 {
                    closed.push((id, meta.host, meta.chain, up, down));
                }
            }
        }
    }

    fn snapshot(&self) -> Value {
        let closed_rows: Vec<_> = std::mem::take(&mut *self.closed.lock().unwrap())
            .into_iter()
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
        let rows: Vec<_> = self
            .active
            .lock()
            .unwrap()
            .iter()
            .map(|(id, (m, t))| {
                json!({
                    "id": id.to_string(),
                    "metadata": {
                        "host": m.host,
                        "destinationPort": m.dst_port,
                        "sourceIP": m.src_ip,
                        "sourcePort": m.src_port,
                        "network": m.network,
                        "process": m.process.as_deref().unwrap_or(""),
                    },
                    "rule": m.rule,
                    "chains": [m.chain],
                    "upload": t.up.load(Relaxed),
                    "download": t.down.load(Relaxed),
                })
            })
            .collect();
        json!({
            "uploadTotal": self.total.up.load(Relaxed),
            "downloadTotal": self.total.down.load(Relaxed),
            "connections": rows,
            "closed": closed_rows,
        })
    }

    fn metrics(&self, c: &Config) -> Value {
        let active = self.active.lock().unwrap();
        let tcp_active = active.values().filter(|(m, _)| m.network == "tcp").count();
        let udp_active = active.values().filter(|(m, _)| m.network == "udp").count();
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
            "fallbackAttempts": c.failover.attempts.load(Relaxed),
            "fallbackRecovered": c.failover.recovered.load(Relaxed),
            "udpDrops": self.udp_drops.load(Relaxed),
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
    pipe: Box<dyn upstream::Stream>,
    stats: Arc<Stats>,
    id: u64,
    t: Arc<Traffic>,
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
            self.stats.total.down.fetch_add(n, Relaxed);
            self.t.down.fetch_add(n, Relaxed);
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
    if let Some(expected) = tls_client_hello_expected_len(buf) {
        return buf.len() >= 6 && buf[5] == 0x01 && buf.len() == expected;
    }
    if buf.len() <= 8192
        && (buf.starts_with(b"GET ") || buf.starts_with(b"HEAD ") || buf.starts_with(b"OPTIONS "))
    {
        return buf.windows(4).any(|w| w == b"\r\n\r\n");
    }
    false
}

fn is_public_domain_host(host: &str) -> bool {
    host.contains('.')
        && host.parse::<IpAddr>().is_err()
        && !host.ends_with(".local")
        && !host.ends_with(".lan")
        && !host.ends_with(".internal")
        && !host.ends_with(".arpa")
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
) -> io::Result<()>
where
    C: AsyncRead + AsyncWrite + Unpin,
{
    let direct_rescue_eligible = used_exit == Exit::Direct
        && c.fallback
        && !c.nodes.is_empty()
        && matches!(rule, "MATCH" | "GEOIP")
        && is_public_domain_host(&d.host);

    let mut active_idx = match used_exit {
        Exit::Node(i) => Some(i),
        Exit::Direct if direct_rescue_eligible => None,
        _ => {
            if !initial.is_empty() {
                remote.write_all(&initial).await?;
            }
            tokio::io::copy_bidirectional_with_sizes(client, remote, COPY_BUF_SIZE, COPY_BUF_SIZE)
                .await?;
            return Ok(());
        }
    };

    let mut rbuf = [0u8; 16 * 1024];
    let mut first_flight = if !initial.is_empty() {
        initial
    } else {
        let mut cbuf = [0u8; 16 * 1024];
        tokio::select! {
            res = client.read(&mut cbuf) => match res {
                Ok(0) => return Ok(()),
                Ok(n) => cbuf[..n].to_vec(),
                Err(e) => return Err(e),
            },
            res = remote.read(&mut rbuf) => match res {
                Ok(0) => return Ok(()),
                Ok(n) => {
                    if let Some(idx) = active_idx {
                        c.failover.mark_good(&d.host, idx);
                    }
                    client.write_all(&rbuf[..n]).await?;
                    tokio::io::copy_bidirectional_with_sizes(
                        client,
                        remote,
                        COPY_BUF_SIZE,
                        COPY_BUF_SIZE,
                    )
                    .await?;
                    return Ok(());
                }
                Err(e) => {
                    if let Some(idx) = active_idx {
                        c.failover.mark_bad(&d.host, idx);
                    }
                    return Err(e);
                }
            }
        }
    };

    // Reassemble fragmented TLS ClientHello records (e.g. Chrome/Edge post-quantum ML-KEM).
    if let Some(expected) = tls_client_hello_expected_len(&first_flight) {
        if first_flight.len() < expected {
            let mut rem = expected - first_flight.len();
            let fill_deadline = tokio::time::Instant::now() + Duration::from_millis(200);
            let mut extra = [0u8; 4096];
            while rem > 0 {
                let left = fill_deadline.saturating_duration_since(tokio::time::Instant::now());
                if left.is_zero() {
                    break;
                }
                let want = rem.min(extra.len());
                match timeout(left, client.read(&mut extra[..want])).await {
                    Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
                    Ok(Ok(n)) => {
                        first_flight.extend_from_slice(&extra[..n]);
                        rem -= n;
                    }
                }
            }
        }
    }

    if !is_replayable_first_flight(&first_flight) {
        remote.write_all(&first_flight).await?;
        let res =
            tokio::io::copy_bidirectional_with_sizes(client, remote, COPY_BUF_SIZE, COPY_BUF_SIZE)
                .await;
        if remote.t.down.load(Relaxed) == 0 && remote.t.up.load(Relaxed) > 0 {
            if let Some(idx) = active_idx {
                c.failover.mark_bad(&d.host, idx);
            }
        }
        res?;
        return Ok(());
    }

    let first_exit_label = match active_idx {
        Some(i) => format!("N{i}"),
        None => "DIRECT".to_string(),
    };
    let mut first_fail_reason: Option<&'static str> = None;
    let total_started = tokio::time::Instant::now();
    let mut tried: Vec<usize> = active_idx.into_iter().collect();
    let mut active_exit_policy = exit;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(12);
    loop {
        let attempt_started = tokio::time::Instant::now();
        let remaining = deadline.saturating_duration_since(attempt_started);
        let wait = remaining.min(Duration::from_secs(6));
        let first_resp = timeout(wait, async {
            remote.write_all(&first_flight).await?;
            remote.flush().await?;
            remote.read(&mut rbuf).await
        })
        .await;

        match first_resp {
            Ok(Ok(n)) if n > 0 => {
                if let Some(idx) = active_idx {
                    c.failover
                        .observe(idx, attempt_started.elapsed(), true);
                    c.failover.mark_good(&d.host, idx);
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
                client.write_all(&rbuf[..n]).await?;
                tokio::io::copy_bidirectional_with_sizes(
                    client,
                    remote,
                    COPY_BUF_SIZE,
                    COPY_BUF_SIZE,
                )
                .await?;
                return Ok(());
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
                if let Some(idx) = active_idx {
                    c.failover
                        .observe(idx, attempt_started.elapsed(), false);
                    c.failover.mark_bad(&d.host, idx);
                }
                let rem_after = deadline.saturating_duration_since(tokio::time::Instant::now());
                let can_retry = if active_idx.is_none() {
                    c.fallback && !c.nodes.is_empty()
                } else {
                    c.fallback && !matches!(active_exit_policy, Exit::Pinned(_)) && c.nodes.len() > 1
                };
                if !can_retry || tried.len() >= 3 || rem_after < Duration::from_millis(300) {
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
                let next_res = if active_idx.is_none() {
                    // Direct TLS handshake was reset/timed out -> auto-rescue via active proxy node.
                    let primary = c.active_index();
                    active_exit_policy = Exit::Node(primary);
                    c.failover.attempts.fetch_add(1, Relaxed);
                    match timeout(rem_after, upstream::dial_resolved(c, d, active_exit_policy)).await {
                        Ok(Ok((pipe, Exit::Node(idx)))) => Ok((pipe, idx)),
                        Ok(Ok(_)) => Err(bad()),
                        Ok(Err(e)) => Err(e),
                        Err(_) => Err(io::ErrorKind::TimedOut.into()),
                    }
                } else {
                    upstream::dial_failover_retry(c, d, active_exit_policy, &tried, rem_after).await
                };
                match next_res {
                    Ok((next_pipe, next_idx)) => {
                        remote.pipe = next_pipe;
                        active_idx = Some(next_idx);
                        tried.push(next_idx);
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
    let mut client = BufReader::with_capacity(16 * 1024, stream);
    let (mut d, mode) = timeout(Duration::from_secs(10), async {
        let mut byte = [0];
        if client.get_ref().peek(&mut byte).await? == 1 && byte[0] == 5 {
            return protocol::socks(&mut client).await;
        }
        match protocol::http_request(&protocol::header(&mut client).await?) {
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
    let ((exit, rule), proc_name) = c.route_connection_async(&d, false, peer, Some(c.port)).await;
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
    let (pipe, used_exit) = match stats.dial(12, upstream::dial_resolved(&c, &d, exit)).await {
        Ok(pair) => pair,
        Err(err) => {
            let exit_lbl = match exit {
                Exit::Node(i) | Exit::Pinned(i) | Exit::Regional(i) => format!("N{i}"),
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
    let chain = match used_exit {
        Exit::Node(i) => format!("N{i}"),
        _ => "DIRECT".into(),
    };
    let meta = ConnMeta {
        host: d.host.clone(),
        dst_port: d.port,
        src_ip: peer.ip().to_string(),
        src_port: peer.port(),
        network: "tcp",
        rule,
        chain,
        process: proc_name,
    };
    if !stats.insert(id, meta, t.clone()) {
        return Err(bad());
    }
    let mut remote = Meter { pipe, stats, id, t };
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
            let res = tokio::io::copy(&mut remote, &mut client).await;
            if let Exit::Node(idx) = used_exit {
                if remote.t.down.load(Relaxed) == 0 {
                    c.failover.mark_bad(&d.host, idx);
                }
            }
            res?;
            return Ok(());
        }
        Mode::HttpChunked(head) => {
            remote.write_all(&head).await?;
            protocol::forward_chunked(&mut client, &mut remote).await?;
            remote.flush().await?;
            let res = tokio::io::copy(&mut remote, &mut client).await;
            if let Exit::Node(idx) = used_exit {
                if remote.t.down.load(Relaxed) == 0 {
                    c.failover.mark_bad(&d.host, idx);
                }
            }
            res?;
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
    )
    .await?;
    Ok(())
}

fn reply(id: u64, value: Value) {
    let mut output = io::stdout().lock();
    let _ = writeln!(output, "{}", json!({"id":id,"result":value}));
    let _ = output.flush();
}

#[cfg(unix)]
fn raise_nofile_limit() {
    #[repr(C)]
    struct RLimit {
        rlim_cur: u64,
        rlim_max: u64,
    }
    extern "C" {
        fn getrlimit(resource: i32, rlp: *mut RLimit) -> i32;
        fn setrlimit(resource: i32, rlp: *const RLimit) -> i32;
    }
    #[cfg(target_os = "macos")]
    const RLIMIT_NOFILE: i32 = 8;
    #[cfg(not(target_os = "macos"))]
    const RLIMIT_NOFILE: i32 = 7;

    let mut rl = RLimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    if unsafe { getrlimit(RLIMIT_NOFILE, &mut rl) } != 0 {
        return;
    }
    let cap = if rl.rlim_max == u64::MAX {
        65536
    } else {
        rl.rlim_max
    };
    for &want in &[65536u64, 10240u64, 4096u64] {
        let target = want.min(cap);
        if target <= rl.rlim_cur {
            break;
        }
        let next = RLimit {
            rlim_cur: target,
            rlim_max: rl.rlim_max,
        };
        if unsafe { setrlimit(RLIMIT_NOFILE, &next) } == 0 {
            break;
        }
    }
}

fn run() -> io::Result<()> {
    #[cfg(unix)]
    raise_nofile_limit();
    let mut lines = io::stdin().lock().lines();
    let data: Value = serde_json::from_str(&lines.next().ok_or_else(bad)??)?;
    let c = Arc::new(Config::read(&data)?);
    if c.has_process_rules() && process::check_access().is_err() {
        reply(0, json!({"ready":false,"error":"process_table_unavailable"}));
        return Ok(());
    }
    let workers = std::thread::available_parallelism()
        .map(|n| n.get().clamp(2, 4))
        .unwrap_or(2);
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(workers)
        .enable_all()
        .build()?;
    let stats = Arc::new(Stats::default());
    rt.block_on(dns::listen(c.clone()))?;
    let mut tun_handle = rt.block_on(tun::start(c.clone(), stats.clone()))?;
    if c.port != 0 && !c.tun.enable {
        let config = c.clone();
        let mut previous = dialer::sources();
        rt.spawn(async move {
            loop {
                tokio::time::sleep(std::time::Duration::from_secs(10)).await;
                let current = dialer::sources();
                if current != previous {
                    config.network_changed();
                    previous = current;
                }
            }
        });
    }
    if c.port != 0 {
        let listener = rt.block_on(TcpListener::bind(("127.0.0.1", c.port)))?;
        let (c, stats) = (c.clone(), stats.clone());
        rt.spawn(async move {
            let slots = Arc::new(tokio::sync::Semaphore::new(MAX_ACTIVE_CONNS));
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                };
                let Ok(permit) = slots.clone().try_acquire_owned() else {
                    continue;
                };
                let job = connection(stream, c.clone(), stats.clone());
                tokio::spawn(async move {
                    let _permit = permit;
                    let _ = job.await;
                });
            }
        });
    }
    reply(0, json!({"ready":true,"port":c.port,"ruleReload":true}));
    for line in lines {
        let msg: Value = serde_json::from_str(&line?)?;
        let id = msg["id"].as_u64().ok_or_else(bad)?;
        let i = msg["index"].as_u64().unwrap_or(u64::MAX) as usize;
        match msg["op"].as_str() {
            Some("network_changed") => {
                c.network_changed();
                reply(id, json!(true));
            }
            Some("reload_rules") => reply(id, json!(c.reload_rules(&msg["rules"]).is_ok())),
            Some("leases") => reply(id, c.dns.leases()),
            Some("connections") => reply(id, stats.snapshot()),
            Some("incidents") => reply(id, stats.incidents_json()),
            Some("metrics") => reply(id, stats.metrics(&c)),
            Some("disable_tun") => {
                if let Some(h) = tun_handle.as_mut() {
                    h.shutdown();
                }
                tun_handle = None;
                reply(id, json!(true));
            }
            Some("select") => reply(id, json!(c.select(i))),
            Some("delay") => {
                let c = c.clone();
                rt.spawn(async move {
                    let now = Instant::now();
                    let result = timeout(
                        Duration::from_secs(5),
                        upstream::probe(&c, i, msg["url"].as_str().unwrap_or("")),
                    )
                    .await;
                    reply(
                        id,
                        if matches!(result, Ok(Ok(()))) {
                            json!(now.elapsed().as_millis().max(1) as u64)
                        } else {
                            Value::Null
                        },
                    );
                });
            }
            _ => reply(id, Value::Null),
        }
    }
    drop(tun_handle);
    rt.shutdown_timeout(Duration::from_millis(300));
    Ok(())
}

fn main() {
    if run().is_err() {
        reply(0, json!({"ready":false}));
        std::process::exit(1)
    }
}

#[cfg(test)]
mod stats_tests {
    use super::*;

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
            rule: "DOMAIN-SUFFIX",
            chain: "N0".into(),
            process: None,
        };
        assert!(stats.insert(1, meta, tr.clone()));
        tr.up.fetch_add(120, Relaxed);
        tr.down.fetch_add(480, Relaxed);
        stats.remove(1);

        let snap1 = stats.snapshot();
        assert_eq!(snap1["connections"].as_array().unwrap().len(), 0);
        let closed = snap1["closed"].as_array().unwrap();
        assert_eq!(closed.len(), 1);
        assert_eq!(closed[0]["host"], "gemini.google.com");
        assert_eq!(closed[0]["upload"], 120);
        assert_eq!(closed[0]["download"], 480);

        let snap2 = stats.snapshot();
        assert_eq!(snap2["closed"].as_array().unwrap().len(), 0);
    }

    #[test]
    fn replayable_first_flight_classifier() {
        let mut ch = vec![0x16, 0x03, 0x01, 0x00, 0x08, 0x01, 0, 0, 4, 3, 3, 1, 2];
        assert!(is_replayable_first_flight(&ch));
        // Trailing 0-RTT application data (0x17) must NOT be replayed
        ch.extend_from_slice(&[0x17, 0x03, 0x03, 0x00, 0x02, 0xaa, 0xbb]);
        assert!(!is_replayable_first_flight(&ch));

        assert!(is_replayable_first_flight(
            b"GET / HTTP/1.1\r\nHost: example.org\r\n\r\n"
        ));
        assert!(!is_replayable_first_flight(
            b"POST /pay HTTP/1.1\r\nHost: example.org\r\n\r\n"
        ));
        assert!(!is_replayable_first_flight(b"GET /partial"));
    }

    #[tokio::test]
    async fn tls_handshake_reset_transparently_fails_over_without_client_reset() {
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
            let mut ch = [0u8; 2048];
            let _ = s.read(&mut ch).await;
            drop(s);
        });

        // Node 1: accepts CONNECT, verifies replayed ClientHello, replies with TLS ServerHello.
        let good_node = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let good_port = good_node.local_addr().unwrap().port();
        let mut client_hello = vec![0x16, 0x03, 0x01, 0x00, 0x40, 0x01];
        client_hello.resize(5 + 0x40, 0x5a);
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
        client.write_all(&client_hello[..20]).await.unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;
        client.write_all(&client_hello[20..]).await.unwrap();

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
        let mut client_hello = vec![0x16, 0x03, 0x01, 0x00, 0x40, 0x01];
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
        let direct_sock = TcpStream::connect(("127.0.0.1", direct_port)).await.unwrap();
        let mut remote = Meter {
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
        // Newest-first order
        assert_eq!(arr[0]["host"], "h63.example");
        assert_eq!(arr[0]["reason"], "reset");
        assert!(is_public_domain_host("example.com"));
        assert!(!is_public_domain_host("127.0.0.1"));
        assert!(!is_public_domain_host("nas.local"));
    }
}
