//! Local DNS & Fake-IP engine with LRU eviction, fake-ip-filter, real UDP/TCP/DoT
//! upstream racing, in-flight query coalescing (singleflight), and HTTPS/SVCB protection.
use crate::{
    bad,
    route::{Config, Exit},
    upstream, Endpoint,
};
use ipnet::Ipv4Net;
use serde_json::{json, Value};
use simple_dns::{
    rdata::RData, Packet, PacketFlag, ResourceRecord, CLASS, QCLASS, QTYPE, RCODE, TYPE,
};
use std::{
    collections::{BTreeMap, HashMap},
    io,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::{
        atomic::{AtomicU64, Ordering::Relaxed},
        Arc, Mutex, RwLock,
    },
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, UdpSocket},
    sync::{watch, Semaphore},
    task::JoinSet,
    time::timeout,
};

const SYSTEM_TTL: u32 = 30;
const MAX_TTL: u32 = 3600;
const NEG_TTL: u32 = 5;
const SERVFAIL_WINDOW: Duration = Duration::from_millis(250);
const SERVFAIL_SLOTS: usize = 128;
const MAX_LEASES: usize = 16_384;
const MAX_CACHE: usize = 4_096;

const DEFAULT_FAKE_IP_FILTER: &[&str] = &[
    "*.lan",
    "*.local",
    "*.localdomain",
    "*.home.arpa",
    "*.msftconnecttest.com",
    "*.msftncsi.com",
    "connectivitycheck.gstatic.com",
    "captive.apple.com",
    "*.ntp.org",
    "pool.ntp.org",
];

#[derive(Clone, Debug)]
enum Upstream {
    System,
    Udp(SocketAddr),
    Tcp(SocketAddr),
    Dot(String, u16),
    Doh(http::Uri),
}

struct LeaseEntry {
    ip: u32,
    at: Instant,
    tick: u64,
}

type WireKey = (String, u16, u64);

struct WireCacheEntry {
    packet: bytes::Bytes,
    expires: Instant,
    tick: u64,
    address_ttl: Option<usize>,
}

// Only patch a single terminal A/AAAA record if the full codec would reproduce
// exactly these bytes. All other cache entries keep using the normal codec.
fn address_ttl_offset(parsed: &Packet<'_>, raw: &[u8]) -> Option<usize> {
    if parsed.answers.len() != 1 || !parsed.name_servers.is_empty()
        || !parsed.additional_records.is_empty() || parsed.opt().is_some()
    {
        return None;
    }
    let size = match parsed.answers[0].rdata {
        RData::A(_) => 4,
        RData::AAAA(_) => 16,
        _ => return None,
    };
    if parsed.build_bytes_vec_compressed().ok()? != raw {
        return None;
    }
    raw.len().checked_sub(6 + size)
}

#[derive(Default)]
struct Pool {
    next: u32,
    tick: u64,
    hosts: HashMap<String, LeaseEntry>,
    reverse: HashMap<u32, String>,
    generation: u64,
    wire_cache: HashMap<WireKey, WireCacheEntry>,
    expiry: BTreeMap<(Instant, u64), WireKey>,
    failures: Vec<Option<(Instant, Vec<u8>)>>,
}

impl Pool {
    fn failure_slot(&self, question: &[u8]) -> usize {
        use std::hash::BuildHasher;
        self.wire_cache.hasher().hash_one(question) as usize % SERVFAIL_SLOTS
    }

    fn recently_failed(&self, question: &[u8]) -> bool {
        !self.failures.is_empty() && self.failures[self.failure_slot(question)]
            .as_ref().is_some_and(|(until, key)| key == question && Instant::now() < *until)
    }

    fn remember_failure(&mut self, generation: u64, question: &[u8]) {
        if self.generation != generation || question.len() > 269 {
            return;
        }
        let slot = self.failure_slot(question);
        self.failures.resize_with(SERVFAIL_SLOTS, || None);
        self.failures[slot] = Some((Instant::now() + SERVFAIL_WINDOW, question.to_vec()));
    }

    fn cache_packet(&mut self, key: WireKey, packet: bytes::Bytes, expires: Instant, address_ttl: Option<usize>) {
        // One index entry per live key. Evict the first expiry, including stale
        // entries, without scanning every cached response while holding a write lock.
        if let Some(old) = self.wire_cache.remove(&key) {
            self.expiry.remove(&(old.expires, old.tick));
        } else if self.wire_cache.len() >= MAX_CACHE {
            if let Some((_, first)) = self.expiry.pop_first() {
                self.wire_cache.remove(&first);
            }
        }
        self.tick = self.tick.wrapping_add(1);
        let tick = self.tick;
        self.expiry.insert((expires, tick), key.clone());
        self.wire_cache.insert(key, WireCacheEntry { packet, expires, tick, address_ttl });
    }
}

pub struct Resolver {
    port: u16,
    fake: bool,
    ipv6: bool,
    base: u32,
    span: u32,
    filters: Vec<String>,
    pub(crate) outbound_if: Arc<std::sync::atomic::AtomicU32>,
    upstreams: Vec<Upstream>,
    pool: RwLock<Pool>,
    inflight: Mutex<HashMap<WireKey, watch::Receiver<Option<bytes::Bytes>>>>,
    doh_pool: Arc<DohPool>,
    hits: AtomicU64,
    misses: AtomicU64,
    fake_allocs: AtomicU64,
    upstream_errors: AtomicU64,
}

fn parse_upstream(raw: &str) -> Option<Upstream> {
    let s = raw.trim();
    if s.is_empty() || s.eq_ignore_ascii_case("system") {
        return Some(Upstream::System);
    }
    if s.starts_with("https://") {
        let uri: http::Uri = s.parse().ok()?;
        if s.len() > 2048 || s.contains('#') || uri.authority()?.as_str().contains('@')
            || uri.host()?.is_empty() || uri.path() == "/" || uri.port_u16() == Some(0) {
            return None;
        }
        return Some(Upstream::Doh(uri));
    }
    if let Some(rest) = s.strip_prefix("tls://") {
        let rest = rest.split('/').next().unwrap_or(rest);
        if let Some((h, p)) = rest.rsplit_once(':') {
            if let Ok(port) = p.parse::<u16>() {
                return Some(Upstream::Dot(h.trim_matches(['[', ']']).into(), port));
            }
        }
        return Some(Upstream::Dot(rest.trim_matches(['[', ']']).into(), 853));
    }
    if let Some(rest) = s.strip_prefix("tcp://") {
        if let Ok(addr) = rest.parse::<SocketAddr>() {
            return Some(Upstream::Tcp(addr));
        }
        if let Ok(ip) = rest.parse::<IpAddr>() {
            return Some(Upstream::Tcp(SocketAddr::new(ip, 53)));
        }
        return None;
    }
    let rest = s.strip_prefix("udp://").unwrap_or(s);
    if let Ok(addr) = rest.parse::<SocketAddr>() {
        return Some(Upstream::Udp(addr));
    }
    if let Ok(ip) = rest.parse::<IpAddr>() {
        return Some(Upstream::Udp(SocketAddr::new(ip, 53)));
    }
    None
}

fn matches_pattern(host: &str, pattern: &str) -> bool {
    let p = pattern.trim();
    if p.is_empty() {
        return false;
    }
    if let Some(suffix) = p.strip_prefix("+.") {
        return host == suffix
            || host
                .strip_suffix(suffix)
                .is_some_and(|pre| pre.ends_with('.'));
    }
    if let Some(suffix) = p.strip_prefix("*.") {
        return host
            .strip_suffix(suffix)
            .is_some_and(|pre| pre.ends_with('.'));
    }
    if !p.contains('*') {
        return host == p;
    }
    // Simple wildcard matcher supporting '*' across labels
    let parts: Vec<&str> = p.split('*').collect();
    let mut pos = 0usize;
    for (idx, part) in parts.iter().enumerate() {
        if part.is_empty() {
            continue;
        }
        if idx == 0 {
            if !host.starts_with(part) {
                return false;
            }
            pos = part.len();
        } else if idx == parts.len() - 1 {
            if !host[pos..].ends_with(part) {
                return false;
            }
            return true;
        } else if let Some(found) = host[pos..].find(part) {
            pos += found + part.len();
        } else {
            return false;
        }
    }
    true
}

impl Resolver {
    pub fn new(v: &Value) -> io::Result<Self> {
        let on = v["enable"] == true;
        let port = if on {
            match v.get("listen") {
                None | Some(Value::Null) => 0,
                Some(lv) => lv
                    .as_str()
                    .and_then(|s| s.strip_prefix("127.0.0.1:"))
                    .and_then(|s| s.parse::<u16>().ok())
                    .filter(|&n| n > 0)
                    .ok_or_else(bad)?,
            }
        } else {
            0
        };
        let fake = on && v["enhanced-mode"] == "fake-ip";
        let ipv6 = v["ipv6"].as_bool().unwrap_or(true);

        let net: Ipv4Net = match v["fake-ip-range"].as_str() {
            Some(s) if !s.is_empty() => s.parse().map_err(|_| bad())?,
            _ => "198.18.0.0/16".parse().unwrap(),
        };
        let net = net.trunc();
        let base = u32::from(net.network());
        let broadcast = u32::from(net.broadcast());
        let span = broadcast.saturating_sub(base).saturating_sub(1);
        if span < 64 {
            return Err(bad());
        }

        let mut filters: Vec<String> = DEFAULT_FAKE_IP_FILTER
            .iter()
            .map(|s| (*s).to_string())
            .collect();
        if let Some(arr) = v["fake-ip-filter"].as_array() {
            for item in arr {
                if let Some(s) = item.as_str() {
                    if !s.is_empty() {
                        filters.push(s.trim().to_ascii_lowercase());
                    }
                }
            }
        }

        let mut upstreams = Vec::new();
        if let Some(arr) = v["nameserver"].as_array() {
            for item in arr {
                let upstream = parse_upstream(item.as_str().ok_or_else(bad)?).ok_or_else(bad)?;
                upstreams.push(upstream);
            }
        }
        if upstreams.is_empty() {
            upstreams.push(Upstream::System);
        }

        let mut pool = Pool::default();
        if fake {
            let mut seed = [0; 2];
            ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut seed)
                .map_err(|_| bad())?;
            pool.next = (u16::from_be_bytes(seed) as u32) % span;
            if let Some(rows) = v["leases"].as_array() {
                if rows.len() > MAX_LEASES {
                    return Err(bad());
                }
                for row in rows {
                    let name = Endpoint::new(row[0].as_str().ok_or_else(bad)?, 1)?.host;
                    let ip = row[1]
                        .as_u64()
                        .filter(|x| (*x > base as u64) && (*x < broadcast as u64))
                        .ok_or_else(bad)? as u32;
                    pool.tick += 1;
                    let tick = pool.tick;
                    if pool
                        .hosts
                        .insert(
                            name.clone(),
                            LeaseEntry {
                                ip,
                                at: Instant::now(),
                                tick,
                            },
                        )
                        .is_some()
                        || pool.reverse.insert(ip, name).is_some()
                    {
                        return Err(bad());
                    }
                }
            }
        }
        Ok(Self {
            port,
            fake,
            ipv6,
            base,
            span,
            filters,
            outbound_if: Arc::default(),
            upstreams,
            pool: RwLock::new(pool),
            inflight: Mutex::new(HashMap::new()),
            doh_pool: Arc::new(DohPool::default()),
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
            fake_allocs: AtomicU64::new(0),
            upstream_errors: AtomicU64::new(0),
        })
    }

    pub fn leases(&self) -> Value {
        let p = self.pool.read().unwrap();
        Value::Array(
            p.hosts
                .iter()
                .filter(|(_, e)| e.at.elapsed().as_secs() < 300)
                .map(|(h, e)| json!([h, e.ip]))
                .collect(),
        )
    }

    pub fn metrics(&self) -> Value {
        let p = self.pool.read().unwrap();
        json!({
            "enabled": self.port != 0,
            "mode": if self.port == 0 { "off" } else if self.fake { "fake-ip" } else { "redir-host" },
            "hits": self.hits.load(Relaxed),
            "misses": self.misses.load(Relaxed),
            "fakeAllocs": self.fake_allocs.load(Relaxed),
            "upstreamErrors": self.upstream_errors.load(Relaxed),
            "activeLeases": p.hosts.len(),
            "cacheEntries": p.wire_cache.len() + crate::dialer::cache_len(),
        })
    }

    fn is_filtered(&self, host: &str) -> bool {
        self.filters.iter().any(|p| matches_pattern(host, p))
    }

    fn allocate(&self, h: &str) -> io::Result<IpAddr> {
        {
            let p = self.pool.read().unwrap();
            if let Some(entry) = p.hosts.get(h) {
                if entry.at.elapsed().as_secs() < 10 {
                    return Ok(Ipv4Addr::from(entry.ip).into());
                }
            }
        }
        let mut p = self.pool.write().unwrap();
        let now = Instant::now();
        p.tick = p.tick.wrapping_add(1);
        let tick = p.tick;
        if let Some(entry) = p.hosts.get_mut(h) {
            entry.at = now;
            entry.tick = tick;
            return Ok(Ipv4Addr::from(entry.ip).into());
        }
        if p.hosts.len() >= MAX_LEASES.min(self.span as usize) {
            // Never reassign an address while a client may still hold its DNS answer.
            let oldest = p.hosts.iter()
                .filter(|(_, e)| now.duration_since(e.at).as_secs() >= 300)
                .min_by_key(|(_, e)| e.tick)
                .map(|(k, _)| k.clone())
                .ok_or_else(bad)?;
            if let Some(removed) = p.hosts.remove(&oldest) {
                p.reverse.remove(&removed.ip);
            }
        }
        let mut attempts = 0u32;
        while attempts <= self.span {
            p.next = (p.next % self.span) + 1;
            let ip = self.base + p.next;
            attempts += 1;
            if p.reverse.contains_key(&ip) {
                continue;
            }
            p.hosts
                .insert(h.to_owned(), LeaseEntry { ip, at: now, tick });
            p.reverse.insert(ip, h.to_owned());
            self.fake_allocs.fetch_add(1, Relaxed);
            return Ok(Ipv4Addr::from(ip).into());
        }
        Err(bad())
    }

    pub fn restore(&self, d: &mut Endpoint) -> io::Result<()> {
        self.restore_flag(d).map(|_| ())
    }

    pub fn restore_flag(&self, d: &mut Endpoint) -> io::Result<bool> {
        if self.fake {
            if let Ok(ip) = d.host.parse::<Ipv4Addr>() {
                let n = u32::from(ip);
                if n > self.base && n <= self.base + self.span {
                    {
                        let p = self.pool.read().unwrap();
                        if let Some(host) = p.reverse.get(&n) {
                            if p.hosts
                                .get(host)
                                .is_some_and(|e| e.at.elapsed().as_secs() < 10)
                            {
                                d.host = host.clone();
                                return Ok(true);
                            }
                        } else {
                            return Err(bad());
                        }
                    }
                    let mut p = self.pool.write().unwrap();
                    let host = p.reverse.get(&n).ok_or_else(bad)?.clone();
                    p.tick = p.tick.wrapping_add(1);
                    let tick = p.tick;
                    if let Some(e) = p.hosts.get_mut(&host) {
                        e.at = Instant::now();
                        e.tick = tick;
                    }
                    d.host = host;
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    fn has_wire_upstream(&self) -> bool {
        self.upstreams
            .iter()
            .any(|u| !matches!(u, Upstream::System))
    }

    pub fn clear_cache(&self) {
        let mut pool = self.pool.write().unwrap();
        pool.generation = pool.generation.wrapping_add(1);
        pool.wire_cache.clear();
        pool.expiry.clear();
        pool.failures.clear();
        self.doh_pool.slots.lock().unwrap().clear();
    }

    async fn lookup_system(&self, host: &str) -> io::Result<(Vec<IpAddr>, u32)> {
        let (mut ips, ttl, cached) = crate::dialer::lookup(host, self.outbound_if.load(Relaxed)).await?;
        let counter = if cached { &self.hits } else { &self.misses };
        counter.fetch_add(1, Relaxed);
        ips.truncate(8);
        Ok((ips, ttl))
    }

    fn cached_reply(&self, key: &WireKey, tx_id: [u8; 2], question: &[u8]) -> io::Result<Option<Vec<u8>>> {
        let (packet, remaining) = {
            let p = self.pool.read().unwrap();
            let now = Instant::now();
            let Some(entry) = p.wire_cache.get(key).filter(|e| e.expires > now) else {
                if key.2 != p.generation {
                    return Ok(None);
                }
                if p.recently_failed(question) {
                    self.hits.fetch_add(1, Relaxed);
                    return Err(bad());
                }
                return Ok(None);
            };
            (entry.packet.clone(), (entry.expires - now).as_secs() as u32)
        };
        let mut cached = Packet::parse(&packet).map_err(|_| bad())?;
        cached.set_id(u16::from_be_bytes(tx_id));
        for rr in cached.answers.iter_mut()
            .chain(&mut cached.name_servers)
            .chain(&mut cached.additional_records)
        {
            rr.ttl = rr.ttl.min(remaining);
        }
        self.hits.fetch_add(1, Relaxed);
        cached.build_bytes_vec_compressed().map(Some).map_err(|_| bad())
    }

    fn cached_address(&self, host: &str, qtype: u16, buf: &mut [u8]) -> Option<usize> {
        let pool = self.pool.read().unwrap();
        let key = (host.to_owned(), qtype, pool.generation);
        let entry = pool.wire_cache.get(&key)?;
        let offset = entry.address_ttl?;
        let now = Instant::now();
        let len = entry.packet.len();
        if now >= entry.expires || len > buf.len() {
            return None;
        }
        let remaining = (entry.expires - now).as_secs() as u32;
        // Retain the request's transaction ID and leave the cache immutable.
        buf[2..len].copy_from_slice(&entry.packet[2..]);
        let ttl = u32::from_be_bytes(buf[offset..offset + 4].try_into().ok()?);
        buf[offset..offset + 4].copy_from_slice(&ttl.min(remaining).to_be_bytes());
        self.hits.fetch_add(1, Relaxed);
        Some(len)
    }

    async fn exchange_wire(&self, host: &str, qtype: u16, raw_query: &[u8]) -> io::Result<Vec<u8>> {
        // Match the entire question, including flags and options, except the
        // transaction ID. A hit follows the original failure handling path.
        let question = &raw_query[2..];
        let generation = self.pool.read().unwrap().generation;
        let key = (host.to_owned(), qtype, generation);
        let tx_id = [raw_query[0], raw_query[1]];
        {
            if let Some(reply) = self.cached_reply(&key, tx_id, question)? {
                return Ok(reply);
            }
            // Singleflight: coalesce concurrent identical upstream queries.
            // Publish after inserting the cache entry. Dropping a cancelled leader
            // closes its channel so waiters never wait for an abandoned query.
            struct Flight<'a>(&'a Resolver, WireKey);
            impl Drop for Flight<'_> {
                fn drop(&mut self) {
                    self.0.inflight.lock().unwrap().remove(&self.1);
                }
            }
            let (sender, waiting) = {
                let mut map = self.inflight.lock().unwrap();
                if let Some(rx) = map.get(&key) {
                    (None, Some(rx.clone()))
                } else {
                    let (tx, rx) = watch::channel(None);
                    map.insert(key.clone(), rx);
                    (Some(tx), None)
                }
            };
            if let Some(mut rx) = waiting {
                timeout(Duration::from_secs(3), rx.changed())
                    .await?
                    .map_err(|_| bad())?;
                let mut packet = rx.borrow().as_ref().ok_or_else(bad)?.to_vec();
                packet[..2].copy_from_slice(&tx_id);
                self.hits.fetch_add(1, Relaxed);
                return Ok(packet);
            }
            let _flight = Flight(self, key.clone());
            // Another leader may have finished between the miss and registration.
            if let Some(reply) = self.cached_reply(&key, tx_id, question)? {
                if let Some(tx) = sender {
                    tx.send_replace(Some(bytes::Bytes::copy_from_slice(&reply)));
                }
                return Ok(reply);
            }
            self.misses.fetch_add(1, Relaxed);
            let result = self.race_upstreams(raw_query).await;
            let resp = match result {
                Ok(Some(r)) => r,
                Ok(None) => {
                    self.pool.write().unwrap().remember_failure(key.2, question);
                    self.upstream_errors.fetch_add(1, Relaxed);
                    return Err(bad());
                }
                Err(e) => {
                    self.upstream_errors.fetch_add(1, Relaxed);
                    return Err(e);
                }
            };
            let shared = bytes::Bytes::copy_from_slice(&resp);
            if let Ok(parsed) = Packet::parse(&resp) {
                let ttl = if parsed.rcode() == RCODE::NameError {
                    NEG_TTL
                } else {
                    parsed
                        .answers
                        .iter()
                        .map(|rr| rr.ttl)
                        .min()
                        .unwrap_or(SYSTEM_TTL)
                        .min(MAX_TTL)
                };
                if ttl > 0
                    && !parsed.has_flags(PacketFlag::TRUNCATION)
                    && matches!(parsed.rcode(), RCODE::NoError | RCODE::NameError)
                {
                    let now = Instant::now();
                    let address_ttl = address_ttl_offset(&parsed, &resp);
                    let mut p = self.pool.write().unwrap();
                    // A previous network's reply must not repopulate this cache.
                    if p.generation != key.2 {
                        return Err(io::ErrorKind::Interrupted.into());
                    }
                    p.cache_packet(key, shared.clone(), now + Duration::from_secs(ttl as u64), address_ttl);
                }
            }
            if let Some(tx) = sender {
                tx.send_replace(Some(shared));
            }
            Ok(resp)
        }
    }

    // Only unanimous, validated SERVFAIL answers can suppress another race.
    // Transport errors, timeouts and malformed replies remain uncached.
    async fn race_upstreams(&self, query: &[u8]) -> io::Result<Option<Vec<u8>>> {
        let wire: Vec<Upstream> = self
            .upstreams
            .iter()
            .filter(|u| !matches!(u, Upstream::System))
            .cloned()
            .collect();
        if wire.is_empty() {
            return Err(bad());
        }
        let request = Packet::parse(query).map_err(|_| bad())?;
        let expected = request.questions.first().ok_or_else(bad)?;
        let mut set = JoinSet::new();
        let iface = self.outbound_if.load(Relaxed);
        let total = wire.len();
        let mut failures = 0;
        for up in wire {
            let q = query.to_vec();
            let doh_pool = self.doh_pool.clone();
            set.spawn(async move {
                timeout(Duration::from_secs(3), query_single_upstream(up, &q, iface, &doh_pool)).await?
            });
        }
        let mut last = bad();
        while let Some(res) = set.join_next().await {
            match res {
                Ok(Ok(pkt)) => {
                    if pkt.len() >= 12 && pkt[0] == query[0] && pkt[1] == query[1] {
                        if let Ok(parsed) = Packet::parse(&pkt) {
                            if parsed.has_flags(PacketFlag::RESPONSE)
                                && parsed.questions.len() == 1
                                && parsed.questions[0].qtype == expected.qtype
                                && parsed.questions[0].qclass == expected.qclass
                                && parsed.questions[0]
                                    .qname
                                    .to_string()
                                    .eq_ignore_ascii_case(&expected.qname.to_string())
                            {
                                if parsed.rcode() == RCODE::ServerFailure {
                                    if !parsed.has_flags(PacketFlag::TRUNCATION) {
                                        failures += 1;
                                    }
                                    continue;
                                }
                                set.abort_all();
                                return Ok(Some(pkt));
                            }
                        }
                    }
                }
                Ok(Err(e)) => last = e,
                Err(_) => {}
            }
        }
        if failures == total && total == self.upstreams.len() { Ok(None) } else { Err(last) }
    }
}

struct PooledConn {
    id: u64,
    sender: h2::client::SendRequest<bytes::Bytes>,
}

impl Clone for PooledConn {
    fn clone(&self) -> Self {
        Self { id: self.id, sender: self.sender.clone() }
    }
}

type DohSlot = Arc<tokio::sync::Mutex<Option<PooledConn>>>;

#[derive(Default)]
struct DohPool {
    slots: Mutex<HashMap<(String, u16, u32), DohSlot>>,
    next_id: AtomicU64,
    #[cfg(test)]
    connector: Option<tokio_rustls::TlsConnector>,
}

impl DohPool {
    fn slot(
        &self,
        key: (String, u16, u32),
    ) -> DohSlot {
        self.slots
            .lock()
            .unwrap()
            .entry(key)
            .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(None)))
            .clone()
    }

    async fn tls_stream(&self, tcp: upstream::Pipe, host: &str) -> io::Result<upstream::Pipe> {
        #[cfg(test)]
        {
            if let Some(connector) = &self.connector {
                use tokio_rustls::rustls::pki_types::ServerName;
                let name = ServerName::try_from(host.to_owned()).map_err(|_| bad())?;
                return Ok(Box::new(connector.connect(name, tcp).await?));
            }
        }
        upstream::tls_alpn(tcp, host, Some(&[b"h2".to_vec()])).await
    }

    fn drive(
        slot: &DohSlot,
        id: u64,
        conn: h2::client::Connection<upstream::Pipe, bytes::Bytes>,
    ) {
        let slot = Arc::downgrade(slot);
        tokio::spawn(async move {
            let _ = conn.await;
            if let Some(slot) = slot.upgrade() {
                let mut guard = slot.lock().await;
                if guard.as_ref().is_some_and(|current| current.id == id) {
                    *guard = None;
                }
            }
        });
    }

    async fn exchange_pooled(
        &self,
        uri: &http::Uri,
        query: &[u8],
        iface: u32,
    ) -> io::Result<Vec<u8>> {
        let host = uri.host().ok_or_else(bad)?.trim_matches(['[', ']']);
        let port = uri.port_u16().unwrap_or(443);
        let key = (host.to_ascii_lowercase(), port, iface);
        let slot = self.slot(key);
        for _ in 0..4 {
            // Fast path: clone the cached HTTP/2 handle without holding the slot lock.
            let cached = slot.lock().await.clone();
            if let Some(conn) = cached {
                let mut ready = match conn.sender.clone().ready().await {
                    Ok(ready) => ready,
                    Err(_) => {
                        let mut guard = slot.lock().await;
                        if guard.as_ref().is_some_and(|cur| cur.id == conn.id) {
                            *guard = None;
                        }
                        continue;
                    }
                };
                if let Ok(resp) = doh_send_on(&mut ready, uri.clone(), query).await {
                    return Ok(resp);
                }
                let mut guard = slot.lock().await;
                if guard.as_ref().is_some_and(|cur| cur.id == conn.id) {
                    *guard = None;
                }
                continue;
            }
            // Cold path: hold the slot lock across dial + handshake so concurrent
            // queries for the same upstream share a single TLS + HTTP/2 connection.
            let mut guard = slot.lock().await;
            if guard.is_some() {
                drop(guard);
                continue;
            }
            let ep = Endpoint::new(host, port)?;
            let tcp = upstream::tcp_if(&ep, 0, iface).await?;
            let tls = self.tls_stream(tcp, host).await?;
            let (client, conn) = h2::client::Builder::new()
                .handshake::<_, bytes::Bytes>(tls)
                .await
                .map_err(|_| bad())?;
            let id = self.next_id.fetch_add(1, Relaxed);
            *guard = Some(PooledConn { id, sender: client.clone() });
            Self::drive(&slot, id, conn);
            drop(guard);
            let mut ready = client.ready().await.map_err(|_| bad())?;
            return doh_send_on(&mut ready, uri.clone(), query).await;
        }
        Err(bad())
    }

    #[cfg(test)]
    async fn store_and_exchange(
        &self,
        slot: &DohSlot,
        stream: upstream::Pipe,
        uri: http::Uri,
        query: &[u8],
    ) -> io::Result<Vec<u8>> {
        let (client, conn) = h2::client::Builder::new()
            .handshake::<_, bytes::Bytes>(stream)
            .await
            .map_err(|_| bad())?;
        let id = self.next_id.fetch_add(1, Relaxed);
        *slot.lock().await = Some(PooledConn { id, sender: client.clone() });
        Self::drive(slot, id, conn);
        let mut ready = client.ready().await.map_err(|_| bad())?;
        doh_send_on(&mut ready, uri, query).await
    }
}

async fn doh_send_on(
    sender: &mut h2::client::SendRequest<bytes::Bytes>,
    uri: http::Uri,
    query: &[u8],
) -> io::Result<Vec<u8>> {
    let req = http::Request::post(uri)
        .header("content-type", "application/dns-message")
        .header("accept", "application/dns-message")
        .body(())
        .map_err(|_| bad())?;
    let (response, mut send) = sender.send_request(req, false).map_err(|_| bad())?;
    send.send_data(bytes::Bytes::copy_from_slice(query), true)
        .map_err(|_| bad())?;
    let response = response.await.map_err(|_| bad())?;
    let mime = response
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.split(';').next())
        .unwrap_or("")
        .trim();
    if response.status() != 200 || !mime.eq_ignore_ascii_case("application/dns-message") {
        return Err(bad());
    }
    let mut body = response.into_body();
    let mut out = Vec::new();
    while let Some(piece) = body.data().await {
        let piece = piece.map_err(|_| bad())?;
        let _ = body.flow_control().release_capacity(piece.len());
        if out.len() + piece.len() > 4096 {
            return Err(bad());
        }
        out.extend_from_slice(&piece);
    }
    if out.len() < 12 {
        return Err(bad());
    }
    Ok(out)
}

#[cfg(test)]
async fn doh_exchange(stream: upstream::Pipe, uri: http::Uri, query: &[u8]) -> io::Result<Vec<u8>> {
    let (mut sender, conn) = h2::client::handshake(stream).await.map_err(|_| bad())?;
    let exchange = doh_send_on(&mut sender, uri, query);
    tokio::pin!(exchange);
    tokio::select! {
        result = &mut exchange => result,
        _ = conn => exchange.await,
    }
}

async fn query_single_upstream(
    up: Upstream,
    query: &[u8],
    iface: u32,
    doh_pool: &DohPool,
) -> io::Result<Vec<u8>> {
    match up {
        Upstream::Udp(addr) => {
            let sock = crate::tunnel::bind_udp_for(addr, iface).await?;
            sock.send(query).await?;
            let mut buf = vec![0u8; 4096];
            let n = sock.recv(&mut buf).await?;
            buf.truncate(n);
            Ok(buf)
        }
        Upstream::Tcp(addr) => {
            let mut s = upstream::connect_addr(addr, iface).await?;
            s.write_u16(query.len() as u16).await?;
            s.write_all(query).await?;
            let len = s.read_u16().await? as usize;
            if !(12..=4096).contains(&len) {
                return Err(bad());
            }
            let mut buf = vec![0u8; len];
            s.read_exact(&mut buf).await?;
            Ok(buf)
        }
        Upstream::Dot(host, port) => {
            let ep = Endpoint::new(&host, port)?;
            let tcp = upstream::tcp_if(&ep, 0, iface).await?;
            let mut tls = upstream::tls(tcp, &host).await?;
            tls.write_u16(query.len() as u16).await?;
            tls.write_all(query).await?;
            tls.flush().await?;
            let len = tls.read_u16().await? as usize;
            if !(12..=4096).contains(&len) {
                return Err(bad());
            }
            let mut buf = vec![0u8; len];
            tls.read_exact(&mut buf).await?;
            Ok(buf)
        }
        Upstream::Doh(uri) => doh_pool.exchange_pooled(&uri, query, iface).await,
        Upstream::System => Err(bad()),
    }
}

pub async fn answer_packet(c: &Config, input: &[u8]) -> io::Result<Vec<u8>> {
    answer(c, input).await
}

async fn answer(c: &Config, input: &[u8]) -> io::Result<Vec<u8>> {
    let query = Packet::parse(input).map_err(|_| bad())?;
    if query.has_flags(PacketFlag::RESPONSE) || query.questions.len() != 1 || input[2] & 0x78 != 0 {
        return Err(bad());
    }
    let q = &query.questions[0];
    let mut reply = Packet::new_reply(query.id());
    reply.questions.push(q.clone());
    if query.has_flags(PacketFlag::RECURSION_DESIRED) {
        reply.set_flags(PacketFlag::RECURSION_DESIRED);
    }
    reply.set_flags(PacketFlag::RECURSION_AVAILABLE);

    let host = Endpoint::new(&q.qname.to_string(), 53)?;
    let qtype_code: u16 = q.qtype.into();
    let is_https_svcb = matches!(qtype_code, 64 | 65);

    if !matches!(q.qclass, QCLASS::CLASS(CLASS::IN)) {
        *reply.rcode_mut() = RCODE::NotImplemented;
        return reply.build_bytes_vec_compressed().map_err(|_| bad());
    }
    if c.route(&host).0 == Exit::Reject {
        *reply.rcode_mut() = RCODE::Refused;
        return reply.build_bytes_vec_compressed().map_err(|_| bad());
    }

    let use_fake = c.dns.fake && !c.dns.is_filtered(&host.host);
    if use_fake {
        if q.qtype == QTYPE::TYPE(TYPE::A) {
            match c.dns.allocate(&host.host) {
                Ok(IpAddr::V4(ip)) => {
                    reply.answers.push(ResourceRecord::new(
                        q.qname.clone(),
                        CLASS::IN,
                        SYSTEM_TTL,
                        RData::A(ip.into()),
                    ));
                }
                _ => *reply.rcode_mut() = RCODE::ServerFailure,
            }
            return reply.build_bytes_vec_compressed().map_err(|_| bad());
        }
        // Return clean NOERROR empty for AAAA / HTTPS / SVCB in Fake-IP mode so browsers
        // don't bypass Fake-IP via IPv6 or HTTPS RR IP hints.
        if q.qtype == QTYPE::TYPE(TYPE::AAAA) || is_https_svcb {
            return reply.build_bytes_vec_compressed().map_err(|_| bad());
        }
        if c.dns.has_wire_upstream() {
            if let Ok(raw) = c.dns.exchange_wire(&host.host, qtype_code, input).await {
                return Ok(raw);
            }
            *reply.rcode_mut() = RCODE::ServerFailure;
        } else {
            *reply.rcode_mut() = RCODE::NotImplemented;
        }
        return reply.build_bytes_vec_compressed().map_err(|_| bad());
    }

    // Real resolution path (redir-host or fake-ip-filter bypass)
    if !c.dns.ipv6 && q.qtype == QTYPE::TYPE(TYPE::AAAA) {
        return reply.build_bytes_vec_compressed().map_err(|_| bad());
    }
    if c.dns.has_wire_upstream() {
        match c.dns.exchange_wire(&host.host, qtype_code, input).await {
            Ok(raw) => return Ok(raw),
            Err(_) => {
                // An explicit upstream must not silently leak queries to the OS.
                if !c
                    .dns
                    .upstreams
                    .iter()
                    .any(|u| matches!(u, Upstream::System))
                    || !matches!(q.qtype, QTYPE::TYPE(TYPE::A | TYPE::AAAA))
                {
                    *reply.rcode_mut() = RCODE::ServerFailure;
                    return reply.build_bytes_vec_compressed().map_err(|_| bad());
                }
            }
        }
    }

    if is_https_svcb {
        return reply.build_bytes_vec_compressed().map_err(|_| bad());
    }
    if !matches!(q.qtype, QTYPE::TYPE(TYPE::A | TYPE::AAAA)) {
        *reply.rcode_mut() = RCODE::NotImplemented;
        return reply.build_bytes_vec_compressed().map_err(|_| bad());
    }
    match c.dns.lookup_system(&host.host).await {
        Ok((addresses, ttl)) => {
            for addr in addresses {
                let value = match (addr, q.qtype) {
                    (IpAddr::V4(ip), QTYPE::TYPE(TYPE::A)) => RData::A(ip.into()),
                    (IpAddr::V6(ip), QTYPE::TYPE(TYPE::AAAA)) => RData::AAAA(ip.into()),
                    _ => continue,
                };
                reply
                    .answers
                    .push(ResourceRecord::new(q.qname.clone(), CLASS::IN, ttl, value));
            }
        }
        Err(_) => *reply.rcode_mut() = RCODE::ServerFailure,
    }
    reply.build_bytes_vec_compressed().map_err(|_| bad())
}

/// Common UDP case only: a single uncompressed IN address or service query with no EDNS,
/// flags other than RD, or extra sections. All other packets use the full codec.
fn fast_reply(c: &Config, buf: &mut [u8], len: usize, endpoint: &mut Endpoint) -> Option<usize> {
    if !(19..=271).contains(&len)
        || len + 16 > buf.len()
        || buf[2] & !1 != 0
        || buf[3..12] != [0, 0, 1, 0, 0, 0, 0, 0, 0]
        || !matches!(&buf[len - 5..len], [0, 0, 1 | 28 | 64 | 65, 0, 1])
    {
        return None;
    }
    let name = &mut endpoint.host;
    name.clear();
    let mut pos = 12;
    let mut all_numeric = true;
    while pos < len - 5 {
        let n = buf[pos] as usize;
        pos += 1;
        if n == 0 || n > 63 || pos + n > len - 5 {
            return None;
        }
        let label = &buf[pos..pos + n];
        if label[0] == b'-' || label[n - 1] == b'-' {
            return None;
        }
        let mut label_numeric = true;
        if !name.is_empty() {
            name.push('.');
        }
        for &b in label {
            if !b.is_ascii_alphanumeric() && b != b'-' {
                return None;
            }
            if !b.is_ascii_digit() {
                label_numeric = false;
            }
            name.push(b.to_ascii_lowercase() as char);
        }
        if !label_numeric && !(n >= 2 && label[0] == b'0' && (label[1] == b'x' || label[1] == b'X')) {
            all_numeric = false;
        }
        pos += n;
    }
    if name.is_empty() || name.len() > 253 || all_numeric {
        return None;
    }
    if c.route(endpoint).0 == Exit::Reject {
        return None;
    }
    if !c.dns.fake || c.dns.is_filtered(&endpoint.host) {
        let qtype = buf[len - 3] as u16;
        if (qtype == 1 || (qtype == 28 && c.dns.ipv6)) && c.dns.has_wire_upstream() {
            return c.dns.cached_address(&endpoint.host, qtype, buf);
        }
        return None;
    }
    let ip = if buf[len - 3] == 1 {
        let IpAddr::V4(ip) = c.dns.allocate(&endpoint.host).ok()? else {
            return None;
        };
        Some(ip)
    } else {
        None
    };
    buf[2] |= 0x80;
    buf[3] = 0x80;
    let Some(ip) = ip else { return Some(len) };
    buf[7] = 1;
    buf[len..len + 6].copy_from_slice(&[0xc0, 12, 0, 1, 0, 1]);
    buf[len + 6..len + 10].copy_from_slice(&SYSTEM_TTL.to_be_bytes());
    buf[len + 10..len + 12].copy_from_slice(&[0, 4]);
    buf[len + 12..len + 16].copy_from_slice(&ip.octets());
    Some(len + 16)
}

pub(crate) fn local_reply<'a>(
    c: &Config,
    query: &[u8],
    name: &mut Endpoint,
    scratch: &'a mut [u8; 287],
) -> Option<&'a [u8]> {
    if query.len() > 271 {
        return None;
    }
    scratch[..query.len()].copy_from_slice(query);
    let len = fast_reply(c, scratch, query.len(), name)?;
    Some(&scratch[..len])
}

pub async fn listen(c: Arc<Config>) -> io::Result<()> {
    if c.dns.port == 0 {
        return Ok(());
    }
    let addr = ("127.0.0.1", c.dns.port);
    let udp = Arc::new(UdpSocket::bind(addr).await?);
    let tcp = TcpListener::bind(addr).await?;
    let slots = Arc::new(Semaphore::new(256));
    let (tcp_slots, tcp_config) = (slots.clone(), c.clone());
    tokio::spawn(async move {
        let (slots, c) = (tcp_slots, tcp_config);
        while let Ok((mut stream, _)) = tcp.accept().await {
            upstream::configure_tcp(&stream);
            let Ok(permit) = slots.clone().try_acquire_owned() else {
                continue;
            };
            let c = c.clone();
            tokio::spawn(async move {
                let _permit = permit;
                let _ = timeout(Duration::from_secs(30), async {
                    loop {
                        let len = stream.read_u16().await? as usize;
                        if !(12..=4096).contains(&len) {
                            return Err::<(), _>(bad());
                        }
                        let mut data = vec![0; len];
                        stream.read_exact(&mut data).await?;
                        let reply = answer(&c, &data).await?;
                        stream.write_u16(reply.len() as u16).await?;
                        stream.write_all(&reply).await?;
                    }
                })
                .await;
            });
        }
    });
    tokio::spawn(async move {
        let mut buf = [0; 4096];
        let mut endpoint = Endpoint { host: String::with_capacity(253), port: 53 };
        loop {
            if udp.readable().await.is_err() {
                break;
            }
            // Drain a bounded batch per readiness notification, then yield to TCP and IPC.
            for _ in 0..32 {
                let (n, peer) = match udp.try_recv_from(&mut buf) {
                    Ok(packet) => packet,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(_) => continue,
                };
                if let Some(size) = fast_reply(&c, &mut buf, n, &mut endpoint) {
                    if let Err(e) = udp.try_send_to(&buf[..size], peer) {
                        if e.kind() == io::ErrorKind::WouldBlock {
                            let _ = udp.send_to(&buf[..size], peer).await;
                        }
                    }
                    continue;
                }
                let Ok(permit) = slots.clone().try_acquire_owned() else {
                    continue;
                };
                let (c, socket, request) = (c.clone(), udp.clone(), buf[..n].to_vec());
                tokio::spawn(async move {
                    let _permit = permit;
                    if let Ok(response) = answer(&c, &request).await {
                        let _ = socket.send_to(&response, peer).await;
                    }
                });
            }
        }
    });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transient_failure_slots_are_bounded_expire_and_retire_with_the_network() {
        let mut pool = Pool::default();
        for i in 0..2048u16 {
            pool.remember_failure(0, &i.to_be_bytes());
        }
        assert_eq!(pool.failures.len(), SERVFAIL_SLOTS);
        let key = b"query";
        pool.remember_failure(0, key);
        assert!(pool.recently_failed(key));
        let slot = pool.failure_slot(key);
        pool.failures[slot].as_mut().unwrap().0 = Instant::now();
        assert!(!pool.recently_failed(key));
        pool.generation += 1;
        pool.remember_failure(0, key);
        assert!(!pool.recently_failed(key));
    }

    #[tokio::test]
    async fn only_matching_servfail_replies_delay_a_new_query() {
        let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let c = Config::read(&json!({
            "proxies": [], "rules": ["MATCH,DIRECT"],
            "dns": {"enable":true,"nameserver":[upstream.local_addr().unwrap().to_string()]}
        })).unwrap();
        let server = tokio::spawn(async move {
            let mut packet = [0; 512];
            for (id, code) in [(1, 2), (3, 2), (4, 0)] {
                let (len, peer) = upstream.recv_from(&mut packet).await.unwrap();
                assert_eq!(packet[1], id);
                packet[2] = 0x81;
                packet[3] = 0x80 | code;
                upstream.send_to(&packet[..len], peer).await.unwrap();
            }
        });
        let mut query = *b"\0\x01\x01\0\0\x01\0\0\0\0\0\0\x04host\x04test\0\0\x01\0\x01";
        for id in 1..=4 {
            query[1] = id;
            if id == 3 { query[24] = 28; }
            if id == 4 { c.network_changed(); }
            let response = c.dns.exchange_wire("host.test", query[24] as u16, &query).await;
            assert_eq!(response.is_ok(), id == 4);
        }
        server.await.unwrap();
        assert_eq!(c.dns.misses.load(Relaxed), 3);
        assert_eq!(c.dns.upstream_errors.load(Relaxed), 2);
    }

    #[test]
    fn wire_expiry_index_stays_bounded_when_keys_refresh() {
        let mut pool = Pool::default();
        let now = Instant::now();
        let key = |n| (format!("host{n}.test"), 1, 0);
        for n in 0..MAX_CACHE {
            pool.cache_packet(key(n), bytes::Bytes::new(), now, None);
        }
        for _ in 0..16 {
            pool.cache_packet(key(0), bytes::Bytes::new(), now + Duration::from_secs(10), None);
        }
        pool.cache_packet(key(MAX_CACHE), bytes::Bytes::new(), now, None);
        assert_eq!(pool.expiry.len(), MAX_CACHE);
        assert_eq!(pool.wire_cache.len(), MAX_CACHE);
        assert!(!pool.wire_cache.contains_key(&key(1)));
        assert!(pool.wire_cache.contains_key(&key(0)));
    }

    #[test]
    fn cached_packet_rewrites_id_and_ttl_and_respects_network_change() {
        let c = Config::read(&json!({"proxies": [], "rules": ["MATCH,DIRECT"]})).unwrap();
        let key = ("a.test".to_owned(), 1, 0);
        let mut packet = Packet::new_reply(123);
        packet.answers.push(ResourceRecord::new(
            "a.test".try_into().unwrap(), CLASS::IN, 300,
            RData::A(Ipv4Addr::LOCALHOST.into()),
        ));
        let raw = bytes::Bytes::from(packet.build_bytes_vec_compressed().unwrap());
        c.dns.pool.write().unwrap().cache_packet(
            key.clone(), raw, Instant::now() + Duration::from_secs(15), None,
        );
        let reply = c.dns.cached_reply(&key, [0x12, 0x34], &[]).unwrap().unwrap();
        let parsed = Packet::parse(&reply).unwrap();
        assert_eq!(parsed.id(), 0x1234);
        assert!(parsed.answers[0].ttl <= 15);
        c.dns.clear_cache();
        assert!(c.dns.cached_reply(&key, [0, 0], &[]).unwrap().is_none());
        assert!(c.dns.pool.read().unwrap().expiry.is_empty());
    }

    #[tokio::test]
    async fn cached_address_fast_reply_matches_full_codec_and_checks_policy() {
        let c = Config::read(&json!({
            "proxies": [], "rules": ["MATCH,DIRECT"],
            "dns": {"enable":true,"nameserver":["127.0.0.1:12345"]}
        })).unwrap();
        let mut name = Endpoint { host: String::new(), port: 53 };
        let mut scratch = [0; 287];
        for kind in [1u8, 28] {
            let mut input = *b"\x12\x34\x01\0\0\x01\0\0\0\0\0\0\x04host\x04test\0\0\x01\0\x01";
            input[24] = kind;
            let mut packet = Packet::parse(&input).unwrap().into_reply();
            packet.set_flags(PacketFlag::RECURSION_AVAILABLE);
            let addr = if kind == 1 {
                RData::A(Ipv4Addr::LOCALHOST.into())
            } else {
                RData::AAAA(std::net::Ipv6Addr::LOCALHOST.into())
            };
            let record = ResourceRecord::new(packet.questions[0].qname.clone(), CLASS::IN, 300, addr);
            packet.answers.push(record.clone());
            let raw = packet.build_bytes_vec_compressed().unwrap();
            let offset = address_ttl_offset(&packet, &raw).unwrap();
            packet.answers.push(record);
            assert!(address_ttl_offset(&packet, &packet.build_bytes_vec_compressed().unwrap()).is_none());
            packet.answers.pop();
            let mut trailing = raw.clone();
            trailing.push(0);
            assert!(address_ttl_offset(&packet, &trailing).is_none());
            let key = ("host.test".into(), kind as u16, 0);
            let until = Instant::now() + Duration::from_secs(20);
            c.dns.pool.write().unwrap().cache_packet(key.clone(), raw.into(), until, Some(offset));
            let mut query = input;
            query[..2].copy_from_slice(&[0x45, 0x67]);
            let expected = answer(&c, &query).await.unwrap();
            let got = local_reply(&c, &query, &mut name, &mut scratch).unwrap();
            assert_eq!(got, expected);
            let parsed = Packet::parse(got).unwrap();
            assert_eq!(parsed.id(), 0x4567);
            assert!(parsed.answers[0].ttl <= 20);
            c.dns.pool.write().unwrap().wire_cache.get_mut(&key).unwrap().expires = Instant::now();
            assert!(local_reply(&c, &query, &mut name, &mut scratch).is_none());
            c.dns.pool.write().unwrap().wire_cache.get_mut(&key).unwrap().expires = until;
        }
        let q = b"\x12\x34\x01\0\0\x01\0\0\0\0\0\0\x04host\x04test\0\0\x01\0\x01";
        c.reload_rules(&json!(["MATCH,REJECT"])).unwrap();
        assert!(local_reply(&c, q, &mut name, &mut scratch).is_none());
        assert_eq!(answer(&c, q).await.unwrap()[3] & 15, 5);
        c.reload_rules(&json!(["MATCH,DIRECT"])).unwrap();
        c.dns.clear_cache();
        assert!(local_reply(&c, q, &mut name, &mut scratch).is_none());
    }

    #[tokio::test]
    async fn fake_fast_path_matches_codec() {
        let c = Config::read(
            &json!({"proxies":[],"rules":["DOMAIN,deny.test,REJECT","MATCH,DIRECT"],
            "dns":{"enable":true,"enhanced-mode":"fake-ip"}}),
        )
        .unwrap();
        let mut endpoint = Endpoint { host: String::new(), port: 53 };
        let mut msg = [0u8; 512];
        let query =
            b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x04Host\x04test\x00\x00\x01\x00\x01";
        for rd in [0, 1] {
            msg[..query.len()].copy_from_slice(query);
            msg[2] = rd;
            for qtype in [1, 28, 64, 65] {
                msg[query.len() - 3] = qtype;
                let request = &msg[..query.len()];
                let reference = answer(&c, request).await.unwrap();
                let mut scratch = [0; 287];
                let reply = local_reply(&c, request, &mut endpoint, &mut scratch).unwrap();
                assert_eq!(reply, reference);
            }
        }
        assert_eq!(c.dns.metrics()["fakeAllocs"], 1);
        let mut scratch = [0; 287];
        for host in [b"\x04host\x05local".as_slice(), b"\x04deny\x04test", b"\x03123\x0245"] {
            let mut input = query[..12].to_vec();
            input.extend_from_slice(host);
            input.extend_from_slice(&[0, 0, 1, 0, 1]);
            assert!(local_reply(&c, &input, &mut endpoint, &mut scratch).is_none());
        }
        let mut extended = query.to_vec();
        extended[11] = 1;
        extended.extend_from_slice(&[0, 0, 41, 4, 0, 0, 0, 0, 0, 0, 0]);
        assert!(local_reply(&c, &extended, &mut endpoint, &mut scratch).is_none());
        for i in [2, 3, 5, 7, 11, 12, 16, query.len() - 3, query.len() - 1] {
            msg[..query.len()].copy_from_slice(query);
            msg[i] = 0xff;
            assert!(fast_reply(&c, &mut msg, query.len(), &mut endpoint).is_none());
        }
        msg[..query.len()].copy_from_slice(query);
        msg[13..17].copy_from_slice(b"deny");
        assert!(fast_reply(&c, &mut msg, query.len(), &mut endpoint).is_none());
        assert_eq!(answer(&c, &msg[..query.len()]).await.unwrap()[3] & 15, 5);
    }

    #[test]
    fn filter_matching() {
        assert!(matches_pattern("printer.lan", "*.lan"));
        assert!(!matches_pattern("lan", "*.lan"));
        assert!(matches_pattern("example.org", "+.example.org"));
        assert!(matches_pattern("a.example.org", "+.example.org"));
        assert!(matches_pattern("time.windows.com", "time.*.com"));
        assert!(matches_pattern("captive.apple.com", "captive.apple.com"));
        assert!(!matches_pattern("localhost", "*.local"));
    }

    // Optional fixture: never install a test CA or persist the ephemeral private key.
    #[tokio::test]
    #[ignore = "requires the OpenSSL CLI for a one-day localhost identity"]
    async fn doh_tls_loopback_pool_reuses_single_tls_h2_connection() {
        use std::sync::atomic::AtomicUsize;
        use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
        use tokio_rustls::rustls::{ClientConfig, RootCertStore, ServerConfig};
        use tokio_rustls::{TlsAcceptor, TlsConnector};
        let output = std::process::Command::new(
            std::env::var_os("OPENSSL").unwrap_or_else(|| "openssl".into()))
            .args(["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                "-nodes", "-keyout", "-", "-out", "-", "-days", "1", "-subj", "/CN=localhost",
                "-addext", "subjectAltName=IP:127.0.0.1,DNS:localhost",
                "-addext", "basicConstraints=critical,CA:FALSE"])
            .output().unwrap();
        assert!(output.status.success());
        let cert = CertificateDer::from_pem_slice(&output.stdout).unwrap();
        let key = PrivateKeyDer::from_pem_slice(&output.stdout).unwrap();
        let mut roots = RootCertStore::empty();
        roots.add(cert.clone()).unwrap();
        let mut server = ServerConfig::builder().with_no_client_auth()
            .with_single_cert(vec![cert], key).unwrap();
        let mut client = ClientConfig::builder().with_root_certificates(roots).with_no_client_auth();
        server.alpn_protocols = vec![b"h2".to_vec()];
        client.alpn_protocols = server.alpn_protocols.clone();
        let listener = Arc::new(TcpListener::bind("127.0.0.1:0").await.unwrap());
        let addr = listener.local_addr().unwrap();
        let connects = Arc::new(AtomicUsize::new(0));
        let served = Arc::new(AtomicUsize::new(0));
        let srv = {
            let listener = listener.clone();
            let connects = connects.clone();
            let served = served.clone();
            let acceptor = TlsAcceptor::from(Arc::new(server));
            tokio::spawn(async move {
                let mut tasks = Vec::new();
                while let Ok((tcp, _)) = listener.accept().await {
                    connects.fetch_add(1, Relaxed);
                    let acceptor = acceptor.clone();
                    let served = served.clone();
                    tasks.push(tokio::spawn(async move {
                        let tls = acceptor.accept(tcp).await.unwrap();
                        assert_eq!(tls.get_ref().1.alpn_protocol(), Some(&b"h2"[..]));
                        let mut conn = h2::server::handshake(tls).await.unwrap();
                        while let Some(Ok((req, mut respond))) = conn.accept().await {
                            assert_eq!(req.headers()["content-type"], "application/dns-message");
                            let mut body = req.into_body();
                            let mut received = Vec::new();
                            while let Some(chunk) = body.data().await {
                                let chunk = chunk.unwrap();
                                let _ = body.flow_control().release_capacity(chunk.len());
                                received.extend_from_slice(&chunk);
                            }
                            served.fetch_add(1, Relaxed);
                            let mut reply = received;
                            if reply.len() >= 4 {
                                reply[2..4].copy_from_slice(&[0x81, 0x80]);
                            }
                            let response = http::Response::builder().status(200)
                                .header("content-type", "application/dns-message").body(()).unwrap();
                            respond.send_response(response, false).unwrap()
                                .send_data(bytes::Bytes::from(reply), true).unwrap();
                        }
                    }));
                }
                for t in tasks {
                    let _ = t.await;
                }
            })
        };
        let connector = TlsConnector::from(Arc::new(client));
        let uri: http::Uri = format!("https://127.0.0.1:{}/dns-query", addr.port()).parse().unwrap();
        let q = |tag: u8| {
            let mut v = vec![0u8; 24];
            v[0..2].copy_from_slice(&[0, tag]);
            v[2..4].copy_from_slice(&[1, 0]);
            v
        };
        let pool = DohPool { connector: Some(connector.clone()), ..Default::default() };
        let r1 = pool.exchange_pooled(&uri, &q(1), 0).await.unwrap();
        assert_eq!(r1[1], 1);
        let r2 = pool.exchange_pooled(&uri, &q(2), 0).await.unwrap();
        assert_eq!(r2[1], 2);
        let q3 = q(3);
        let q4 = q(4);
        let (r3, r4) = tokio::join!(
            pool.exchange_pooled(&uri, &q3, 0),
            pool.exchange_pooled(&uri, &q4, 0),
        );
        assert_eq!(r3.unwrap()[1], 3);
        assert_eq!(r4.unwrap()[1], 4);
        assert_eq!(connects.load(Relaxed), 1);
        assert_eq!(served.load(Relaxed), 4);
        // Separate pool with 3 concurrent cold-start queries: single-flight dials exactly once.
        let pool2 = DohPool { connector: Some(connector), ..Default::default() };
        let q5 = q(5);
        let q6 = q(6);
        let q7 = q(7);
        let (a, b, c) = tokio::join!(
            pool2.exchange_pooled(&uri, &q5, 0),
            pool2.exchange_pooled(&uri, &q6, 0),
            pool2.exchange_pooled(&uri, &q7, 0),
        );
        assert_eq!(a.unwrap()[1], 5);
        assert_eq!(b.unwrap()[1], 6);
        assert_eq!(c.unwrap()[1], 7);
        assert_eq!(connects.load(Relaxed), 2);
        assert_eq!(served.load(Relaxed), 7);
        drop(pool);
        drop(pool2);
        srv.abort();
        let _ = srv.await;
    }

    #[tokio::test]
    async fn doh_requires_dns_media_type_status_and_bounded_body() {
        for invalid in ["https://user:pass@example.org/dns-query", "https://host/", "http://host/dns-query"] {
            assert!(parse_upstream(invalid).is_none());
        }
        for (status, mime, size, ok) in [
            (200, "application/dns-message", 24, true),
            (302, "application/dns-message", 24, false),
            (200, "text/html", 24, false),
            (200, "application/dns-message", 4097, false),
        ] {
            let (client, server) = tokio::io::duplex(16384);
            let job = tokio::spawn(async move {
                let mut conn = h2::server::handshake(server).await.unwrap();
                let (req, mut reply) = conn.accept().await.unwrap().unwrap();
                assert_eq!(req.method(), "POST");
                assert_eq!(req.uri().path(), "/dns-query");
                let response = http::Response::builder().status(status)
                    .header("content-type", mime).body(()).unwrap();
                let mut stream = reply.send_response(response, false).unwrap();
                stream.send_data(bytes::Bytes::from(vec![3; size]), true).unwrap();
                let _ = conn.accept().await;
            });
            let uri = "https://resolver.example/dns-query".parse().unwrap();
            let result = timeout(Duration::from_secs(2), doh_exchange(Box::new(client), uri, &[1; 24])).await.unwrap();
            assert_eq!(result.is_ok(), ok);
            job.await.unwrap();
        }
    }

    #[test]
    fn fake_ip_preserves_live_leases() {
        let r = Resolver::new(&json!({
            "enable": true,
            "listen": "127.0.0.1:1053",
            "enhanced-mode": "fake-ip",
            "fake-ip-range": "198.18.0.0/24"
        }))
        .unwrap();
        for i in 0..254 {
            let ip = r.allocate(&format!("d{i}.example.test")).unwrap();
            assert!(ip.is_ipv4());
        }
        assert!(r.allocate("d399.example.test").is_err());
        let first = r.allocate("d0.example.test").unwrap();
        r.pool
            .write()
            .unwrap()
            .hosts
            .get_mut("d1.example.test")
            .unwrap()
            .at -= Duration::from_secs(301);
        assert!(r.allocate("d399.example.test").is_ok());
        assert_eq!(r.allocate("d0.example.test").unwrap(), first);
        let last_ip = r.allocate("d399.example.test").unwrap();
        let mut ep = Endpoint::new(&last_ip.to_string(), 443).unwrap();
        r.restore(&mut ep).unwrap();
        assert_eq!(ep.host, "d399.example.test");
    }

    #[tokio::test]
    async fn doh_pool_reuses_single_h2_connection() {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let srv = tokio::spawn(async move {
            let mut h2_srv = h2::server::handshake(server_io).await.unwrap();
            let mut served = 0usize;
            while let Some(Ok((req, mut respond))) = h2_srv.accept().await {
                served += 1;
                let mut body = req.into_body();
                let mut req_bytes = Vec::new();
                while let Some(Ok(chunk)) = body.data().await {
                    let _ = body.flow_control().release_capacity(chunk.len());
                    req_bytes.extend_from_slice(&chunk);
                }
                let resp = http::Response::builder()
                    .status(200)
                    .header("content-type", "application/dns-message")
                    .body(())
                    .unwrap();
                let mut send = respond.send_response(resp, false).unwrap();
                send.send_data(bytes::Bytes::from(req_bytes), true).unwrap();
                if served == 5 {
                    break;
                }
            }
            h2_srv.graceful_shutdown();
            let _ = h2_srv.accept().await;
            served
        });

        let pool = DohPool::default();
        let slot = pool.slot(("resolver.example".into(), 443, 0));
        let uri: http::Uri = "https://resolver.example/dns-query".parse().unwrap();
        let r1 = pool
            .store_and_exchange(&slot, Box::new(client_io), uri.clone(), &[1u8; 20])
            .await
            .unwrap();
        assert_eq!(r1, vec![1u8; 20]);
        for tag in [2u8, 3u8] {
            let cached = slot.lock().await.clone().expect("cached h2 client");
            let mut ready = cached.sender.ready().await.unwrap();
            let r = doh_send_on(&mut ready, uri.clone(), &[tag; 20]).await.unwrap();
            assert_eq!(r, vec![tag; 20]);
        }
        let send = |tag: u8| {
            let uri = uri.clone();
            let slot = slot.clone();
            async move {
                let cached = slot.lock().await.clone().expect("cached h2 client");
                let mut ready = cached.sender.ready().await.unwrap();
                doh_send_on(&mut ready, uri, &[tag; 20]).await.unwrap()
            }
        };
        let (r4, r5) = tokio::join!(send(4), send(5));
        assert_eq!(r4, vec![4u8; 20]);
        assert_eq!(r5, vec![5u8; 20]);
        // A GOAWAY must evict the cached sender without a subsequent lookup.
        timeout(Duration::from_secs(3), async {
            while slot.lock().await.is_some() {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            assert_eq!(srv.await.unwrap(), 5);
        }).await.unwrap();
    }
}
