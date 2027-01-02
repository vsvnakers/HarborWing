//! Indexed, priority-exact rule engine.
//! Preserves exact first-match semantics while matching exact domains, suffixes,
//! and ports in O(1)/O(labels) and parsing IP addresses at most once per lookup.
use crate::{
    bad,
    geo::{self, GeoIpTag, GeoSiteTag},
    Endpoint,
};
use ipnet::IpNet;
use serde_json::Value;
use std::{
    collections::HashMap,
    io,
    net::IpAddr,
    sync::{
        atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering},
        Arc, Mutex, RwLock,
    },
    time::{Duration, Instant},
};

const FAILOVER_COOLDOWN_SECS: u64 = 300;
const FAILOVER_MAX_ENTRIES: usize = 2048;

const FAILURE_WINDOW: Duration = Duration::from_secs(45);
const OPEN_SECS: u64 = 15;

#[derive(Default)]
struct Health {
    last_failure: Option<Instant>,
    open_until: Option<Instant>,
    probes: std::sync::Weak<()>,
    opens: u8,
    generation: u64,
}

// An in-flight wave shares a generation. A late failure from that wave cannot
// evict a replacement session or trigger N strikes for N multiplexed streams.
pub struct Attempt {
    pub index: usize,
    pub started: Instant,
    generation: u64,
    pub network: u64,
    probe: Option<Arc<()>>,
    needs_recovery: bool,
}

// Milliseconds of latency, variation and a decaying failure penalty.
// Preserve policy ordering: compare quality only among equally eligible peers.
struct Quality {
    mean: u64,
    jitter: u64,
    penalty: u64,
    until: Instant,
}

impl Quality {
    fn cost(&self) -> u64 {
        self.mean + self.jitter + self.penalty
    }
}

#[derive(Default)]
struct NodeStatus {
    health: Health,
    quality: Option<Quality>,
}

struct Cooldown {
    until: Instant,
    target: Option<TargetRetry>,
}

// Only redundant TCP fallback attempts are gated. A new connection always
// gets its first allowed dial, including while an alternate is half open.
struct TargetRetry {
    port: u16,
    last: Instant,
    waves: u8,
    probe: std::sync::Weak<()>,
}

impl TargetRetry {
    fn delay(&self) -> Duration {
        Duration::from_millis(250 << self.waves.saturating_sub(2).min(3))
    }
}

#[derive(Default)]
struct Cooling {
    hosts: HashMap<String, HashMap<usize, Cooldown>>,
    len: usize,
}

impl Cooling {
    fn remove(&mut self, host: &str, index: usize) {
        if let Some(entries) = self.hosts.get_mut(host) {
            if entries.remove(&index).is_some() {
                self.len -= 1;
            }
            if entries.is_empty() {
                self.hosts.remove(host);
            }
        }
    }

    fn entry(&mut self, host: &str, index: usize, until: Instant) -> &mut Cooldown {
        if self.len == FAILOVER_MAX_ENTRIES
            && !self.hosts.get(host).is_some_and(|m| m.contains_key(&index))
        {
            let oldest = self.hosts.iter()
                .flat_map(|(h, m)| m.iter().map(move |(&i, c)| (h, i, c.until)))
                .min_by_key(|entry| entry.2)
                .map(|(h, i, _)| (h.clone(), i));
            if let Some((h, i)) = oldest {
                self.remove(&h, i);
            }
        }
        if !self.hosts.contains_key(host) {
            self.hosts.insert(host.to_owned(), HashMap::new());
        }
        let entries = self.hosts.get_mut(host).unwrap();
        entries.entry(index).or_insert_with(|| {
            self.len += 1;
            Cooldown { until, target: None }
        })
    }
}

/// Per-host bad-node short-term cooldown memory so requests that failed on one proxy IP
/// immediately route around it for 5 minutes without stalling other hosts.
#[derive(Default)]
pub struct FailoverMemory {
    nodes: Box<[Mutex<NodeStatus>]>,
    network: AtomicU64,
    pub opened: AtomicU64,
    pub coalesced: AtomicU64,
    cooling: RwLock<Cooling>,
    cooling_count: AtomicUsize,
    pub suppressed_retries: AtomicU64,
    pub attempts: AtomicU64,
    pub recovered: AtomicU64,
}

impl FailoverMemory {
    pub(crate) fn new(count: usize) -> Self {
        Self {
            nodes: (0..count).map(|_| Mutex::default()).collect(),
            ..Self::default()
        }
    }

    pub fn clear(&self) {
        // Always acquire cooling before any node locks.
        let mut cooling = self.cooling.write().unwrap();
        let mut nodes: Vec<_> = self.nodes.iter().map(|n| n.lock().unwrap()).collect();
        self.network.fetch_add(1, Ordering::Relaxed);
        for state in &mut nodes {
            **state = NodeStatus::default();
        }
        *cooling = Cooling::default();
        self.cooling_count.store(0, Ordering::Release);
    }

    pub fn observe(&self, attempt: &Attempt, elapsed: Duration) {
        let ms = elapsed.as_millis().clamp(1, 6000) as u64;
        let now = Instant::now();
        let mut node = self.nodes[attempt.index].lock().unwrap();
        if attempt.network != self.network.load(Ordering::Relaxed) { return; }
        let old = node.quality.as_ref().filter(|q| q.until > now);
        let (mean, jitter, penalty) = old.map_or((ms, 0, 0), |q| (
            (3 * q.mean + ms) / 4,
            (3 * q.jitter + q.mean.abs_diff(ms)) / 4,
            3 * q.penalty / 4,
        ));
        node.quality = Some(Quality { mean, jitter, penalty, until: now + Duration::from_secs(300) });
    }

    #[cfg(test)]
    pub fn is_cooling(&self, host: &str, idx: usize) -> bool {
        let now = Instant::now();
        let map = self.cooling.read().unwrap();
        map.hosts.get(host).and_then(|m| m.get(&idx)).is_some_and(|c| c.until > now)
    }

    pub fn begin(&self, index: usize, strict: bool) -> Option<Attempt> {
        let mut node = self.nodes.get(index)?.lock().unwrap();
        let state = &mut node.health;
        let started = Instant::now();
        let mut probe = None;
        if let Some(until) = state.open_until {
            if (!strict && until > started) || state.probes.upgrade().is_some() {
                return None;
            }
            // Dropping a cancelled dial releases the half-open slot.
            let lease = Arc::new(());
            state.probes = Arc::downgrade(&lease);
            probe = Some(lease);
        }
        Some(Attempt {
            index,
            started,
            generation: state.generation,
            network: self.network.load(Ordering::Relaxed),
            probe,
            needs_recovery: state.last_failure.is_some() || state.open_until.is_some(),
        })
    }

    pub fn success(&self, host: &str, attempt: &Attempt) {
        // A later strike advances generation, so a clean attempt can never
        // repair a failure that occurred after it began.
        let cooled = self.cooling_count.load(Ordering::Acquire) != 0
            && self.cooling.read().unwrap().hosts.get(host).is_some_and(|m| m.contains_key(&attempt.index));
        if !attempt.needs_recovery && !cooled {
            return;
        }
        // Recheck both generations under the locks before removing a cooldown.
        let cooling = cooled.then(|| self.cooling.write().unwrap());
        let mut node = self.nodes[attempt.index].lock().unwrap();
        if attempt.network != self.network.load(Ordering::Relaxed) {
            return;
        }
        let state = &mut node.health;
        if state.generation != attempt.generation {
            return;
        }
        if state.last_failure.is_some() || state.open_until.is_some() {
            *state = Health {
                generation: state.generation.wrapping_add(1),
                ..Health::default()
            };
        }
        if let Some(mut cooling) = cooling {
            cooling.remove(host, attempt.index);
            self.cooling_count.store(cooling.len, Ordering::Release);
        }
    }

    fn strike(&self, attempt: &Attempt) -> bool {
        let mut node = self.nodes[attempt.index].lock().unwrap();
        if attempt.network != self.network.load(Ordering::Relaxed) {
            return false;
        }
        if node.health.generation != attempt.generation {
            self.coalesced.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        // Apply the quality penalty under the same generation check as the
        // strike. A burst on one broken transport produces one penalty.
        let now = Instant::now();
        let old = node.quality.as_ref().filter(|q| q.until > now);
        let (mean, jitter, penalty) = old.map_or((1000, 0, 1500), |q| {
            (q.mean, q.jitter, (q.penalty + 1500).min(6000))
        });
        node.quality = Some(Quality { mean, jitter, penalty, until: now + Duration::from_secs(300) });
        let state = &mut node.health;
        state.generation = state.generation.wrapping_add(1);
        let repeat = state
            .last_failure
            .replace(now)
            .is_some_and(|last| now.duration_since(last) < FAILURE_WINDOW);
        if state.open_until.is_none() && !repeat {
            return false;
        }
        let seconds = OPEN_SECS << state.opens.min(3);
        state.opens = state.opens.saturating_add(1);
        state.open_until = Some(now + Duration::from_secs(seconds));
        self.opened.fetch_add(1, Ordering::Relaxed);
        true
    }

    pub fn open_count(&self) -> usize {
        self.nodes.iter()
            .filter(|n| n.lock().unwrap().health.open_until.is_some())
            .count()
    }

    #[cfg(test)]
    fn mark_bad(&self, host: &str, idx: usize) {
        self.cool(host, idx, self.network.load(Ordering::Relaxed));
    }

    pub fn cool(&self, host: &str, idx: usize, network: u64) {
        self.cool_target(host, idx, network, None);
    }

    pub fn target_failure(&self, d: &Endpoint, attempt: &Attempt) {
        self.cool_target(&d.host, attempt.index, attempt.network, Some((d.port, attempt.started)));
    }

    fn cool_target(&self, host: &str, idx: usize, network: u64, failure: Option<(u16, Instant)>) {
        let mut map = self.cooling.write().unwrap();
        if network != self.network.load(Ordering::Relaxed) {
            return;
        }
        let now = Instant::now();
        let until = now + Duration::from_secs(FAILOVER_COOLDOWN_SECS);
        let entry = map.entry(host, idx, until);
        entry.until = until;
        if let Some((port, started)) = failure {
            match &mut entry.target {
                Some(t) if t.port == port && now.duration_since(t.last) < FAILURE_WINDOW => {
                    // Count one wave, not every stream in a concurrent burst.
                    if started > t.last && (t.waves == 1 || now.duration_since(t.last) >= t.delay()) {
                        t.waves = t.waves.saturating_add(1);
                        t.last = now;
                    }
                }
                _ => entry.target = Some(TargetRetry {
                    port, last: now, waves: 1, probe: std::sync::Weak::new(),
                }),
            }
        }
        self.cooling_count.store(map.len, Ordering::Release);
    }

    pub fn allow_target_retry(&self, d: &Endpoint, attempt: &mut Attempt) -> bool {
        let mut map = self.cooling.write().unwrap();
        let Some(t) = map.hosts.get_mut(&d.host).and_then(|m| m.get_mut(&attempt.index))
            .and_then(|c| c.target.as_mut()) else { return true };
        if t.port != d.port || t.last.elapsed() >= FAILURE_WINDOW
            || attempt.network != self.network.load(Ordering::Relaxed)
        {
            return true;
        }
        if (t.waves >= 2 && t.last.elapsed() < t.delay()) || t.probe.strong_count() > 0 {
            self.suppressed_retries.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        // Both probe slots expire when this same attempt is dropped.
        t.probe = Arc::downgrade(attempt.probe.get_or_insert_with(|| Arc::new(())));
        true
    }

    #[cfg(test)]
    fn mark_good(&self, host: &str, idx: usize) {
        self.success(host, &self.begin(idx, true).unwrap());
    }

    // Scan the full allowed set, retaining only the best four. A recently
    // tried destination moves behind older failures; no fixed list prefix.
    fn candidates(
        &self,
        host: &str,
        primary: usize,
        eligible: &[usize],
        peers: &[usize],
        regional: bool,
    ) -> Vec<usize> {
        let now = Instant::now();
        let cooling = (self.cooling_count.load(Ordering::Acquire) != 0)
            .then(|| self.cooling.read().unwrap());
        let entries = cooling.as_ref().and_then(|c| c.hosts.get(host));
        let mut best = Vec::with_capacity(4);
        for &idx in eligible {
            let preferred = idx == primary || peers.binary_search(&idx).is_ok();
            if regional && !preferred {
                continue;
            }
            let stale = entries.and_then(|m| m.get(&idx)).map(|c| c.until).filter(|&until| until > now);
            let node = self.nodes[idx].lock().unwrap();
            let state = &node.health;
            let open = state.open_until
                .is_some_and(|until| until > now || state.probes.strong_count() > 0);
            let cost = node.quality.as_ref()
                .filter(|q| q.until > now)
                .map_or(1000, Quality::cost);
            drop(node);
            let rank = (open, stale, idx != primary, !preferred, cost, idx);
            let pos = best.partition_point(|entry| entry < &rank);
            if pos < 4 {
                if best.len() == 4 {
                    best.pop();
                }
                best.insert(pos, rank);
            }
        }
        best.into_iter().map(|entry| entry.5).collect()
    }
}

#[derive(Clone, Debug)]
pub struct TunConfig {
    pub enable: bool,
    pub device: String,
    pub mtu: usize,
    pub auto_route: bool,
    pub dns_hijack: bool,
    #[cfg(target_os = "macos")]
    pub system_dns: Vec<std::net::IpAddr>,
}

impl Default for TunConfig {
    fn default() -> Self {
        Self {
            enable: false,
            device: "HarborWing".into(),
            mtu: 1500,
            auto_route: true,
            dns_hijack: true,
            #[cfg(target_os = "macos")]
            system_dns: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Hash, Eq)]
pub enum Exit {
    Direct,
    Reject,
    Node(usize),
    Pinned(usize),
    Regional(usize),
    Ai(usize),
    Group,
}

impl Exit {
    pub(crate) fn chain(self) -> String {
        match self {
            Self::Node(i) | Self::Pinned(i) | Self::Regional(i) | Self::Ai(i) => format!("N{i}"),
            Self::Direct => "DIRECT".into(),
            Self::Reject => "REJECT".into(),
            Self::Group => "GROUP".into(),
        }
    }

    pub(crate) fn policy(self) -> &'static str {
        match self {
            Self::Ai(_) => "ai",
            Self::Regional(_) => "region",
            Self::Pinned(_) => "pinned",
            Self::Node(_) | Self::Group => "proxy",
            Self::Direct => "direct",
            Self::Reject => "block",
        }
    }
}

enum SpecialMatch {
    All,
    Local,
    Keyword(String),
    NetworkProto(bool), // true = udp, false = tcp
    ProcessName(String),
    GeoIp(GeoIpTag, bool), // (tag, allow_dns_resolve)
    GeoSite(GeoSiteTag),
}

struct SpecialRule {
    prio: usize,
    matcher: SpecialMatch,
    exit: Exit,
    kind: &'static str,
}

const MAX_GEO_DNS_CACHE: usize = 1024;

pub struct Config {
    pub port: u16,
    pub(crate) owners: crate::process::Resolver,
    pub dns: crate::dns::Resolver,
    pub tun: TunConfig,
    pub outbound_if: Arc<AtomicU32>,
    pub hy2: crate::hysteria2::Hy2Pool,
    pub grpc: crate::grpc::GrpcPool,
    pub fallback: bool,
    pub failover: Arc<FailoverMemory>,
    ai_nodes: Vec<usize>,
    eligible: Vec<usize>,
    udp_nodes: Vec<usize>,
    node_peers: Vec<Arc<[usize]>>,
    pub nodes: Vec<Value>,
    rules: RwLock<Rules>,
    geo_dns_cache: Mutex<HashMap<String, (Instant, Vec<IpAddr>)>>,
    has_group: bool,
    active: AtomicUsize,
}

fn index(s: &str, count: usize) -> io::Result<usize> {
    s.strip_prefix('N')
        .and_then(|v| v.parse().ok())
        .filter(|&v| v < count)
        .ok_or_else(bad)
}

impl Config {
    pub fn read(data: &Value) -> io::Result<Self> {
        if data["allow-lan"] == true {
            return Err(bad());
        }
        let mut tun = TunConfig::default();
        if let Some(tv) = data.get("tun") {
            if tv["enable"] == true {
                tun.enable = true;
                if let Some(dev) = tv["device"]
                    .as_str()
                    .filter(|s| !s.is_empty() && s.len() <= 64)
                {
                    tun.device = dev.to_string();
                }
                if let Some(m) = tv["mtu"].as_u64() {
                    tun.mtu = (m as usize).clamp(1280, 9000);
                }
                tun.auto_route = tv["auto-route"].as_bool().unwrap_or(true);
                #[cfg(target_os = "macos")]
                if let Some(servers) = tv["system-dns"].as_array() {
                    for server in servers {
                        tun.system_dns.push(server.as_str().ok_or_else(bad)?.parse().map_err(|_| bad())?);
                    }
                }
                tun.dns_hijack = match tv.get("dns-hijack") {
                    Some(Value::Array(arr)) => !arr.is_empty(),
                    Some(Value::Bool(b)) => *b,
                    _ => true,
                };
            }
        }
        let port = match data.get("mixed-port") {
            None => 0,
            Some(v) => v
                .as_u64()
                .filter(|p| (1..=65535).contains(p))
                .ok_or_else(bad)? as u16,
        };
        let nodes = data["proxies"].as_array().ok_or_else(bad)?.clone();
        for (i, n) in nodes.iter().enumerate() {
            if n["name"] != format!("N{i}") {
                return Err(bad());
            }
            if n["type"] == "disabled" {
                continue;
            }
            if !matches!(
                    n["type"].as_str(),
                    Some("http" | "socks5" | "ss" | "vmess" | "vless" | "trojan" | "hysteria2")
                )
                || (n["type"] == "trojan"
                    && n["tls"] == false
                    && !matches!(n["server"].as_str(), Some("127.0.0.1" | "::1")))
                || n["skip-cert-verify"] == true
                || n["server"].as_str().is_none()
                || !matches!(n["port"].as_u64(), Some(1..=65535))
            {
                return Err(bad());
            }
            if let Some(net) = n["network"].as_str() {
                if !matches!(net, "tcp" | "ws" | "grpc" | "httpupgrade") {
                    return Err(bad());
                }
            }
            if let Some(fp) = n["fingerprint"].as_str().filter(|s| !s.is_empty()) {
                crate::upstream::parse_sha256_fingerprint(fp)?;
            }
            if n["type"] == "hysteria2" {
                if n["password"].as_str().filter(|s| !s.is_empty()).is_none() {
                    return Err(bad());
                }
                if let Some(obfs) = n["obfs"].as_str().filter(|s| !s.is_empty()) {
                    if obfs != "salamander"
                        || n["obfs-password"]
                            .as_str()
                            .filter(|s| !s.is_empty())
                            .is_none()
                    {
                        return Err(bad());
                    }
                }
                if !n["ports"].is_null() {
                    crate::hysteria2::parse_port_ranges(&n["ports"])?;
                }
            }
            if n.get("reality-opts").is_some() {
                if n["type"] != "vless" {
                    return Err(bad());
                }
                let server = n["server"].as_str().ok_or_else(bad)?;
                if crate::reality::RealityOptions::from_node(n, server, None)?.is_none() {
                    return Err(bad());
                }
            }
            if let Some(flow) = n["flow"].as_str().filter(|s| !s.is_empty()) {
                if n["type"] != "vless"
                    || !matches!(flow, "xtls-rprx-vision" | "xtls-rprx-vision-udp443")
                    || n.get("reality-opts").is_none()
                    || n["network"].as_str().unwrap_or("tcp") != "tcp"
                {
                    return Err(bad());
                }
            }
        }
        let group = data["proxy-groups"][0]["proxies"][0].as_str();
        let active_idx = match group {
            Some(s) => index(s, nodes.len())?,
            None => 0,
        };
        if let Some(n) = nodes.get(active_idx) {
            if group.is_some() && n["type"] == "disabled" {
                return Err(bad());
            }
        }
        let active = AtomicUsize::new(active_idx);

        // Display names are replaced with N<i> before reaching the core.
        // Only accept explicitly eligible, region-tagged nodes, even on reload.
        let ai_nodes: Vec<usize> = nodes
            .iter()
            .enumerate()
            .filter_map(|(i, node)| {
                let region = data["node-regions"].get(i)?.as_str()?;
                (node["type"] != "disabled"
                    && matches!(
                        region,
                        "US" | "JP" | "SG" | "TW" | "KR" | "UK" | "DE" | "CA" | "AU" | "EU"
                    )
                    && data["ai-eligible"].get(i)?.as_bool()?)
                .then_some(i)
            })
            .collect();
        let eligible: Vec<_> = (0..nodes.len())
            .filter(|&i| nodes[i]["type"] != "disabled")
            .collect();
        let udp_nodes = eligible
            .iter()
            .copied()
            .filter(|&i| nodes[i]["udp"] != false && nodes[i]["type"] != "http")
            .collect();
        let rules = Rules::compile(&data["rules"], nodes.len(), group.is_some(), &ai_nodes)?;
        let fallback = data["fallback"].as_bool().unwrap_or(false);
        // One shared list per region, including the primary (deduplicated when dialing).
        let mut node_peers = vec![Arc::<[usize]>::default(); nodes.len()];
        if let Some(tags) = data["node-regions"].as_array() {
            let mut regions: HashMap<&str, Vec<usize>> = HashMap::new();
            for (i, tag) in tags.iter().take(nodes.len()).enumerate() {
                if let Some(code) = tag.as_str().filter(|code| !code.is_empty()) {
                    regions.entry(code).or_default().push(i);
                }
            }
            for indices in regions.into_values() {
                let peers: Arc<[usize]> = indices.into();
                for &i in peers.iter() {
                    node_peers[i] = peers.clone();
                }
            }
        }
        let dns = crate::dns::Resolver::new(&data["dns"])?;
        let outbound_if = dns.outbound_if.clone();
        Ok(Self {
            port,
            failover: Arc::new(FailoverMemory::new(nodes.len())),
            owners: Default::default(),
            nodes,
            dns,
            tun,
            outbound_if,
            hy2: crate::hysteria2::Hy2Pool::default(),
            grpc: crate::grpc::GrpcPool::default(),
            fallback,
            node_peers,
            ai_nodes,
            eligible,
            udp_nodes,
            rules: RwLock::new(rules),
            geo_dns_cache: Mutex::new(HashMap::new()),
            has_group: group.is_some(),
            active,
        })
    }

    pub fn network_changed(&self) {
        crate::dialer::invalidate();
        self.dns.clear_cache();
        self.failover.clear();
        self.geo_dns_cache.lock().unwrap().clear();
        self.grpc.clear();
        self.hy2.clear();
    }

    pub fn failure(&self, host: &str, attempt: &Attempt, node_fault: bool) {
        if attempt.network != self.failover.network.load(Ordering::Relaxed) {
            return;
        }
        self.failover.cool(host, attempt.index, attempt.network);
        if node_fault && self.failover.strike(attempt) {
            self.grpc.evict_before(attempt.index, attempt.started);
            self.hy2.evict_before(attempt.index, attempt.started);
        }
    }

    #[cfg(test)]
    fn failed_node(&self, host: &str, idx: usize) {
        self.failure(host, &self.failover.begin(idx, true).unwrap(), true);
    }

    pub fn candidates(&self, host: &str, primary: usize, exit: Exit) -> Vec<usize> {
        self.transport_candidates(host, primary, exit, false)
    }

    pub fn transport_candidates(
        &self,
        host: &str,
        primary: usize,
        exit: Exit,
        udp: bool,
    ) -> Vec<usize> {
        let eligible = if udp { &self.udp_nodes } else { &self.eligible };
        if matches!(exit, Exit::Pinned(_)) || !self.fallback {
            return eligible
                .binary_search(&primary)
                .ok()
                .map(|_| primary)
                .into_iter()
                .collect();
        }
        let peers = match exit {
            Exit::Ai(_) => &self.ai_nodes[..],
            _ => self.peers_of(primary),
        };
        self.failover.candidates(
            host,
            primary,
            eligible,
            peers,
            matches!(exit, Exit::Regional(_) | Exit::Ai(_)),
        )
    }

    pub fn peers_of(&self, i: usize) -> &[usize] {
        self.node_peers.get(i).map(|v| v.as_ref()).unwrap_or(&[])
    }

    pub fn has_process_rules(&self) -> bool {
        self.rules.read().unwrap().has_proc_rules
    }

    pub fn reload_rules(&self, value: &Value) -> io::Result<()> {
        let next = Rules::compile(value, self.nodes.len(), self.has_group, &self.ai_nodes)?;
        if next.has_proc_rules {
            crate::process::check_access()?;
        }
        let old = std::mem::replace(&mut *self.rules.write().unwrap(), next);
        drop(old);
        Ok(())
    }

    pub fn active_index(&self) -> usize {
        self.active.load(Ordering::Relaxed)
    }

    pub fn select(&self, i: usize) -> bool {
        if i >= self.nodes.len() {
            return false;
        }
        self.active.store(i, Ordering::Relaxed);
        true
    }

    pub fn route(&self, d: &Endpoint) -> (Exit, &'static str) {
        self.route_full(d, false, None)
    }

    #[cfg(test)]
    pub fn route_proto(&self, d: &Endpoint, is_udp: bool) -> (Exit, &'static str) {
        self.route_full(d, is_udp, None)
    }

    async fn resolve_geo_ips(&self, host: &str) -> Vec<IpAddr> {
        let now = Instant::now();
        {
            let cache = self.geo_dns_cache.lock().unwrap();
            if let Some((exp, ips)) = cache.get(host) {
                if *exp > now {
                    return ips.clone();
                }
            }
        }
        let iface = self.outbound_if.load(Ordering::Relaxed);
        let ips = match tokio::time::timeout(
            Duration::from_millis(400),
            crate::dialer::lookup(host, iface),
        )
        .await
        {
            Ok(Ok((addrs, _ttl, _cached))) => addrs,
            _ => Vec::new(),
        };
        let ttl = if ips.is_empty() {
            Duration::from_secs(30)
        } else {
            Duration::from_secs(120)
        };
        let mut cache = self.geo_dns_cache.lock().unwrap();
        if cache.len() >= MAX_GEO_DNS_CACHE {
            cache.retain(|_, (exp, _)| *exp > now);
            if cache.len() >= MAX_GEO_DNS_CACHE {
                if let Some(k) = cache.keys().next().cloned() {
                    cache.remove(&k);
                }
            }
        }
        cache.insert(host.to_owned(), (now + ttl, ips.clone()));
        ips
    }

    pub async fn route_connection_async(
        &self,
        d: &Endpoint,
        udp: bool,
        src: std::net::SocketAddr,
        peer: Option<std::net::SocketAddr>,
    ) -> ((Exit, &'static str, usize), crate::process::Owner) {
        let (route, owner) = self.route_packet_async(d, udp, src, peer).await;
        let owner = match owner {
            Some(owner) => owner,
            None => self.owners.lookup(src, peer, false).await,
        };
        (route, owner)
    }

    // A UDP association still evaluates routing for every datagram. Only
    // monitoring (never a PROCESS-NAME decision) can wait for flow creation.
    pub(crate) async fn route_packet_async(
        &self,
        d: &Endpoint,
        udp: bool,
        src: std::net::SocketAddr,
        peer: Option<std::net::SocketAddr>,
    ) -> ((Exit, &'static str, usize), Option<crate::process::Owner>) {
        let has_proc = self.rules.read().unwrap().has_proc_rules;
        let owner = if has_proc {
            Some(self.owners.lookup(src, peer, true).await)
        } else {
            None
        };
        let name = owner.as_ref().and_then(crate::process::Owner::name);
        let (exit, kind, index, need_dns) = {
            let rules = self.rules.read().unwrap();
            let (p, e, k) = rules.lookup_with_ips(d, udp, name.map(String::as_str), None, &self.active);
            let need = rules
                .first_resolve_geoip
                .is_some_and(|gp| p > gp && d.host.parse::<IpAddr>().is_err());
            (e, k, p, need)
        };
        if !need_dns {
            return ((exit, kind, index), owner);
        }
        let ips = self.resolve_geo_ips(&d.host).await;
        if ips.is_empty() {
            return ((exit, kind, index), owner);
        }
        let (index2, exit2, kind2) =
            self.rules
                .read()
                .unwrap()
                .lookup_with_ips(d, udp, name.map(String::as_str), Some(&ips), &self.active);
        ((exit2, kind2, index2), owner)
    }

    #[cfg(test)]
    pub fn route_with_resolved_ips(
        &self,
        d: &Endpoint,
        is_udp: bool,
        process: Option<&str>,
        ips: &[IpAddr],
    ) -> (Exit, &'static str) {
        let (_, e, k) = self
            .rules
            .read()
            .unwrap()
            .lookup_with_ips(d, is_udp, process, Some(ips), &self.active);
        (e, k)
    }

    pub fn route_full(
        &self,
        d: &Endpoint,
        is_udp: bool,
        process: Option<&str>,
    ) -> (Exit, &'static str) {
        let (_, e, k) = self
            .rules
            .read()
            .unwrap()
            .lookup_with_ips(d, is_udp, process, None, &self.active);
        (e, k)
    }
}

// A rule is chosen by configuration order, not longest-prefix match.
// Store only populated masks, and binary-search their sorted network addresses.
type PrefixRows<T> = Vec<(T, usize, Exit)>;
struct PrefixIndex<T>(Vec<(T, PrefixRows<T>)>);

impl<T: Copy + Ord + std::ops::BitAnd<Output = T>> PrefixIndex<T> {
    fn compile(mut groups: HashMap<T, PrefixRows<T>>) -> Self {
        for entries in groups.values_mut() {
            entries.sort_unstable_by_key(|&(net, order, _)| (net, order));
            entries.dedup_by_key(|entry| entry.0);
            entries.shrink_to_fit();
        }
        Self(groups.into_iter().collect())
    }

    fn find(&self, address: T, mut best: usize) -> Option<(usize, Exit)> {
        let mut result = None;
        for (mask, rows) in &self.0 {
            let key = address & *mask;
            if let Ok(i) = rows.binary_search_by_key(&key, |row| row.0) {
                let (_, order, exit) = rows[i];
                if order < best {
                    best = order;
                    result = Some((order, exit));
                }
            }
        }
        result
    }
}

struct Rules {
    exact: HashMap<Box<str>, (usize, Exit)>,
    suffix: HashMap<Box<str>, (usize, Exit)>,
    ports: HashMap<u16, (usize, Exit)>,
    v4_nets: PrefixIndex<u32>,
    v6_nets: PrefixIndex<u128>,
    special: Vec<SpecialRule>,
    has_proc_rules: bool,
    first_resolve_geoip: Option<usize>,
}

impl Rules {
    fn compile(rules: &Value, count: usize, has_group: bool, ai_nodes: &[usize]) -> io::Result<Self> {
        let mut exact = HashMap::new();
        let mut suffix = HashMap::new();
        let mut ports = HashMap::new();
        let mut v4_nets = HashMap::<_, PrefixRows<u32>>::new();
        let mut v6_nets = HashMap::<_, PrefixRows<u128>>::new();
        let mut special = Vec::new();
        let mut has_proc_rules = false;
        let mut first_resolve_geoip: Option<usize> = None;

        let raw_rules = rules.as_array().ok_or_else(bad)?;
        let mut last_is_match = false;
        for (prio, rule) in raw_rules.iter().enumerate() {
            let raw = rule.as_str().ok_or_else(bad)?;
            let stripped = raw.strip_suffix(",no-resolve");
            let no_resolve = stripped.is_some();
            let (condition, action) = stripped.unwrap_or(raw).rsplit_once(',').ok_or_else(bad)?;
            let (kind, arg) = condition.split_once(',').unwrap_or((condition, ""));
            if arg.contains(',') || (kind == "MATCH" && condition != "MATCH")
                || (kind != "MATCH" && !condition.contains(',')) {
                return Err(bad());
            }
            let exit = match action {
                "DIRECT" => Exit::Direct,
                "REJECT" => Exit::Reject,
                "HarborWing" if has_group => Exit::Group,
                name if name.starts_with("AI:") => {
                    let i = index(&name[3..], count)?;
                    if ai_nodes.binary_search(&i).is_err() {
                        return Err(bad());
                    }
                    Exit::Ai(i)
                }
                name if name.starts_with("PIN:") => Exit::Pinned(index(&name[4..], count)?),
                name if name.starts_with("REGION:") => Exit::Regional(index(&name[7..], count)?),
                name => Exit::Node(index(name, count)?),
            };
            last_is_match = false;
            match [kind, arg] {
                ["MATCH", ""] => {
                    last_is_match = true;
                    special.push(SpecialRule {
                        prio,
                        matcher: SpecialMatch::All,
                        exit,
                        kind: "MATCH",
                    });
                }
                ["DOMAIN-REGEX", "^[^.]+$"] => {
                    special.push(SpecialRule {
                        prio,
                        matcher: SpecialMatch::Local,
                        exit,
                        kind: "DOMAIN-REGEX",
                    });
                }
                ["DOMAIN", v] => {
                    exact
                        .entry(v.to_ascii_lowercase().into_boxed_str())
                        .or_insert((prio, exit));
                }
                ["DOMAIN-SUFFIX", v] => {
                    suffix
                        .entry(v.to_ascii_lowercase().into_boxed_str())
                        .or_insert((prio, exit));
                }
                ["DOMAIN-KEYWORD", v] if !v.is_empty() => {
                    special.push(SpecialRule {
                        prio,
                        matcher: SpecialMatch::Keyword(v.to_ascii_lowercase()),
                        exit,
                        kind: "DOMAIN-KEYWORD",
                    });
                }
                ["DST-PORT", v] => {
                    let p: u16 = v.parse().map_err(|_| bad())?;
                    ports.entry(p).or_insert((prio, exit));
                }
                ["NETWORK", v] => {
                    let is_udp = match v.to_ascii_lowercase().as_str() {
                        "tcp" => false,
                        "udp" => true,
                        _ => return Err(bad()),
                    };
                    special.push(SpecialRule {
                        prio,
                        matcher: SpecialMatch::NetworkProto(is_udp),
                        exit,
                        kind: "NETWORK",
                    });
                }
                ["IP-CIDR" | "IP-CIDR6", v] => match v.parse::<IpNet>().map_err(|_| bad())? {
                    IpNet::V4(net) => v4_nets.entry(u32::from(net.netmask())).or_default()
                        .push((u32::from(net.network()), prio, exit)),
                    IpNet::V6(net) => v6_nets.entry(u128::from(net.netmask())).or_default()
                        .push((u128::from(net.network()), prio, exit)),
                },
                ["PROCESS-NAME", v] if !v.trim().is_empty() => {
                    has_proc_rules = true;
                    special.push(SpecialRule {
                        prio,
                        matcher: SpecialMatch::ProcessName(v.trim().to_ascii_lowercase()),
                        exit,
                        kind: "PROCESS-NAME",
                    });
                }
                ["GEOIP", v] => {
                    let tag = GeoIpTag::parse(v).ok_or_else(bad)?;
                    let allow_resolve = !no_resolve;
                    if allow_resolve && first_resolve_geoip.is_none() {
                        first_resolve_geoip = Some(prio);
                    }
                    special.push(SpecialRule {
                        prio,
                        matcher: SpecialMatch::GeoIp(tag, allow_resolve),
                        exit,
                        kind: "GEOIP",
                    });
                }
                ["GEOSITE", v] => {
                    let tag = GeoSiteTag::parse(v).ok_or_else(bad)?;
                    special.push(SpecialRule {
                        prio,
                        matcher: SpecialMatch::GeoSite(tag),
                        exit,
                        kind: "GEOSITE",
                    });
                }
                _ => return Err(bad()),
            }
        }
        if !last_is_match {
            return Err(bad());
        }
        Ok(Self {
            exact,
            suffix,
            ports,
            v4_nets: PrefixIndex::compile(v4_nets),
            v6_nets: PrefixIndex::compile(v6_nets),
            special,
            has_proc_rules,
            first_resolve_geoip,
        })
    }

    fn lookup_with_ips(
        &self,
        d: &Endpoint,
        is_udp: bool,
        process: Option<&str>,
        resolved_ips: Option<&[IpAddr]>,
        active: &AtomicUsize,
    ) -> (usize, Exit, &'static str) {
        let mut best: (usize, Exit, &'static str) = (usize::MAX, Exit::Reject, "REJECT");

        if let Some(&hit) = self.exact.get(d.host.as_str()) {
            if hit.0 < best.0 {
                best = (hit.0, hit.1, "DOMAIN");
            }
        }

        if !self.suffix.is_empty() {
            let mut rem = d.host.as_str();
            loop {
                if let Some(&hit) = self.suffix.get(rem) {
                    if hit.0 < best.0 {
                        best = (hit.0, hit.1, "DOMAIN-SUFFIX");
                    }
                }
                match rem.find('.') {
                    Some(dot) => rem = &rem[dot + 1..],
                    None => break,
                }
            }
        }

        if let Some(&hit) = self.ports.get(&d.port) {
            if hit.0 < best.0 {
                best = (hit.0, hit.1, "DST-PORT");
            }
        }

        let mut parsed_ip: Option<Option<IpAddr>> = None;
        let get_ip = |cache: &mut Option<Option<IpAddr>>| -> Option<IpAddr> {
            *cache.get_or_insert_with(|| {
                if d.host.bytes().any(|b| b.is_ascii_digit() || b == b':') {
                    d.host.parse::<IpAddr>().ok()
                } else {
                    None
                }
            })
        };

        if !self.v4_nets.0.is_empty() || !self.v6_nets.0.is_empty() {
            if let Some(ip) = get_ip(&mut parsed_ip) {
                let (hit, kind) = match ip {
                    IpAddr::V4(v4) => (self.v4_nets.find(v4.into(), best.0), "IP-CIDR"),
                    IpAddr::V6(v6) => (self.v6_nets.find(v6.into(), best.0), "IP-CIDR6"),
                };
                if let Some((prio, exit)) = hit {
                    best = (prio, exit, kind);
                }
            }
        }

        for r in &self.special {
            if r.prio >= best.0 {
                break;
            }
            let matched = match &r.matcher {
                SpecialMatch::All => true,
                SpecialMatch::Local => !d.host.contains('.') && !d.host.contains(':'),
                SpecialMatch::Keyword(kw) => d.host.contains(kw.as_str()),
                SpecialMatch::NetworkProto(u) => *u == is_udp,
                SpecialMatch::ProcessName(target) => process
                    .map(|p| p.eq_ignore_ascii_case(target))
                    .unwrap_or(false),
                SpecialMatch::GeoIp(tag, allow_resolve) => {
                    if let Some(ip) = get_ip(&mut parsed_ip) {
                        geo::match_geoip(*tag, ip)
                    } else if *allow_resolve {
                        resolved_ips
                            .map(|ips| ips.iter().any(|ip| geo::match_geoip(*tag, *ip)))
                            .unwrap_or(false)
                    } else {
                        false
                    }
                }
                SpecialMatch::GeoSite(tag) => geo::match_geosite(*tag, &d.host),
            };
            if matched {
                best = (r.prio, r.exit, r.kind);
                break;
            }
        }

        let exit = match best.1 {
            Exit::Group => Exit::Node(active.load(Ordering::Relaxed)),
            exit => exit,
        };
        (best.0, exit, best.2)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn cidr_priority_is_by_order_even_across_masks_and_reload() {
        let c = Config::read(&json!({"proxies": [], "rules": [
            "DST-PORT,8443,DIRECT",
            "IP-CIDR,10.9.8.7/8,REJECT,no-resolve",
            "IP-CIDR,10.0.0.0/8,DIRECT",
            "IP-CIDR,10.1.1.1/32,DIRECT",
            "IP-CIDR6,2001:db8::1234/32,REJECT",
            "IP-CIDR6,2001:db8::1/128,DIRECT",
            "IP-CIDR,0.0.0.0/0,DIRECT",
            "IP-CIDR6,::/0,DIRECT",
            "MATCH,REJECT"
        ]})).unwrap();
        for (host, kind) in [("10.1.1.1", "IP-CIDR"), ("2001:db8::1", "IP-CIDR6")] {
            let ep = Endpoint::new(host, 443).unwrap();
            assert_eq!(c.route(&ep), (Exit::Reject, kind));
            let ep = Endpoint::new(host, 8443).unwrap();
            assert_eq!(c.route(&ep), (Exit::Direct, "DST-PORT"));
        }
        for host in ["192.0.2.1", "2001:db9::1"] {
            assert_eq!(c.route(&Endpoint::new(host, 443).unwrap()).0, Exit::Direct);
        }
        let ep = Endpoint::new("10.1.1.1", 443).unwrap();
        for invalid in ["IP-CIDR,127.0.0.1/33,DIRECT", "MATCH,,REJECT", "DOMAIN,DIRECT"] {
            assert!(c.reload_rules(&json!([invalid, "MATCH,DIRECT"])).is_err());
            assert_eq!(c.route(&ep).0, Exit::Reject);
        }
        c.reload_rules(&json!(["IP-CIDR,10.1.1.1/32,DIRECT", "MATCH,REJECT"])).unwrap();
        assert_eq!(c.route(&ep).0, Exit::Direct);
    }

    #[test]
    fn ordered() {
        let c = Config::read(&json!({
            "proxies": [],
            "rules": [
                "DOMAIN,login.example.org,DIRECT",
                "DOMAIN-SUFFIX,example.org,REJECT",
                "DOMAIN-KEYWORD,tracker,REJECT",
                "IP-CIDR,10.0.0.0/8,REJECT,no-resolve",
                "IP-CIDR6,2001:db8::/32,REJECT,no-resolve",
                "NETWORK,udp,REJECT",
                "MATCH,DIRECT"
            ]
        }))
        .unwrap();
        for (h, e) in [
            ("login.example.org", Exit::Direct),
            ("example.org", Exit::Reject),
            ("a.example.org", Exit::Reject),
            ("noexample.org", Exit::Direct),
            ("my-tracker-api.net", Exit::Reject),
            ("10.0.0.1", Exit::Reject),
            ("2001:db8::1", Exit::Reject),
        ] {
            assert_eq!(c.route(&Endpoint::new(h, 443).unwrap()).0, e);
        }
        assert_eq!(
            c.route_proto(&Endpoint::new("noexample.org", 443).unwrap(), true)
                .0,
            Exit::Reject
        );
    }

    #[test]
    fn large_rule_priority_exactness() {
        let mut rules: Vec<String> = (0..5000)
            .map(|i| format!("DOMAIN-SUFFIX,site{i}.example.net,REJECT"))
            .collect();
        rules.insert(10, "DOMAIN,allow.site4999.example.net,DIRECT".into());
        rules.insert(2500, "DST-PORT,8443,DIRECT".into());
        rules.push("MATCH,DIRECT".into());
        let c = Config::read(&json!({"proxies": [], "rules": rules})).unwrap();
        assert_eq!(
            c.route(&Endpoint::new("allow.site4999.example.net", 443).unwrap())
                .0,
            Exit::Direct
        );
        // Rule index 1500 (site1499.example.net REJECT) precedes index 2500 (DST-PORT 8443 DIRECT)
        assert_eq!(
            c.route(&Endpoint::new("a.site1499.example.net", 8443).unwrap())
                .0,
            Exit::Reject
        );
        // Rule index 2500 (DST-PORT 8443 DIRECT) precedes index 4999 (site4998.example.net REJECT)
        assert_eq!(
            c.route(&Endpoint::new("a.site4998.example.net", 8443).unwrap())
                .0,
            Exit::Direct
        );
    }

    #[test]
    fn fail_closed() {
        for rules in [
            json!(["UNKNOWN,DIRECT", "MATCH,DIRECT"]),
            json!(["GEOIP,UNKNOWN_CC,DIRECT", "MATCH,DIRECT"]),
            json!(["GEOSITE,unknown-tag,DIRECT", "MATCH,DIRECT"]),
            json!(["MATCH,N0"]),
            json!([]),
        ] {
            assert!(Config::read(&json!({"proxies": [], "rules": rules})).is_err());
        }
    }

    #[tokio::test]
    async fn udp_monitoring_is_deferred_but_rules_are_live() {
        let c = Config::read(&json!({"proxies": [], "rules": ["MATCH,DIRECT"]})).unwrap();
        let src = "127.0.0.1:43210".parse().unwrap();
        let d = Endpoint::new("example.org", 443).unwrap();
        let ((exit, _, _), owner) = c.route_packet_async(&d, true, src, None).await;
        assert_eq!(exit, Exit::Direct);
        assert!(owner.is_none());
        c.reload_rules(&json!(["MATCH,REJECT"])).unwrap();
        assert_eq!(c.route_packet_async(&d, true, src, None).await.0.0, Exit::Reject);
        let required = Config::read(&json!({
            "proxies": [], "rules": ["PROCESS-NAME,example.exe,REJECT", "MATCH,DIRECT"]
        })).unwrap();
        assert!(required.route_packet_async(&d, true, src, None).await.1.is_some());
    }

    #[test]
    fn process_geoip_and_geosite_rules() {
        let c = Config::read(&json!({
            "proxies": [],
            "rules": [
                "PROCESS-NAME,curl.exe,REJECT",
                "GEOSITE,ads,REJECT",
                "GEOSITE,cn,DIRECT",
                "GEOIP,PRIVATE,DIRECT,no-resolve",
                "GEOIP,CN,DIRECT,no-resolve",
                "GEOSITE,geolocation-!cn,REJECT",
                "MATCH,DIRECT"
            ]
        }))
        .unwrap();
        assert!(c.has_process_rules());
        assert_eq!(
            c.route_full(&Endpoint::new("www.baidu.com", 443).unwrap(), false, Some("curl.exe")),
            (Exit::Reject, "PROCESS-NAME")
        );
        assert_eq!(
            c.route_full(&Endpoint::new("www.baidu.com", 443).unwrap(), false, Some("chrome.exe")),
            (Exit::Direct, "GEOSITE")
        );
        assert_eq!(
            c.route_full(&Endpoint::new("github.com", 443).unwrap(), false, Some("chrome.exe")),
            (Exit::Reject, "GEOSITE")
        );
        assert_eq!(
            c.route_full(&Endpoint::new("ad.doubleclick.net", 443).unwrap(), false, None),
            (Exit::Reject, "GEOSITE")
        );
        assert_eq!(
            c.route_full(&Endpoint::new("114.114.114.114", 53).unwrap(), true, None),
            (Exit::Direct, "GEOIP")
        );
        assert_eq!(
            c.route_full(&Endpoint::new("192.168.1.10", 80).unwrap(), false, None),
            (Exit::Direct, "GEOIP")
        );
    }

    #[test]
    fn extended_geosite_tags_route() {
        let c = Config::read(&json!({
            "proxies": [],
            "rules": [
                "GEOSITE,gfw,REJECT",
                "GEOSITE,proxy,REJECT",
                "GEOSITE,direct,DIRECT",
                "MATCH,DIRECT"
            ]
        }))
        .unwrap();
        assert_eq!(
            c.route(&Endpoint::new("www.youtube.com", 443).unwrap()).0,
            Exit::Reject
        );
        assert_eq!(
            c.route(&Endpoint::new("api.github.com", 443).unwrap()).0,
            Exit::Reject
        );
        assert_eq!(
            c.route(&Endpoint::new("www.baidu.com", 443).unwrap()).0,
            Exit::Direct
        );
    }

    #[test]
    fn target_retry_is_bounded_exclusive_and_scoped() {
        let f = FailoverMemory::new(2);
        let d = Endpoint::new("one.test", 443).unwrap();
        let begin = || f.begin(0, false).unwrap();
        let old = begin();
        f.target_failure(&d, &begin());
        f.target_failure(&d, &old);
        let mut probe = begin();
        assert!(f.allow_target_retry(&d, &mut probe));
        assert!(!f.allow_target_retry(&d, &mut begin()));
        drop(probe);
        assert!(f.allow_target_retry(&d, &mut begin()));
        let advance = |elapsed| {
            f.cooling.write().unwrap().hosts.get_mut(&d.host).unwrap()
                .get_mut(&0).unwrap().target.as_mut().unwrap().last -= elapsed;
        };
        advance(Duration::from_millis(10));
        f.target_failure(&d, &begin());
        assert!(!f.allow_target_retry(&d, &mut begin()));
        assert!(f.allow_target_retry(&Endpoint::new("two.test", 443).unwrap(), &mut begin()));
        assert!(f.allow_target_retry(&Endpoint::new("one.test", 80).unwrap(), &mut begin()));
        assert!(f.allow_target_retry(&d, &mut f.begin(1, false).unwrap()));
        assert_eq!(f.open_count(), 0);
        assert!(f.nodes[0].lock().unwrap().quality.is_none());
        for delay in [250, 500, 1000, 2000, 2000] {
            assert!(!f.allow_target_retry(&d, &mut begin()));
            advance(Duration::from_millis(delay));
            let mut attempt = begin();
            assert!(f.allow_target_retry(&d, &mut attempt));
            assert!(!f.allow_target_retry(&d, &mut begin()));
            f.target_failure(&d, &attempt);
        }
        f.success(&d.host, &begin());
        assert!(!f.is_cooling(&d.host, 0));
        f.target_failure(&d, &begin());
        f.clear();
        f.target_failure(&d, &old);
        assert_eq!(f.cooling_count.load(Ordering::Acquire), 0);
    }

    #[test]
    fn cancelled_dual_probe_releases_both_slots() {
        let f = FailoverMemory::new(1);
        let d = Endpoint::new("one.test", 443).unwrap();
        f.target_failure(&d, &f.begin(0, false).unwrap());
        assert!(!f.strike(&f.begin(0, false).unwrap()));
        assert!(f.strike(&f.begin(0, false).unwrap()));
        f.nodes[0].lock().unwrap().health.open_until = Some(Instant::now());
        for _ in 0..2 {
            let mut probe = f.begin(0, false).unwrap();
            let node_lease = Arc::downgrade(probe.probe.as_ref().unwrap());
            assert!(f.allow_target_retry(&d, &mut probe));
            assert_eq!(node_lease.strong_count(), 1);
            assert!(f.begin(0, false).is_none());
            drop(probe);
            assert_eq!(node_lease.strong_count(), 0);
        }
    }

    #[test]
    fn refreshing_a_full_cooldown_table_does_not_evict_a_peer() {
        let f = FailoverMemory::new(1);
        for i in 0..FAILOVER_MAX_ENTRIES {
            f.mark_bad(&format!("h{i}.test"), 0);
        }
        f.mark_bad("h2.test", 0);
        assert_eq!(f.cooling_count.load(Ordering::Acquire), FAILOVER_MAX_ENTRIES);
        f.mark_bad("new.test", 0);
        assert_eq!(f.cooling_count.load(Ordering::Acquire), FAILOVER_MAX_ENTRIES);
        assert!(f.is_cooling("new.test", 0));
    }

    #[test]
    fn cooling_count_tracks_overwrite_success_and_network_change() {
        let f = FailoverMemory::new(2);
        f.mark_bad("a.test", 0);
        f.mark_bad("a.test", 0);
        f.mark_bad("b.test", 1);
        assert_eq!(f.cooling_count.load(Ordering::Acquire), 2);
        f.mark_good("a.test", 0);
        assert_eq!(f.cooling_count.load(Ordering::Acquire), 1);
        let old = f.begin(1, false).unwrap();
        f.clear();
        assert_eq!(f.cooling_count.load(Ordering::Acquire), 0);
        f.mark_bad("b.test", 1);
        f.success("b.test", &old);
        assert!(f.is_cooling("b.test", 1));
        f.mark_good("b.test", 1);
        assert_eq!(f.cooling_count.load(Ordering::Acquire), 0);
    }

    #[test]
    fn success_fast_path_cannot_undo_new_strikes_or_skip_recovery() {
        let f = FailoverMemory::new(1);
        let clean = f.begin(0, false).unwrap();
        assert!(!f.strike(&clean));
        f.success("a.test", &clean);
        let retry = f.begin(0, false).unwrap();
        assert!(retry.needs_recovery);
        f.success("a.test", &retry);
        let fresh = f.begin(0, false).unwrap();
        assert!(!fresh.needs_recovery);
        assert!(!f.strike(&fresh));
        assert!(f.strike(&f.begin(0, false).unwrap()));
        let probe = f.begin(0, true).unwrap();
        f.success("a.test", &probe);
        assert_eq!(f.open_count(), 0);
    }

    #[test]
    fn half_open_is_exclusive_and_stale_failures_are_coalesced() {
        let f = FailoverMemory::new(3);
        let wave: Vec<_> = (0..100).map(|_| f.begin(0, false).unwrap()).collect();
        for attempt in &wave {
            assert!(!f.strike(attempt));
        }
        assert_eq!(f.coalesced.load(Ordering::Relaxed), 99);
        assert_eq!(f.nodes[0].lock().unwrap().quality.as_ref().unwrap().penalty, 1500);
        assert!(f.strike(&f.begin(0, false).unwrap()));
        assert!(f.begin(0, false).is_none());
        assert!(f.begin(1, false).is_some());
        for _ in 0..300 {
            f.nodes[0].lock().unwrap().health.open_until = Some(Instant::now());
            let probe = f.begin(0, false).unwrap();
            assert!(f.begin(0, false).is_none());
            assert!(f.strike(&probe));
        }
        f.nodes[0].lock().unwrap().health.open_until = Some(Instant::now());
        drop(f.begin(0, false).unwrap());
        let probe = f.begin(0, false).unwrap();
        f.success("probe.test", &probe);
        assert_eq!(f.open_count(), 0);
        assert!(!f.strike(&wave[0]));
        assert!(f.begin(0, false).is_some());
        f.clear();
        assert!(!f.strike(&probe));
    }

    #[test]
    fn candidates_explore_long_lists_and_preserve_udp_policy() {
        let mut nodes: Vec<_> = (0..1000)
            .map(|i| {
                json!({
                    "name":format!("N{i}"),"type":"socks5","server":"127.0.0.1","port":1234
                })
            })
            .collect();
        nodes[1]["type"] = json!("disabled");
        nodes[2]["udp"] = json!(false);
        let c = Config::read(&json!({"proxies":nodes,"rules":["MATCH,REGION:N0"],
            "fallback":true,"node-regions":["JP","JP","JP","JP","US"]}))
        .unwrap();
        let d = Endpoint::new("list.test", 443).unwrap();
        let exit = c.route_proto(&d, true).0;
        assert_eq!(exit, Exit::Regional(0));
        assert_eq!(c.transport_candidates(&d.host, 0, exit, true), vec![0, 3]);
        assert!(c
            .transport_candidates(&d.host, 2, Exit::Pinned(2), true)
            .is_empty());
        for i in 0..999 {
            c.failover.mark_bad(&d.host, i);
        }
        assert_eq!(c.candidates(&d.host, 0, Exit::Node(0))[0], 999);
        c.failover.clear();
        for _ in 0..2 {
            let choices = c.candidates(&d.host, 0, Exit::Node(0));
            assert!(!choices.contains(&1));
            for idx in choices {
                c.failover.mark_bad(&d.host, idx);
            }
        }
        assert!(c.candidates(&d.host, 0, Exit::Node(0))[0] >= 9);
        for _ in 0..3 {
            let ticket = c.failover.begin(0, false).unwrap();
            c.failure("target.test", &ticket, false);
        }
        assert_eq!(c.failover.open_count(), 0);
    }

    #[tokio::test]
    async fn consecutive_failures_evict_and_demote_but_keep_pins() {
        let c = Config::read(&json!({
            "fallback":true, "rules":["MATCH,N0"],
            "proxies":[
                {"name":"N0","type":"http","server":"127.0.0.1","port":1234},
                {"name":"N1","type":"http","server":"127.0.0.1","port":1235}
            ]
        })).unwrap();
        let (client, server) = tokio::io::duplex(65536);
        let opts = crate::grpc::GrpcOptions { service_name:"Gun".into(), authority:"test.example".into() };
        let _stream = c.grpc.store_and_open(0, Box::new(client), &opts).await.unwrap();
        c.failed_node("a.test", 0);
        c.failover.mark_good("b.test", 0);
        c.failed_node("c.test", 0);
        assert!(c.grpc.cached(0));
        assert_eq!(c.candidates("d.test", 0, Exit::Node(0)), vec![0, 1]);
        c.failed_node("e.test", 0);
        assert!(!c.grpc.cached(0));
        assert_eq!(c.candidates("d.test", 0, Exit::Node(0)), vec![1, 0]);
        assert_eq!(c.candidates("d.test", 0, Exit::Pinned(0)), vec![0]);
        let (next, peer) = tokio::io::duplex(65536);
        let _new = c.grpc.store_and_open(0, Box::new(next), &opts).await.unwrap();
        drop(server);
        tokio::task::yield_now().await;
        assert!(c.grpc.cached(0));
        drop(peer);
        tokio::time::timeout(Duration::from_secs(2), async {
            while c.grpc.cached(0) {
                tokio::task::yield_now().await;
            }
        }).await.unwrap();
        c.failover.mark_good("e.test", 0);
        assert_eq!(c.candidates("d.test", 0, Exit::Node(0)), vec![0, 1]);
    }

    #[test]
    fn quality_penalizes_jitter_and_discards_old_network_samples() {
        let f = FailoverMemory::new(3);
        let a = f.begin(1, true).unwrap();
        let b = f.begin(2, true).unwrap();
        for ms in [10, 180, 10, 180, 10] {
            f.observe(&a, Duration::from_millis(ms));
            f.observe(&b, Duration::from_millis(90));
        }
        assert_eq!(f.candidates("x", 0, &[0,1,2], &[], false), [0,2,1]);
        f.clear();
        f.observe(&b, Duration::from_millis(20));
        assert!(f.nodes.iter().all(|n| n.lock().unwrap().quality.is_none()));
    }

    #[test]
    fn ai_policy_has_no_global_fallback() {
        let mut data = json!({
            "fallback":true, "node-regions":["HK","JP","MO","US","SG"],
            "ai-eligible":[true,true,true,true,false],
            "proxies":[], "rules":["MATCH,AI:N1"]
        });
        for i in 0..5 {
            data["proxies"].as_array_mut().unwrap().push(json!({
                "name":format!("N{i}"),"type":"http","server":"127.0.0.1","port":1234
            }));
        }
        let c = Config::read(&data).unwrap();
        let (exit, _) = c.route(&Endpoint::new("ai.test", 443).unwrap());
        assert_eq!(exit, Exit::Ai(1));
        c.failed_node("ai.test", 1);
        assert_eq!(c.candidates("ai.test", 1, exit), vec![3, 1]);
        data["rules"] = json!(["MATCH,AI:N0"]);
        assert!(Config::read(&data).is_err());
    }

    #[test]
    fn failover_memory_prioritizes_region_peers_and_avoids_bad_host_ip() {
        let c = Config::read(&json!({
            "fallback": true,
            "node-regions": ["US", "JP", "US", "SG"],
            "proxies": [
                {"name": "N0", "type": "http", "server": "127.0.0.1", "port": 10001},
                {"name": "N1", "type": "http", "server": "127.0.0.1", "port": 10002},
                {"name": "N2", "type": "http", "server": "127.0.0.1", "port": 10003},
                {"name": "N3", "type": "http", "server": "127.0.0.1", "port": 10004}
            ],
            "rules": ["MATCH,N0"]
        }))
        .unwrap();
        assert!(c.fallback);
        // Same-region peer N2 comes right after primary N0
        assert_eq!(
            c.failover
                .candidates("site-a.test", 0, &c.eligible, c.peers_of(0), false),
            vec![0, 2, 1, 3]
        );
        // Mark N0 bad for site-a.test: site-a skips N0 immediately, site-b still tries N0 first
        c.failover.mark_bad("site-a.test", 0);
        assert!(c.failover.is_cooling("site-a.test", 0));
        assert_eq!(
            c.failover
                .candidates("site-a.test", 0, &c.eligible, c.peers_of(0), false),
            vec![2, 1, 3, 0]
        );
        assert_eq!(
            c.failover
                .candidates("site-b.test", 0, &c.eligible, c.peers_of(0), false),
            vec![0, 2, 1, 3]
        );
        assert_eq!(
            c.failover
                .candidates("site-a.test", 0, &c.eligible, c.peers_of(0), true),
            vec![2, 0]
        );
        assert_eq!(
            c.failover
                .candidates("x", 1, &c.eligible, c.peers_of(1), true),
            vec![1]
        );
        assert!(Arc::ptr_eq(&c.node_peers[0], &c.node_peers[2]));
        c.failover.observe(&c.failover.begin(3, true).unwrap(), Duration::from_millis(12));
        assert_eq!(
            c.failover
                .candidates("x", 0, &c.eligible, c.peers_of(0), false),
            vec![0, 2, 3, 1]
        );
        c.failover.strike(&c.failover.begin(3, true).unwrap());
        assert_eq!(
            c.failover
                .candidates("x", 0, &c.eligible, c.peers_of(0), false),
            vec![0, 2, 1, 3]
        );
        // Recovery clears cooldown
        c.failover.mark_good("site-a.test", 0);
        assert!(!c.failover.is_cooling("site-a.test", 0));
    }

    #[test]
    fn geoip_domain_resolution_respects_no_resolve() {
        let cn_ip: IpAddr = "114.114.114.114".parse().unwrap();
        let overseas_ip: IpAddr = "1.1.1.1".parse().unwrap();
        let resolvable = Config::read(&json!({
            "proxies": [{"name": "N0", "type": "http", "server": "127.0.0.1", "port": 10001}],
            "rules": [
                "GEOSITE,gfw,N0",
                "GEOIP,PRIVATE,DIRECT,no-resolve",
                "GEOIP,CN,DIRECT",
                "MATCH,N0"
            ]
        }))
        .unwrap();
        assert_eq!(resolvable.rules.read().unwrap().first_resolve_geoip, Some(2));
        let unlisted_cn = Endpoint::new("unlisted-cn-game.example.net", 443).unwrap();
        // Without resolved IPs, falls through to MATCH
        assert_eq!(resolvable.route(&unlisted_cn), (Exit::Node(0), "MATCH"));
        // With a resolved CN IP, GEOIP,CN matches DIRECT automatically
        assert_eq!(
            resolvable.route_with_resolved_ips(&unlisted_cn, false, None, &[cn_ip]),
            (Exit::Direct, "GEOIP")
        );
        // With an overseas IP, still goes through MATCH proxy
        assert_eq!(
            resolvable.route_with_resolved_ips(&unlisted_cn, false, None, &[overseas_ip]),
            (Exit::Node(0), "MATCH")
        );
        // Known GFW domain matches GEOSITE before GEOIP even if poisoned to a CN IP
        assert_eq!(
            resolvable.route_with_resolved_ips(
                &Endpoint::new("www.youtube.com", 443).unwrap(),
                false,
                None,
                &[cn_ip]
            ),
            (Exit::Node(0), "GEOSITE")
        );

        let no_resolve = Config::read(&json!({
            "proxies": [{"name": "N0", "type": "http", "server": "127.0.0.1", "port": 10001}],
            "rules": [
                "GEOIP,CN,DIRECT,no-resolve",
                "MATCH,N0"
            ]
        }))
        .unwrap();
        assert_eq!(no_resolve.rules.read().unwrap().first_resolve_geoip, None);
        // no-resolve ignores resolved IPs for domains, only matching IP literals
        assert_eq!(
            no_resolve.route_with_resolved_ips(&unlisted_cn, false, None, &[cn_ip]),
            (Exit::Node(0), "MATCH")
        );
        assert_eq!(
            no_resolve.route(&Endpoint::new("114.114.114.114", 443).unwrap()),
            (Exit::Direct, "GEOIP")
        );
    }
}
