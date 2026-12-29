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
    collections::HashMap,
    io::{self, BufRead, Write},
    pin::Pin,
    sync::{
        atomic::{AtomicU64, Ordering::Relaxed},
        Arc, Mutex,
    },
    task::{Context, Poll},
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader, ReadBuf},
    net::{TcpListener, TcpStream},
    time::timeout,
};

const MAX_ACTIVE_CONNS: usize = 2048;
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
        }
    }
}

impl Stats {
    // Count final failures once across HTTP, SOCKS and TUN. Never retain
    // destination names, server credentials or OS error messages.
    async fn dial<T>(&self, seconds: u64, job: impl std::future::Future<Output = io::Result<T>>) -> io::Result<T> {
        let result = timeout(Duration::from_secs(seconds), job)
            .await.unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into()));
        if let Err(error) = &result {
            use io::ErrorKind::*;
            let reason = match error.kind() {
                TimedOut => "timeout",
                ConnectionRefused => "refused",
                NetworkUnreachable | HostUnreachable | AddrNotAvailable => "unreachable",
                ConnectionReset | BrokenPipe | UnexpectedEof | ConnectionAborted => "reset",
                NotFound => "resolution",
                PermissionDenied => "denied",
                InvalidData | InvalidInput => "protocol",
                _ => "other",
            };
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
    let ((exit, rule), proc_name) = c.route_connection(&d, false, peer, Some(c.port));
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
    let Ok((pipe, used_exit)) = stats.dial(12, upstream::dial_resolved(&c, &d, exit)).await else {
        if matches!(mode, Mode::Socks) {
            client.write_all(&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
        } else {
            client
                .write_all(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
                .await?;
        }
        return Ok(());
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
            tokio::io::copy(&mut remote, &mut client).await?;
            return Ok(());
        }
        Mode::HttpChunked(head) => {
            remote.write_all(&head).await?;
            protocol::forward_chunked(&mut client, &mut remote).await?;
            remote.flush().await?;
            tokio::io::copy(&mut remote, &mut client).await?;
            return Ok(());
        }
    }
    let leftover = client.buffer().to_vec();
    let mut raw_client = client.into_inner();
    if !leftover.is_empty() {
        remote.write_all(&leftover).await?;
    }
    tokio::io::copy_bidirectional_with_sizes(
        &mut raw_client,
        &mut remote,
        COPY_BUF_SIZE,
        COPY_BUF_SIZE,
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
}
