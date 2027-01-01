use crate::{
    bad, protocol,
    route::{Config, Exit},
    Endpoint,
};
use base64::{
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD},
    Engine,
};
use serde_json::Value;
use sha2::{Digest, Sha256};
use socket2::{Domain, Protocol, SockRef, Socket, TcpKeepalive, Type};
use std::{
    io,
    net::{IpAddr, SocketAddr},
    sync::{atomic::Ordering::Relaxed, Arc, OnceLock, RwLock},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader},
    net::TcpStream,
};
use tokio_rustls::{
    rustls::{
        client::{
            danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
            Resumption,
        },
        crypto::{ring as rustls_ring, verify_tls12_signature, verify_tls13_signature},
        pki_types::{CertificateDer, ServerName, UnixTime},
        ClientConfig, DigitallySignedStruct, Error as TlsError, RootCertStore, SignatureScheme,
    },
    TlsConnector,
};

pub trait Stream: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> Stream for T {}
pub type Pipe = Box<dyn Stream>;

pub fn configure_tcp(stream: &TcpStream) {
    let _ = stream.set_nodelay(true);
    let keepalive = TcpKeepalive::new()
        .with_time(Duration::from_secs(15))
        .with_interval(Duration::from_secs(10));
    let _ = SockRef::from(stream).set_tcp_keepalive(&keepalive);
}

fn root_store() -> Arc<RootCertStore> {
    static ROOTS: OnceLock<Arc<RootCertStore>> = OnceLock::new();
    ROOTS.get_or_init(|| {
        Arc::new(RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned()))
    }).clone()
}

pub fn parse_sha256_fingerprint(raw: &str) -> io::Result<[u8; 32]> {
    let raw = raw.trim();
    let value = raw
        .strip_prefix("sha256/")
        .or_else(|| raw.strip_prefix("SHA256:"))
        .unwrap_or(raw);
    // Already normalized fingerprints are common on repeated dials.
    let storage: String;
    let cleaned = if value.contains([':', '-', ' ', '\t']) {
        storage = value.chars().filter(|c| !matches!(c, ':' | '-' | ' ' | '\t')).collect();
        storage.as_str()
    } else {
        value
    };
    if cleaned.len() == 64 && cleaned.bytes().all(|b| b.is_ascii_hexdigit()) {
        let mut out = [0u8; 32];
        for (i, pair) in cleaned.as_bytes().chunks_exact(2).enumerate() {
            let hi = (pair[0] as char).to_digit(16).ok_or_else(bad)? as u8;
            let lo = (pair[1] as char).to_digit(16).ok_or_else(bad)? as u8;
            out[i] = (hi << 4) | lo;
        }
        return Ok(out);
    }
    let decoded = STANDARD
        .decode(cleaned)
        .or_else(|_| STANDARD_NO_PAD.decode(cleaned))
        .or_else(|_| URL_SAFE.decode(cleaned))
        .or_else(|_| URL_SAFE_NO_PAD.decode(cleaned))
        .map_err(|_| bad())?;
    if decoded.len() != 32 {
        return Err(bad());
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&decoded);
    Ok(out)
}

#[derive(Debug)]
struct PinnedCertVerifier {
    expected: [u8; 32],
}

impl ServerCertVerifier for PinnedCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        let digest = Sha256::digest(end_entity.as_ref());
        let mut diff = 0u8;
        for (&a, &b) in digest.as_slice().iter().zip(self.expected.iter()) {
            diff |= a ^ b;
        }
        if diff != 0 {
            return Err(TlsError::General("certificate fingerprint mismatch".into()));
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &rustls_ring::default_provider().signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &rustls_ring::default_provider().signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        rustls_ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

pub fn build_tls_client_config(
    alpn: Option<&[Vec<u8>]>,
    fingerprint: Option<&str>,
) -> io::Result<ClientConfig> {
    let pin = fingerprint.filter(|s| !s.is_empty()).map(parse_sha256_fingerprint).transpose()?;
    Ok(tls_config(alpn.unwrap_or_default(), pin))
}

fn tls_config(alpn: &[Vec<u8>], pin: Option<[u8; 32]>) -> ClientConfig {
    let mut cfg = if let Some(expected) = pin {
        ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(PinnedCertVerifier { expected }))
            .with_no_client_auth()
    } else {
        ClientConfig::builder()
            .with_root_certificates(root_store())
            .with_no_client_auth()
    };
    cfg.resumption = Resumption::in_memory_sessions(256);
    cfg.alpn_protocols = alpn.to_vec();
    cfg
}

// rustls partitions tickets by server name. Keep disjoint session stores for
// different trust policies and ordered ALPN lists, even for the same server.
const TLS_CACHE_LIMIT: usize = 32;
type TlsEntry = (Option<[u8; 32]>, Arc<ClientConfig>);

fn cached_tls_config(alpn: &[Vec<u8>], fingerprint: Option<&str>) -> io::Result<Arc<ClientConfig>> {
    static DEFAULT: OnceLock<Arc<ClientConfig>> = OnceLock::new();
    static CACHE: RwLock<Vec<TlsEntry>> = RwLock::new(Vec::new());
    let pin = fingerprint.filter(|s| !s.is_empty()).map(parse_sha256_fingerprint).transpose()?;
    if alpn.is_empty() && pin.is_none() {
        return Ok(DEFAULT.get_or_init(|| Arc::new(tls_config(&[], None))).clone());
    }
    let find = |entries: &[TlsEntry]| {
        entries.iter().find(|(key, cfg)| *key == pin && cfg.alpn_protocols == alpn)
            .map(|(_, cfg)| cfg.clone())
    };
    if let Some(hit) = find(&CACHE.read().unwrap()) {
        return Ok(hit);
    }
    let mut cache = CACHE.write().unwrap();
    if let Some(hit) = find(&cache) {
        return Ok(hit);
    }
    let cfg = Arc::new(tls_config(alpn, pin));
    if cache.len() == TLS_CACHE_LIMIT {
        cache.remove(0);
    }
    cache.push((pin, cfg.clone()));
    Ok(cfg)
}

pub async fn tls(stream: Pipe, name: &str) -> io::Result<Pipe> {
    tls_alpn(stream, name, None).await
}

pub async fn tls_alpn(stream: Pipe, name: &str, alpn: Option<&[Vec<u8>]>) -> io::Result<Pipe> {
    tls_alpn_pinned(stream, name, alpn, None).await
}

pub async fn tls_alpn_pinned(
    stream: Pipe,
    name: &str,
    alpn: Option<&[Vec<u8>]>,
    fingerprint: Option<&str>,
) -> io::Result<Pipe> {
    let server_name = ServerName::try_from(name.to_owned()).map_err(|_| bad())?;
    let connector = TlsConnector::from(cached_tls_config(alpn.unwrap_or_default(), fingerprint)?);
    Ok(Box::new(connector.connect(server_name, stream).await?))
}

pub fn bind_interface(_sock: &Socket, _if_index: u32, _v4: bool) -> io::Result<()> {
    #[cfg(target_os = "macos")]
    if let Some(index) = std::num::NonZeroU32::new(_if_index) {
        if _v4 {
            _sock.bind_device_by_index_v4(Some(index))?;
        } else {
            _sock.bind_device_by_index_v6(Some(index))?;
        }
    }
    #[cfg(windows)]
    if _if_index != 0 {
        use std::os::windows::io::AsRawSocket;
        use windows_sys::Win32::Networking::WinSock::{
            setsockopt, IPPROTO_IP, IPPROTO_IPV6, IP_UNICAST_IF, IPV6_UNICAST_IF, WSAGetLastError,
        };
        let (level, option, idx) = if _v4 {
            (IPPROTO_IP, IP_UNICAST_IF, _if_index.to_be())
        } else {
            (IPPROTO_IPV6, IPV6_UNICAST_IF, _if_index)
        };
        unsafe {
            if setsockopt(_sock.as_raw_socket() as usize, level, option,
                &idx as *const u32 as *const u8, 4) != 0 {
                return Err(io::Error::from_raw_os_error(WSAGetLastError()));
            }
        }
    }
    Ok(())
}

#[cfg(windows)]
async fn connect_local(addr: SocketAddr) -> io::Result<TcpStream> {
    // On Windows a ready loopback connection may spend a scheduler tick
    // waiting for the reactor. Use Winsock's timed connect on a bounded
    // blocking lane. A cancelled caller can't release a still-running slot.
    static SLOTS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(16);
    let Ok(slot) = SLOTS.try_acquire() else {
        let stream = TcpStream::connect(addr).await?;
        configure_tcp(&stream);
        return Ok(stream);
    };
    tokio::task::spawn_blocking(move || {
        let _slot = slot;
        // Windows can take just over 2 s to report WSAECONNREFUSED.
        // Include any ephemeral port collision in the same time budget.
        let deadline = std::time::Instant::now() + Duration::from_secs(6);
        let stream = retry_port_collision(|| {
            let remaining = deadline.saturating_duration_since(std::time::Instant::now());
            if remaining.is_zero() {
                return Err(io::ErrorKind::TimedOut.into());
            }
            std::net::TcpStream::connect_timeout(&addr, remaining)
        })?;
        stream.set_nonblocking(true)?;
        // Register and configure here so bursts of completed connects do
        // not move all of the socket setup work back to reactor workers.
        let stream = TcpStream::from_std(stream)?;
        configure_tcp(&stream);
        Ok(stream)
    })
    .await?
}

#[cfg(any(windows, test))]
fn retry_port_collision<T>(mut dial: impl FnMut() -> io::Result<T>) -> io::Result<T> {
    match dial() {
        Err(e) if e.kind() == io::ErrorKind::AddrInUse => dial(),
        result => result,
    }
}

pub(crate) async fn connect_addr(addr: SocketAddr, if_index: u32) -> io::Result<TcpStream> {
    #[cfg(windows)]
    if addr.ip().is_loopback() {
        return connect_local(addr).await;
    }
    if if_index == 0 || addr.ip().is_loopback() {
        let s = TcpStream::connect(addr).await?;
        configure_tcp(&s);
        return Ok(s);
    }
    let sock = Socket::new(Domain::for_address(addr), Type::STREAM, Some(Protocol::TCP))?;
    bind_interface(&sock, if_index, addr.is_ipv4())?;
    sock.set_nonblocking(true)?;
    let ts = tokio::net::TcpSocket::from_std_stream(sock.into());
    let s = ts.connect(addr).await?;
    configure_tcp(&s);
    Ok(s)
}

pub async fn tcp_if(d: &Endpoint, local: u16, if_index: u32) -> io::Result<Pipe> {
    let stream = crate::dialer::race(&d.host, d.port, local, if_index, false, |addr| {
        connect_addr(addr, if_index)
    }).await?;
    Ok(Box::new(stream))
}

pub async fn open_node_idx(c: &Config, node_idx: Option<usize>, n: &Value) -> io::Result<Pipe> {
    let node = Endpoint::new(
        n["server"].as_str().ok_or_else(bad)?,
        n["port"].as_u64().ok_or_else(bad)? as u16,
    )?;
    let network = n["network"].as_str().unwrap_or("tcp");
    let default_host = n["sni"]
        .as_str()
        .or(n["servername"].as_str())
        .filter(|s| !s.is_empty())
        .unwrap_or(&node.host);

    if network == "grpc" {
        let opts = crate::grpc::GrpcOptions::from_node(n, default_host)?;
        let dial = || open_transport(c, n, &node, network);
        return match node_idx {
            Some(idx) => c.grpc.open(idx, &opts, dial).await,
            None => crate::grpc::connect(dial().await?, &opts).await,
        };
    }
    let mut stream = open_transport(c, n, &node, network).await?;
    match network {
        "ws" => {
            let ws_opts = crate::ws::WsOptions::from_node(n, default_host)?;
            stream = crate::ws::connect(stream, &ws_opts).await?;
        }
        "httpupgrade" => {
            let ws_opts = crate::ws::WsOptions::from_node(n, default_host)?;
            stream = crate::ws::connect_httpupgrade(stream, &ws_opts).await?;
        }
        _ => {}
    }
    Ok(stream)
}

async fn open_transport(c: &Config, n: &Value, node: &Endpoint, network: &str) -> io::Result<Pipe> {
    let if_index = c.outbound_if.load(Relaxed);
    let mut stream = tcp_if(node, c.port, if_index).await?;
    let alpn: Option<Vec<Vec<u8>>> = match network {
        "ws" | "httpupgrade" => Some(vec![b"http/1.1".to_vec()]),
        "grpc" => Some(vec![b"h2".to_vec()]),
        _ => {
            if let Some(arr) = n["alpn"].as_array() {
                let list: Vec<Vec<u8>> = arr
                    .iter()
                    .filter_map(|v| v.as_str().map(|s| s.as_bytes().to_vec()))
                    .collect();
                if list.is_empty() {
                    None
                } else {
                    Some(list)
                }
            } else {
                None
            }
        }
    };
    if let Some(reality_opts) = crate::reality::RealityOptions::from_node(n, &node.host, alpn.as_deref())? {
        stream = Box::new(crate::reality::connect(stream, &reality_opts).await?);
    } else {
        let use_tls = n["tls"] == true || (n["type"] == "trojan" && n["tls"] != false);
        if use_tls {
            let sni = n["sni"]
                .as_str()
                .or(n["servername"].as_str())
                .filter(|s| !s.is_empty())
                .unwrap_or(&node.host);
            let fp = n["fingerprint"].as_str().filter(|s| !s.is_empty());
            stream = tls_alpn_pinned(stream, sni, alpn.as_deref(), fp).await?;
        }
    }
    Ok(stream)
}

pub async fn socks5_handshake(s: &mut BufReader<Pipe>, user: &str, pass: &str) -> io::Result<()> {
    let method = if user.is_empty() { 0 } else { 2 };
    s.write_all(&[5, 1, method]).await?;
    let mut reply = [0; 2];
    s.read_exact(&mut reply).await?;
    if reply != [5, method] {
        return Err(bad());
    }
    if method == 2 {
        if user.len() > 255 || pass.len() > 255 {
            return Err(bad());
        }
        let mut buf = vec![1, user.len() as u8];
        buf.extend(user.as_bytes());
        buf.push(pass.len() as u8);
        buf.extend(pass.as_bytes());
        s.write_all(&buf).await?;
        s.read_exact(&mut reply).await?;
        if reply != [1, 0] {
            return Err(bad());
        }
    }
    Ok(())
}

pub fn encode_socks5_addr(d: &Endpoint, out: &mut Vec<u8>) -> io::Result<()> {
    match d.host.parse() {
        Ok(IpAddr::V4(ip)) => {
            out.push(1);
            out.extend_from_slice(&ip.octets());
        }
        Ok(IpAddr::V6(ip)) => {
            out.push(4);
            out.extend_from_slice(&ip.octets());
        }
        Err(_) => {
            if d.host.len() > 255 {
                return Err(bad());
            }
            out.push(3);
            out.push(d.host.len() as u8);
            out.extend_from_slice(d.host.as_bytes());
        }
    }
    out.extend_from_slice(&d.port.to_be_bytes());
    Ok(())
}

pub async fn dial_node(c: &Config, d: &Endpoint, i: usize) -> io::Result<Pipe> {
    let n = c.nodes.get(i).ok_or_else(bad)?;
    if n["type"] == "disabled" {
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, "node disabled"));
    }
    if n["type"] == "hysteria2" {
        return crate::hysteria2::dial_tcp(c, i, n, d).await;
    }
    if n["type"] == "vless"
        && matches!(
            n["flow"].as_str(),
            Some("xtls-rprx-vision" | "xtls-rprx-vision-udp443")
        )
    {
        let node = Endpoint::new(
            n["server"].as_str().ok_or_else(bad)?,
            n["port"].as_u64().ok_or_else(bad)? as u16,
        )?;
        let if_index = c.outbound_if.load(Relaxed);
        let tcp = tcp_if(&node, c.port, if_index).await?;
        let opts = crate::reality::RealityOptions::from_node(n, &node.host, None)?
            .ok_or_else(bad)?;
        let reality_stream = crate::reality::connect(tcp, &opts).await?;
        let uuid = marmo_proto::vless::Uuid::parse(n["uuid"].as_str().ok_or_else(bad)?)
            .map_err(|_| bad())?;
        let vless_hdr = crate::reality::encode_vless_vision_request(uuid.as_bytes(), &d.host, d.port)?;
        return Ok(Box::new(crate::reality::VisionStream::new(
            reality_stream,
            *uuid.as_bytes(),
            vless_hdr,
        )));
    }
    let stream = open_node_idx(c, Some(i), n).await?;
    if matches!(
        n["type"].as_str(),
        Some("ss" | "vmess" | "vless" | "trojan")
    ) {
        return crate::tunnel::connect(stream, n, d).await;
    }
    let mut s = BufReader::new(stream);
    let user = n["username"].as_str().unwrap_or("");
    let pass = n["password"].as_str().unwrap_or("");
    if n["type"] == "http" {
        let addr = d.authority();
        let auth = if user.is_empty() {
            String::new()
        } else {
            format!(
                "Proxy-Authorization: Basic {}\r\n",
                STANDARD.encode(format!("{user}:{pass}"))
            )
        };
        s.write_all(format!("CONNECT {addr} HTTP/1.1\r\nHost: {addr}\r\n{auth}\r\n").as_bytes())
            .await?;
        let response = protocol::header(&mut s).await?;
        if !matches!(response_status(&response), Some(200..=299)) {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionRefused,
                TargetRejected,
            ));
        }
    } else {
        socks5_handshake(&mut s, user, pass).await?;
        let mut buf = vec![5, 1, 0];
        encode_socks5_addr(d, &mut buf)?;
        s.write_all(&buf).await?;
        let mut head = [0; 3];
        s.read_exact(&mut head).await?;
        if head != [5, 0, 0] {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionRefused,
                TargetRejected,
            ));
        }
        protocol::address(&mut s).await?;
        s.read_u16().await?;
    }
    Ok(Box::new(s))
}

// One retry ledger for dialing and the optional TLS first flight. Client
// think time is deliberately excluded from the upstream time budget.
pub struct DialPlan {
    pub remaining: Duration,
    pub tried: Vec<usize>,
    pub current: Option<crate::route::Attempt>,
}

impl DialPlan {
    pub fn new() -> Self {
        Self {
            remaining: Duration::from_millis(11900),
            tried: Vec::new(),
            current: None,
        }
    }

    pub fn delivered(&mut self, c: &Config, d: &Endpoint) {
        if let Some(attempt) = self.current.take() {
            c.failover.success(&d.host, &attempt);
        }
    }

    pub fn target_failed(&mut self, c: &Config, d: &Endpoint) {
        if let Some(attempt) = self.current.take() {
            c.failure(&d.host, &attempt, false);
        }
    }

    pub async fn next<T, F, Fut>(
        &mut self,
        c: &Config,
        d: &Endpoint,
        exit: Exit,
        udp: bool,
        dial: F,
    ) -> io::Result<(T, usize)>
    where
        F: Fn(usize) -> Fut,
        Fut: std::future::Future<Output = io::Result<T>>,
    {
        let primary = match exit {
            Exit::Node(i) | Exit::Pinned(i) | Exit::Regional(i) | Exit::Ai(i) => i,
            _ => return Err(bad()),
        };
        let mut candidates = if udp {
            c.transport_candidates(&d.host, primary, exit, true)
        } else {
            c.candidates(&d.host, primary, exit)
        };
        candidates.retain(|i| !self.tried.contains(i));
        candidates.truncate(4usize.saturating_sub(self.tried.len()));
        let strict = matches!(exit, Exit::Pinned(_)) || !c.fallback || c.nodes.len() == 1;
        let first_dial = self.tried.is_empty();
        let mut last = io::Error::from(io::ErrorKind::NotConnected);
        for (pos, &idx) in candidates.iter().enumerate() {
            if self.remaining.is_zero() {
                break;
            }
            let Some(attempt) = c.failover.begin(idx, strict) else {
                continue;
            };
            if !self.tried.is_empty() {
                c.failover.attempts.fetch_add(1, Relaxed);
            }
            self.tried.push(idx);
            let share = self.remaining / (candidates.len() - pos) as u32;
            let budget = if strict {
                share
            } else {
                share.min(Duration::from_secs(6))
            };
            let started = tokio::time::Instant::now();
            let result = tokio::time::timeout(budget, dial(idx))
                .await
                .unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into()));
            let elapsed = started.elapsed();
            self.remaining = self.remaining.saturating_sub(elapsed);
            match result {
                Ok(pipe) => {
                    c.failover.observe(&attempt, elapsed, true);
                    if first_dial && self.tried.len() > 1 {
                        c.failover.recovered.fetch_add(1, Relaxed);
                    }
                    self.current = Some(attempt);
                    return Ok((pipe, idx));
                }
                Err(err) => {
                    use io::ErrorKind::*;
                    // A refused destination, a retired network, or a local
                    // queue limit is not evidence of a broken upstream.
                    if !matches!(
                        err.kind(),
                        Interrupted | WouldBlock | AddrInUse | AddrNotAvailable | OutOfMemory
                    ) {
                        let node_fault = !err.get_ref().is_some_and(|e| e.is::<TargetRejected>());
                        if node_fault {
                            c.failover.observe(&attempt, elapsed, false);
                        }
                        c.failure(&d.host, &attempt, node_fault);
                    }
                    last = err;
                }
            }
        }
        Err(last)
    }
}

#[derive(Debug)]
struct TargetRejected;
impl std::fmt::Display for TargetRejected {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("upstream rejected destination")
    }
}
impl std::error::Error for TargetRejected {}

pub async fn dial_resolved(
    c: &Config,
    d: &Endpoint,
    exit: Exit,
) -> io::Result<(Pipe, Exit, DialPlan)> {
    let mut plan = DialPlan::new();
    if exit == Exit::Direct {
        let started = tokio::time::Instant::now();
        let p = tcp_if(d, c.port, c.outbound_if.load(Relaxed)).await?;
        plan.remaining = plan.remaining.saturating_sub(started.elapsed());
        return Ok((p, Exit::Direct, plan));
    }
    let (pipe, idx) = plan.next(c, d, exit, false, |i| dial_node(c, d, i)).await?;
    Ok((pipe, Exit::Node(idx), plan))
}

#[allow(dead_code)]
pub async fn dial(c: &Config, d: &Endpoint, exit: Exit) -> io::Result<Pipe> {
    dial_resolved(c, d, exit).await.map(|(p, _, _)| p)
}

fn response_status(bytes: &[u8]) -> Option<u16> {
    let mut fields = [httparse::EMPTY_HEADER; 100];
    let mut res = httparse::Response::new(&mut fields);
    if res.parse(bytes).ok()?.is_complete() { res.code } else { None }
}

pub async fn probe(c: &Config, i: usize, url: &str) -> Result<(), String> {
    let u: http::Uri = url.parse().map_err(|_| "target")?;
    let a = u.authority().ok_or("target")?;
    if u.scheme_str() != Some("https") || a.as_str().contains('@') {
        return Err("target".into());
    }
    let d = Endpoint::new(a.host(), a.port_u16().unwrap_or(443)).map_err(|_| "target")?;
    if !c.nodes.get(i).is_some_and(|n| n["type"] != "disabled") {
        return Err("unsupported".into());
    }
    let attempt = c.failover.begin(i, false).ok_or("cooldown")?;
    let stream = dial_node(c, &d, i).await.map_err(|_| "connect")?;
    let mut s = BufReader::new(tls(stream, &d.host).await.map_err(|_| "tls")?);
    let path = u.path_and_query().map(|p| p.as_str()).unwrap_or("/");
    s.write_all(
        format!("GET {path} HTTP/1.1\r\nHost: {a}\r\nConnection: close\r\n\r\n").as_bytes(),
    )
    .await
    .map_err(|_| "response")?;
    let header = protocol::header(&mut s).await.map_err(|_| "response")?;
    let code = response_status(&header).ok_or("response")?;
    if !(200..=299).contains(&code) {
        return Err(format!("http_{code}"));
    }
    c.failover.success(&d.host, &attempt);
    Ok(())
}

#[test]
fn port_collision_retry_is_bounded_and_preserves_refusals() {
    use io::ErrorKind::{AddrInUse, ConnectionRefused};
    let mut calls = 0;
    assert_eq!(retry_port_collision(|| {
        calls += 1;
        if calls == 1 { Err(AddrInUse.into()) } else { Ok(7) }
    }).unwrap(), 7);
    for (kind, expected) in [(AddrInUse, 2), (ConnectionRefused, 1)] {
        calls = 0;
        let error = retry_port_collision::<()>(|| {
            calls += 1;
            Err(kind.into())
        }).unwrap_err();
        assert_eq!(error.kind(), kind);
        assert_eq!(calls, expected);
    }
}

#[test]
fn tls_sessions_are_scoped_to_ordered_alpn_and_trust_policy() {
    assert!(Arc::ptr_eq(&root_store(), &root_store()));
    let mut protocols = [b"h2".to_vec(), b"http/1.1".to_vec()];
    let pin = "ab".repeat(32);
    let get = |p: &[Vec<u8>], fp: Option<&str>| cached_tls_config(p, fp).unwrap();
    let plain = get(&protocols, None);
    let pinned = get(&protocols, Some(&pin));
    assert!(Arc::ptr_eq(&get(&[], None), &get(&[], Some(""))));
    assert!(Arc::ptr_eq(&get(&[], Some(&pin)), &get(&[], Some(&pin))));
    assert!(!Arc::ptr_eq(&pinned, &get(&[], Some(&pin))));
    assert!(Arc::ptr_eq(&plain, &get(&protocols, None)));
    assert!(Arc::ptr_eq(&pinned, &get(&protocols, Some(&pin.to_uppercase()))));
    assert!(!Arc::ptr_eq(&plain, &pinned));
    assert!(!Arc::ptr_eq(&pinned, &get(&protocols, Some(&"cd".repeat(32)))));
    assert!(cached_tls_config(&protocols, Some("invalid")).is_err());
    protocols.reverse();
    assert!(!Arc::ptr_eq(&pinned, &get(&protocols, Some(&pin))));
}
