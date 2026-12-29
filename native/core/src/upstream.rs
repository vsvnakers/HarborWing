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
    sync::{atomic::Ordering::Relaxed, Arc, OnceLock},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader},
    net::TcpStream,
    task::JoinSet,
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
        .with_time(Duration::from_secs(30))
        .with_interval(Duration::from_secs(10));
    let _ = SockRef::from(stream).set_tcp_keepalive(&keepalive);
}

fn root_store() -> RootCertStore {
    RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned())
}

pub fn parse_sha256_fingerprint(raw: &str) -> io::Result<[u8; 32]> {
    let cleaned: String = raw
        .trim()
        .strip_prefix("sha256/")
        .or_else(|| raw.trim().strip_prefix("SHA256:"))
        .unwrap_or(raw.trim())
        .chars()
        .filter(|c| !matches!(c, ':' | '-' | ' ' | '\t'))
        .collect();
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
        .decode(&cleaned)
        .or_else(|_| STANDARD_NO_PAD.decode(&cleaned))
        .or_else(|_| URL_SAFE.decode(&cleaned))
        .or_else(|_| URL_SAFE_NO_PAD.decode(&cleaned))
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
    let mut cfg = if let Some(fp) = fingerprint.filter(|s| !s.is_empty()) {
        let expected = parse_sha256_fingerprint(fp)?;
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
    if let Some(protos) = alpn.filter(|p| !p.is_empty()) {
        cfg.alpn_protocols = protos.to_vec();
    }
    Ok(cfg)
}

fn default_tls_connector() -> &'static TlsConnector {
    static TLS: OnceLock<TlsConnector> = OnceLock::new();
    TLS.get_or_init(|| {
        let mut cfg = ClientConfig::builder()
            .with_root_certificates(root_store())
            .with_no_client_auth();
        cfg.resumption = Resumption::in_memory_sessions(256);
        TlsConnector::from(Arc::new(cfg))
    })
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
    let connector = if alpn.is_some_and(|p| !p.is_empty()) || fingerprint.is_some_and(|f| !f.is_empty()) {
        TlsConnector::from(Arc::new(build_tls_client_config(alpn, fingerprint)?))
    } else {
        default_tls_connector().clone()
    };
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

pub(crate) async fn connect_addr(addr: SocketAddr, if_index: u32) -> io::Result<TcpStream> {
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
    if let Some(addr) = crate::dialer::literal(&d.host, d.port, local) {
        return Ok(Box::new(connect_addr(addr?, if_index).await?));
    }
    let candidates = crate::dialer::candidates(&d.host, d.port, local, if_index).await?;
    if candidates.len() == 1 {
        return Ok(Box::new(connect_addr(candidates[0], if_index).await?));
    }
    let mut pending = candidates.into_iter();
    let mut attempts = JoinSet::new();
    let mut last = bad();
    // Start another candidate immediately on failure. A stalled connection
    // gets a short head start; dropping the set cancels all losing attempts.
    loop {
        if let Some(addr) = pending.next() {
            attempts.spawn(connect_addr(addr, if_index));
        }
        if attempts.is_empty() {
            return Err(last);
        }
        tokio::select! {
            result = attempts.join_next() => match result {
                Some(Ok(Ok(stream))) => return Ok(Box::new(stream)),
                Some(Ok(Err(error))) => last = error,
                _ => {}
            },
            _ = tokio::time::sleep(Duration::from_millis(150)), if pending.len() > 0 => {}
        }
    }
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

    // P1: Reuse an existing pooled HTTP/2 connection for gRPC nodes before dialing TCP/TLS.
    if network == "grpc" {
        if let Some(idx) = node_idx {
            let grpc_opts = crate::grpc::GrpcOptions::from_node(n, default_host)?;
            if let Some(stream) = c.grpc.try_open_cached(idx, &grpc_opts).await {
                return Ok(stream);
            }
        }
    }

    let if_index = c.outbound_if.load(Relaxed);
    let mut stream = tcp_if(&node, c.port, if_index).await?;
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
    match network {
        "ws" => {
            let ws_opts = crate::ws::WsOptions::from_node(n, default_host)?;
            stream = crate::ws::connect(stream, &ws_opts).await?;
        }
        "httpupgrade" => {
            let ws_opts = crate::ws::WsOptions::from_node(n, default_host)?;
            stream = crate::ws::connect_httpupgrade(stream, &ws_opts).await?;
        }
        "grpc" => {
            let grpc_opts = crate::grpc::GrpcOptions::from_node(n, default_host)?;
            stream = if let Some(idx) = node_idx {
                c.grpc.store_and_open(idx, stream, &grpc_opts).await?
            } else {
                crate::grpc::connect(stream, &grpc_opts).await?
            };
        }
        _ => {}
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
        if !success(&response) {
            return Err(bad());
        }
    } else {
        socks5_handshake(&mut s, user, pass).await?;
        let mut buf = vec![5, 1, 0];
        encode_socks5_addr(d, &mut buf)?;
        s.write_all(&buf).await?;
        let mut head = [0; 3];
        s.read_exact(&mut head).await?;
        if head != [5, 0, 0] {
            return Err(bad());
        }
        protocol::address(&mut s).await?;
        s.read_u16().await?;
    }
    Ok(Box::new(s))
}

pub async fn dial_resolved(c: &Config, d: &Endpoint, exit: Exit) -> io::Result<(Pipe, Exit)> {
    if exit == Exit::Direct {
        let p = tcp_if(d, c.port, c.outbound_if.load(Relaxed)).await?;
        return Ok((p, Exit::Direct));
    }
    let primary = match exit {
        Exit::Node(i) | Exit::Pinned(i) | Exit::Regional(i) => i,
        _ => return Err(bad()),
    };
    if matches!(exit, Exit::Pinned(_)) || !c.fallback || c.nodes.len() <= 1 {
        let p = dial_node(c, d, primary).await?;
        return Ok((p, Exit::Node(primary)));
    }
    let candidates = c
        .failover
        .candidates(&d.host, primary, c.nodes.len(), c.peers_of(primary), matches!(exit, Exit::Regional(_)));
    let mut last_err = bad();
    // Reserve time for each candidate within the outer 12-second deadline.
    let deadline = tokio::time::Instant::now() + Duration::from_millis(11900);
    for (attempt, &idx) in candidates.iter().enumerate() {
        let started = tokio::time::Instant::now();
        let remaining = deadline.saturating_duration_since(started);
        let budget = (remaining / (candidates.len() - attempt) as u32).min(Duration::from_secs(6));
        let result = tokio::time::timeout(budget, dial_node(c, d, idx)).await;
        c.failover.observe(idx, started.elapsed(), matches!(result, Ok(Ok(_))));
        match result {
            Ok(Ok(pipe)) => {
                c.failover.mark_good(&d.host, idx);
                if attempt > 0 {
                    c.failover.recovered.fetch_add(1, Relaxed);
                }
                return Ok((pipe, Exit::Node(idx)));
            }
            Ok(Err(e)) => {
                last_err = e;
                c.failover.mark_bad(&d.host, idx);
                if attempt + 1 < candidates.len() {
                    c.failover.attempts.fetch_add(1, Relaxed);
                }
            }
            Err(_) => {
                last_err = io::ErrorKind::TimedOut.into();
                c.failover.mark_bad(&d.host, idx);
                if attempt + 1 < candidates.len() {
                    c.failover.attempts.fetch_add(1, Relaxed);
                }
            }
        }
    }
    Err(last_err)
}

pub async fn dial_failover_retry(
    c: &Config,
    d: &Endpoint,
    exit: Exit,
    tried: &[usize],
    remaining: Duration,
) -> io::Result<(Pipe, usize)> {
    let primary = match exit {
        Exit::Node(i) | Exit::Regional(i) => i,
        _ => return Err(bad()),
    };
    if !c.fallback || c.nodes.len() <= 1 || remaining.is_zero() {
        return Err(bad());
    }
    let candidates: Vec<usize> = c
        .failover
        .candidates(
            &d.host,
            primary,
            c.nodes.len(),
            c.peers_of(primary),
            matches!(exit, Exit::Regional(_)),
        )
        .into_iter()
        .filter(|idx| !tried.contains(idx))
        .collect();
    if candidates.is_empty() {
        return Err(bad());
    }
    let mut last_err = bad();
    let deadline = tokio::time::Instant::now() + remaining;
    for (pos, &idx) in candidates.iter().enumerate() {
        let started = tokio::time::Instant::now();
        let left = deadline.saturating_duration_since(started);
        if left.is_zero() {
            break;
        }
        c.failover.attempts.fetch_add(1, Relaxed);
        let budget = (left / (candidates.len() - pos) as u32).min(Duration::from_secs(5));
        let result = tokio::time::timeout(budget, dial_node(c, d, idx)).await;
        c.failover
            .observe(idx, started.elapsed(), matches!(result, Ok(Ok(_))));
        match result {
            Ok(Ok(pipe)) => return Ok((pipe, idx)),
            Ok(Err(e)) => {
                last_err = e;
                c.failover.mark_bad(&d.host, idx);
            }
            Err(_) => {
                last_err = io::ErrorKind::TimedOut.into();
                c.failover.mark_bad(&d.host, idx);
            }
        }
    }
    Err(last_err)
}

#[allow(dead_code)]
pub async fn dial(c: &Config, d: &Endpoint, exit: Exit) -> io::Result<Pipe> {
    dial_resolved(c, d, exit).await.map(|(p, _)| p)
}

fn success(bytes: &[u8]) -> bool {
    let mut fields = [httparse::EMPTY_HEADER; 100];
    let mut res = httparse::Response::new(&mut fields);
    res.parse(bytes).is_ok_and(|v| v.is_complete()) && matches!(res.code, Some(200..=299))
}

pub async fn probe(c: &Config, i: usize, url: &str) -> io::Result<()> {
    let u: http::Uri = url.parse().map_err(|_| bad())?;
    let a = u.authority().ok_or_else(bad)?;
    if u.scheme_str() != Some("https") || a.as_str().contains('@') {
        return Err(bad());
    }
    let d = Endpoint::new(a.host(), a.port_u16().unwrap_or(443))?;
    let stream = dial_node(c, &d, i).await?;
    let mut s = BufReader::new(tls(stream, &d.host).await?);
    let path = u.path_and_query().map(|p| p.as_str()).unwrap_or("/");
    s.write_all(
        format!("GET {path} HTTP/1.1\r\nHost: {a}\r\nConnection: close\r\n\r\n").as_bytes(),
    )
    .await?;
    if !success(&protocol::header(&mut s).await?) {
        return Err(bad());
    }
    Ok(())
}
