//! Layer-3 TUN engine: pure-Rust userspace TCP/IP stack (smoltcp), L3 UDP NAT,
//! DNS hijacking (any:53), ICMP echo responder, TLS/HTTP sniffing, and Windows Wintun / macOS utun adapters.
use crate::{
    bad, dns,
    route::{Config, Exit},
    sniff, upstream, ConnMeta, Endpoint, Meter, Stats, Traffic,
};
use smoltcp::{
    iface::{Config as IfaceConfig, Interface, SocketHandle, SocketSet},
    phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken},
    socket::tcp::{self, Socket as TcpSocket, SocketBuffer as TcpBuffer},
    time::Instant as SmolInstant,
    wire::{HardwareAddress, IpAddress, IpCidr, IpListenEndpoint},
};
use std::{
    collections::{HashMap, VecDeque},
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    pin::Pin,
    sync::{
        atomic::{AtomicBool, Ordering::Relaxed},
        Arc,
    },
    task::{Context, Poll},
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
    sync::mpsc,
    task::JoinSet,
    time::timeout,
};

const MAX_TUN_TCP: usize = if crate::LOW_MEMORY { 64 } else { 1024 };
const MAX_TUN_UDP: usize = if crate::LOW_MEMORY { 48 } else { 1024 };

// Pick both windows at listen time, before TCP negotiates window scaling.
// Existing sockets keep their initial buffers across changes in load.
fn tcp_buffer_size(active: usize) -> usize {
    match active {
        _ if crate::LOW_MEMORY => 16384,
        0..64 => 65536,
        64..512 => 32768,
        _ => 16384,
    }
}
const BRIDGE_DEPTH: usize = if crate::LOW_MEMORY { 4 } else { 32 };
const READ_CHUNK: usize = if crate::LOW_MEMORY { 8192 } else { 16384 };
const WRITE_CHUNK: usize = if crate::LOW_MEMORY { 8192 } else { 32768 };
const UDP_DEPTH: usize = if crate::LOW_MEMORY { 8 } else { 64 };
const UDP_IDLE_SECS: u64 = 60;

/// RFC 1071 ones-complement internet checksum.
pub fn internet_checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut chunks = data.chunks_exact(2);
    for c in &mut chunks {
        sum += u16::from_be_bytes([c[0], c[1]]) as u32;
    }
    if let Some(&b) = chunks.remainder().first() {
        sum += (b as u32) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn udp_ipv4_checksum(src: Ipv4Addr, dst: Ipv4Addr, udp_packet: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let s = src.octets();
    let d = dst.octets();
    sum += u16::from_be_bytes([s[0], s[1]]) as u32;
    sum += u16::from_be_bytes([s[2], s[3]]) as u32;
    sum += u16::from_be_bytes([d[0], d[1]]) as u32;
    sum += u16::from_be_bytes([d[2], d[3]]) as u32;
    sum += 17u32; // UDP protocol
    sum += udp_packet.len() as u32;
    let mut chunks = udp_packet.chunks_exact(2);
    for c in &mut chunks {
        sum += u16::from_be_bytes([c[0], c[1]]) as u32;
    }
    if let Some(&b) = chunks.remainder().first() {
        sum += (b as u32) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    let res = !(sum as u16);
    if res == 0 {
        0xffff
    } else {
        res
    }
}

pub fn build_ipv4_udp(
    src_ip: Ipv4Addr,
    src_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
    payload: &[u8],
) -> Option<Vec<u8>> {
    let udp_len = 8usize.checked_add(payload.len())?;
    let total_len = 20usize.checked_add(udp_len)?;
    if total_len > 65535 {
        return None;
    }
    let mut pkt = vec![0u8; total_len];
    pkt[0] = 0x45; // IPv4, IHL=5
    pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    pkt[6] = 0x40; // Don't Fragment
    pkt[8] = 64; // TTL
    pkt[9] = 17; // UDP
    pkt[12..16].copy_from_slice(&src_ip.octets());
    pkt[16..20].copy_from_slice(&dst_ip.octets());
    let ip_ck = internet_checksum(&pkt[..20]);
    pkt[10..12].copy_from_slice(&ip_ck.to_be_bytes());

    pkt[20..22].copy_from_slice(&src_port.to_be_bytes());
    pkt[22..24].copy_from_slice(&dst_port.to_be_bytes());
    pkt[24..26].copy_from_slice(&(udp_len as u16).to_be_bytes());
    pkt[28..].copy_from_slice(payload);
    let udp_ck = udp_ipv4_checksum(src_ip, dst_ip, &pkt[20..]);
    pkt[26..28].copy_from_slice(&udp_ck.to_be_bytes());
    Some(pkt)
}

pub fn build_icmp_echo_reply(req: &[u8]) -> Option<Vec<u8>> {
    if req.len() < 28 || (req[0] >> 4) != 4 || req[9] != 1 {
        return None;
    }
    let ihl = ((req[0] & 0x0f) as usize) * 4;
    if ihl < 20 || req.len() < ihl + 8 {
        return None;
    }
    // ICMP Echo Request: type=8, code=0
    if req[ihl] != 8 || req[ihl + 1] != 0 {
        return None;
    }
    let icmp_body = &req[ihl..];
    let total = 20 + icmp_body.len();
    let mut pkt = vec![0u8; total];
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    pkt[8] = 64;
    pkt[9] = 1; // ICMP
                // Swap src and dst
    pkt[12..16].copy_from_slice(&req[16..20]);
    pkt[16..20].copy_from_slice(&req[12..16]);
    let ip_ck = internet_checksum(&pkt[..20]);
    pkt[10..12].copy_from_slice(&ip_ck.to_be_bytes());

    pkt[20..].copy_from_slice(icmp_body);
    pkt[20] = 0; // Echo Reply
    pkt[22] = 0;
    pkt[23] = 0;
    let icmp_ck = internet_checksum(&pkt[20..]);
    pkt[22..24].copy_from_slice(&icmp_ck.to_be_bytes());
    Some(pkt)
}

fn ipv6_pseudo_checksum(src: Ipv6Addr, dst: Ipv6Addr, next_hdr: u8, payload: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    for chunk in src.octets().chunks_exact(2) {
        sum += u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
    }
    for chunk in dst.octets().chunks_exact(2) {
        sum += u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
    }
    let len = payload.len() as u32;
    sum += (len >> 16) + (len & 0xffff);
    sum += next_hdr as u32;
    let mut chunks = payload.chunks_exact(2);
    for c in &mut chunks {
        sum += u16::from_be_bytes([c[0], c[1]]) as u32;
    }
    if let Some(&b) = chunks.remainder().first() {
        sum += (b as u32) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

pub fn build_ipv6_udp(
    src_ip: Ipv6Addr,
    src_port: u16,
    dst_ip: Ipv6Addr,
    dst_port: u16,
    payload: &[u8],
) -> Option<Vec<u8>> {
    let udp_len = 8usize.checked_add(payload.len())?;
    if udp_len > 65535 {
        return None;
    }
    let mut pkt = vec![0u8; 40 + udp_len];
    pkt[0] = 0x60; // IPv6
    pkt[4..6].copy_from_slice(&(udp_len as u16).to_be_bytes());
    pkt[6] = 17; // UDP
    pkt[7] = 64; // Hop Limit
    pkt[8..24].copy_from_slice(&src_ip.octets());
    pkt[24..40].copy_from_slice(&dst_ip.octets());

    pkt[40..42].copy_from_slice(&src_port.to_be_bytes());
    pkt[42..44].copy_from_slice(&dst_port.to_be_bytes());
    pkt[44..46].copy_from_slice(&(udp_len as u16).to_be_bytes());
    pkt[48..].copy_from_slice(payload);
    let mut ck = ipv6_pseudo_checksum(src_ip, dst_ip, 17, &pkt[40..]);
    if ck == 0 {
        ck = 0xffff;
    }
    pkt[46..48].copy_from_slice(&ck.to_be_bytes());
    Some(pkt)
}

pub fn build_icmpv6_echo_reply(req: &[u8]) -> Option<Vec<u8>> {
    if req.len() < 48 || (req[0] >> 4) != 6 || req[6] != 58 {
        return None;
    }
    let payload_len = u16::from_be_bytes([req[4], req[5]]) as usize;
    if payload_len < 8 || req.len() < 40 + payload_len {
        return None;
    }
    // ICMPv6 Echo Request: type=128, code=0
    if req[40] != 128 || req[41] != 0 {
        return None;
    }
    let mut src_bytes = [0u8; 16];
    let mut dst_bytes = [0u8; 16];
    src_bytes.copy_from_slice(&req[8..24]);
    dst_bytes.copy_from_slice(&req[24..40]);
    let reply_src = Ipv6Addr::from(dst_bytes);
    let reply_dst = Ipv6Addr::from(src_bytes);

    let mut pkt = vec![0u8; 40 + payload_len];
    pkt[0] = 0x60;
    pkt[4..6].copy_from_slice(&(payload_len as u16).to_be_bytes());
    pkt[6] = 58; // ICMPv6
    pkt[7] = 64;
    pkt[8..24].copy_from_slice(&reply_src.octets());
    pkt[24..40].copy_from_slice(&reply_dst.octets());
    pkt[40..].copy_from_slice(&req[40..40 + payload_len]);
    pkt[40] = 129; // Echo Reply
    pkt[42] = 0;
    pkt[43] = 0;
    let ck = ipv6_pseudo_checksum(reply_src, reply_dst, 58, &pkt[40..]);
    pkt[42..44].copy_from_slice(&ck.to_be_bytes());
    Some(pkt)
}

fn build_ip_udp(src: SocketAddr, dst: SocketAddr, payload: &[u8]) -> Option<Vec<u8>> {
    match (src, dst) {
        (SocketAddr::V4(s), SocketAddr::V4(d)) => {
            build_ipv4_udp(*s.ip(), s.port(), *d.ip(), d.port(), payload)
        }
        (SocketAddr::V6(s), SocketAddr::V6(d)) => {
            build_ipv6_udp(*s.ip(), s.port(), *d.ip(), d.port(), payload)
        }
        _ => None,
    }
}

/// Virtual IPv4 device bridging raw packet queues into `smoltcp`.
struct VirtualDevice {
    rx: VecDeque<(usize, Vec<u8>)>,
    tx: VecDeque<Vec<u8>>,
    mtu: usize,
    dns_name: Endpoint,
    udp_batch: usize,
}

impl VirtualDevice {
    fn new(mtu: usize) -> Self {
        Self {
            rx: VecDeque::with_capacity(40),
            tx: VecDeque::with_capacity(256),
            mtu,
            udp_batch: 0,
            dns_name: Endpoint { host: String::with_capacity(253), port: 53 },
        }
    }
}

struct VecRxToken(Vec<u8>);
impl RxToken for VecRxToken {
    fn consume<R, F>(mut self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&mut self.0)
    }
}

struct VecTxToken<'a>(&'a mut VecDeque<Vec<u8>>);
impl<'a> TxToken for VecTxToken<'a> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = vec![0u8; len];
        let r = f(&mut buf);
        self.0.push_back(buf);
        r
    }
}

impl Device for VirtualDevice {
    type RxToken<'a>
        = VecRxToken
    where
        Self: 'a;
    type TxToken<'a>
        = VecTxToken<'a>
    where
        Self: 'a;

    fn receive(&mut self, _ts: SmolInstant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let (_, pkt) = self.rx.pop_front()?;
        Some((VecRxToken(pkt), VecTxToken(&mut self.tx)))
    }

    fn transmit(&mut self, _ts: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(VecTxToken(&mut self.tx))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        caps
    }
}

/// AsyncRead + AsyncWrite stream exposed to the proxy pipeline for one accepted TUN TCP flow.
struct TunTcpStream {
    rx: mpsc::Receiver<Vec<u8>>,
    tx: tokio_util::sync::PollSender<Vec<u8>>,
    wake: mpsc::Sender<()>,
    read_buf: Vec<u8>,
    read_pos: usize,
    shutdown: bool,
}

impl AsyncRead for TunTcpStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.read_pos < this.read_buf.len() {
            let avail = &this.read_buf[this.read_pos..];
            let n = avail.len().min(buf.remaining());
            buf.put_slice(&avail[..n]);
            this.read_pos += n;
            if this.read_pos >= this.read_buf.len() {
                this.read_buf = Vec::new();
                this.read_pos = 0;
            }
            return Poll::Ready(Ok(()));
        }
        match this.rx.poll_recv(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(None) => Poll::Ready(Ok(())),
            Poll::Ready(Some(chunk)) => {
                let n = chunk.len().min(buf.remaining());
                buf.put_slice(&chunk[..n]);
                if n < chunk.len() {
                    this.read_buf = chunk;
                    this.read_pos = n;
                }
                // Only a full queue can leave unread bytes parked in smoltcp.
                // After freeing a slot, the sole receiver sees capacity <= 1
                // in that case, even if the producer has already refilled it.
                if this.rx.capacity() <= 1 {
                    let _ = this.wake.try_send(());
                }
                Poll::Ready(Ok(()))
            }
        }
    }
}

impl AsyncWrite for TunTcpStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.shutdown {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "tun tcp closed",
            )));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        // Reserve before copying so a full bridge parks instead of allocating
        // and waking itself until the TCP window opens.
        std::task::ready!(this.tx.poll_reserve(cx)).map_err(|_| io::ErrorKind::BrokenPipe)?;
        let take = buf.len().min(WRITE_CHUNK);
        this.tx.send_item(buf[..take].to_vec()).map_err(|_| io::ErrorKind::BrokenPipe)?;
        let _ = this.wake.try_send(());
        Poll::Ready(Ok(take))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // poll_write publishes every chunk immediately.
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.shutdown = true;
        // The receiver observes EOF after draining even when the queue is full.
        this.tx.abort_send();
        this.tx.close();
        let _ = this.wake.try_send(());
        Poll::Ready(Ok(()))
    }
}

// smoltcp matches incoming segments by linearly searching a SocketSet.
// Keep one interface and one ordered ingress queue, but limit the search
// to the same set for every segment of a four-tuple, including retransmits.
const TCP_SETS: usize = if crate::LOW_MEMORY { 1 } else { 16 };
type TcpSets = [SocketSet<'static>; TCP_SETS];

fn poll_tcp_egress(
    iface: &mut Interface,
    ts: SmolInstant,
    device: &mut VirtualDevice,
    sockets: &mut TcpSets,
) -> bool {
    let mut changed = false;
    for set in sockets {
        changed |= iface.poll_egress(ts, device, set) != smoltcp::iface::PollResult::None;
    }
    changed
}

struct TcpBridge {
    set: usize,
    handle: SocketHandle,
    to_app: mpsc::Sender<Vec<u8>>,
    from_app: mpsc::Receiver<Vec<u8>>,
    pending_tx: Vec<u8>,
    pending_pos: usize,
    app_eof: bool,
    last_active: Instant,
}

struct UdpNatEntry {
    tx: mpsc::Sender<UdpPayload>,
    last_used: Instant,
}

struct UdpPayload {
    frame: Vec<u8>,
    offset: usize,
}

impl UdpPayload {
    fn bytes(&self) -> &[u8] {
        &self.frame[self.offset..]
    }
}

fn tun_route(
    _c: &Config, _dst: SocketAddr, route: (Exit, &'static str),
) -> (Exit, &'static str) {
    #[cfg(target_os = "macos")]
    if _dst.port() == 53 && _c.tun.system_dns.contains(&_dst.ip()) && route.0 != Exit::Reject {
        return (Exit::Direct, "SYSTEM-DNS");
    }
    route
}

async fn handle_tun_tcp(
    mut stream: TunTcpStream,
    src: SocketAddr,
    dst: SocketAddr,
    c: Arc<Config>,
    stats: Arc<Stats>,
) -> io::Result<()> {
    let mut d = Endpoint::new(&dst.ip().to_string(), dst.port())?;
    let was_fake = c.dns.restore_flag(&mut d)?;

    // If destination is a raw IP (not restored from Fake-IP), peek initial bytes to sniff
    // TLS ClientHello SNI or HTTP Host header for domain-based routing accuracy.
    let mut initial = Vec::new();
    if !was_fake {
        let mut peek_buf = vec![0u8; 4096];
        if let Ok(Ok(n)) = timeout(Duration::from_millis(150), stream.read(&mut peek_buf)).await {
            if n > 0 {
                peek_buf.truncate(n);
                if let Some(domain) = sniff::sniff_domain(&peek_buf) {
                    if let Ok(ep) = Endpoint::new(&domain, dst.port()) {
                        d = ep;
                    }
                }
                initial = peek_buf;
            }
        }
    }

    let ((exit, rule, rule_index), proc_name) = c.route_connection_async(&d, false, src, Some(dst)).await;
    let (exit, rule) = tun_route(&c, dst, (exit, rule));
    if exit == Exit::Reject {
        stats.rejected.fetch_add(1, Relaxed);
        let _ = stream.shutdown().await;
        return Ok(());
    }

    let started = tokio::time::Instant::now();
    let (pipe, used_exit, plan) =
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
                            started.elapsed().as_millis() as u64,
                        );
                    }
                }
                pair
            }
        Err(err) => {
            let label = match exit {
                Exit::Node(i) | Exit::Pinned(i) | Exit::Regional(i) | Exit::Ai(i) => format!("N{i}"),
                _ => "DIRECT".into(),
            };
            stats.record_incident(&d.host, d.port, rule, label, "dial", crate::classify_io_err(&err),
                false, None, started.elapsed().as_millis() as u64);
            let _ = stream.shutdown().await;
            return Ok(());
        }
    };

    let id = stats.seq.fetch_add(1, Relaxed);
    let t = Arc::new(Traffic::default());
    let chain = used_exit.chain();
    let meta = ConnMeta {
        host: d.host.clone(),
        dst_port: d.port,
        src_ip: src.ip().to_string(),
        src_port: src.port(),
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
    let _ = crate::relay_with_handshake_failover(
        &mut stream,
        &mut remote,
        initial,
        &c,
        &d,
        rule,
        exit,
        used_exit,
        plan,
    )
    .await;
    Ok(())
}

async fn handle_tun_udp(
    src: SocketAddr,
    dst: SocketAddr,
    c: Arc<Config>,
    stats: Arc<Stats>,
    mut rx: mpsc::Receiver<UdpPayload>,
    tx_out: mpsc::Sender<Vec<u8>>,
) -> io::Result<()> {
    let mut d = Endpoint::new(&dst.ip().to_string(), dst.port())?;
    if c.dns.restore(&mut d).is_err() {
        return Ok(());
    }
    let ((exit, rule, rule_index), proc_name) = c.route_connection_async(&d, true, src, None).await;
    let (exit, rule) = tun_route(&c, dst, (exit, rule));
    if exit == Exit::Reject {
        stats.rejected.fetch_add(1, Relaxed);
        return Ok(());
    }
    let (socket, used_exit, mut plan) = stats.dial_datagram(&c, &d, exit, rule).await?;
    let id = stats.seq.fetch_add(1, Relaxed);
    let traffic = Arc::new(Traffic::default());
    let chain = used_exit.chain();
    let meta = ConnMeta {
        host: d.host.clone(),
        dst_port: d.port,
        src_ip: src.ip().to_string(),
        src_port: src.port(),
        network: "udp",
        rule,
        rule_index,
        requested: exit,
        chain,
        process: proc_name,
    };
    if !stats.insert(id, meta, traffic.clone()) {
        return Ok(());
    }
    struct Guard(Arc<Stats>, u64);
    impl Drop for Guard {
        fn drop(&mut self) {
            self.0.remove(self.1);
        }
    }
    let _guard = Guard(stats.clone(), id);

    let mut buf = Vec::new();
    let idle = tokio::time::sleep(Duration::from_secs(UDP_IDLE_SECS));
    tokio::pin!(idle);
    loop {
        let (size, reply) = {
            let received = receive_udp(&socket, &mut buf, dst, src);
            tokio::pin!(received);
            loop {
                tokio::select! {
                    pkt = rx.recv() => {
                        let Some(pkt) = pkt else { return Ok(()) };
                        socket.send(pkt.bytes()).await?;
                        stats.total.up.fetch_add(pkt.bytes().len() as u64, Relaxed);
                        traffic.up.fetch_add(pkt.bytes().len() as u64, Relaxed);
                        idle.as_mut().reset(tokio::time::Instant::now() + Duration::from_secs(UDP_IDLE_SECS));
                    }
                    sz = &mut received => {
                        idle.as_mut().reset(tokio::time::Instant::now() + Duration::from_secs(UDP_IDLE_SECS));
                        break sz?;
                    }
                    _ = &mut idle => return Ok(()),
                }
            }
        };
        plan.delivered(&c, &d);
        stats.total.down.fetch_add(size as u64, Relaxed);
        traffic.down.fetch_add(size as u64, Relaxed);
        if let Some(ip_pkt) = reply {
            if tx_out.send(ip_pkt).await.is_err() {
                break;
            }
        }
    }
    Ok(())
}

async fn receive_udp(
    socket: &crate::tunnel::Datagram,
    buf: &mut Vec<u8>,
    from: SocketAddr,
    to: SocketAddr,
) -> io::Result<(usize, Option<Vec<u8>>)> {
    // Direct sockets need storage only during the nonblocking receive. Never
    // hold thread-local storage while waiting for readiness or output capacity.
    if let crate::tunnel::Datagram::Direct(udp) = socket {
        thread_local! {
            static DATA: std::cell::RefCell<Vec<u8>> = std::cell::RefCell::new(vec![0; 65536]);
        }
        return std::future::poll_fn(|cx| {
            DATA.with_borrow_mut(|data| {
                let mut read = ReadBuf::new(data);
                std::task::ready!(udp.poll_recv(cx, &mut read))?;
                let payload = read.filled();
                Poll::Ready(Ok((payload.len(), build_ip_udp(from, to, payload))))
            })
        }).await;
    }
    // Framed transports may hold partial data across awaits.
    buf.resize(65536, 0);
    let n = socket.recv(buf).await?;
    Ok((n, build_ip_udp(from, to, &buf[..n])))
}

/// Core L3 dual-stack (IPv4 + IPv6) packet loop connecting an abstract raw-IP packet pair to the proxy pipeline.
pub async fn run_stack(
    mut rx_in: mpsc::Receiver<Vec<u8>>,
    tx_out: mpsc::Sender<Vec<u8>>,
    c: Arc<Config>,
    stats: Arc<Stats>,
    tun_ip: Ipv4Addr,
    mtu: usize,
    dns_hijack: bool,
) {
    let mut device = VirtualDevice::new(mtu);
    let started = Instant::now();
    let now_smol = || SmolInstant::from_millis(started.elapsed().as_millis() as i64);
    let tun_ip6 = Ipv6Addr::new(0xfdfe, 0xdcba, 0x9876, 0, 0, 0, 0, 1);

    let mut iface = Interface::new(
        IfaceConfig::new(HardwareAddress::Ip),
        &mut device,
        now_smol(),
    );
    iface.set_any_ip(true);
    iface.update_ip_addrs(|addrs| {
        let _ = addrs.push(IpCidr::new(IpAddress::Ipv4(tun_ip), 30));
        let _ = addrs.push(IpCidr::new(
            IpAddress::Ipv6(tun_ip6),
            126,
        ));
    });
    let _ = iface
        .routes_mut()
        .add_default_ipv4_route(tun_ip);
    let _ = iface
        .routes_mut()
        .add_default_ipv6_route(tun_ip6);

    let mut sockets: TcpSets = std::array::from_fn(|_| SocketSet::new(Vec::new()));
    let mut tcp_flows: HashMap<(SocketAddr, SocketAddr), TcpBridge> = HashMap::new();
    let mut udp_flows: HashMap<(SocketAddr, SocketAddr), UdpNatEntry> = HashMap::new();
    let mut tasks = JoinSet::new();
    // Each pump drains every ready bridge. One pending wake covers the batch.
    let (wake_tx, mut wake_rx) = mpsc::channel::<()>(1);

    let mut next_poll: Option<Instant> = None;
    let mut incoming = Vec::with_capacity(33);
    'stack: loop {
        device.udp_batch = 0;
        let mut pump = false;
        tokio::select! {
            n = async {
                if tcp_flows.is_empty() {
                    rx_in.recv_many(&mut incoming, 33).await
                } else if let Some(pkt) = rx_in.recv().await {
                    // Release TCP input slots progressively as the stack
                    // dispatches each segment, including under backpressure.
                    incoming.push(pkt);
                    1
                } else {
                    0
                }
            } => {
                if n == 0 { break; }
                // Small UDP bursts should reach the workers promptly. For large
                // tables amortize the following scan over any new arrivals too.
                let extra = if tcp_flows.is_empty() && udp_flows.len() <= 64 {
                    0
                } else {
                    33 - n
                };
                let more = std::iter::from_fn(|| rx_in.try_recv().ok()).take(extra);
                for pkt in incoming.drain(..).chain(more) {
                    dispatch_packet(
                        pkt, &mut device, &mut sockets, &mut tcp_flows, &mut udp_flows,
                        &mut tasks, &wake_tx, &tx_out, &c, &stats, dns_hijack,
                    );
                }
            }
            _ = wake_rx.recv() => pump = true,
            _ = async {
                match next_poll {
                    Some(at) if at <= Instant::now() => tokio::task::yield_now().await,
                    Some(at) => tokio::time::sleep_until(at.into()).await,
                    None => std::future::pending().await,
                }
            } => pump = true,
            _ = tx_out.closed() => break,
            Some(_) = tasks.join_next(), if !tasks.is_empty() => {
                // A dropped bridge can signal EOF without writing again.
                pump = !tcp_flows.is_empty();
                for _ in 0..32 {
                    if tasks.try_join_next().is_none() { break; }
                }
            }
        }

        // UDP and ICMP bypass smoltcp. Keep the absolute TCP deadline even
        // during a continuous burst of unrelated packets.
        if pump || !device.rx.is_empty() || next_poll.is_some_and(|at| at <= Instant::now()) {
            let ts = now_smol();
            while let Some(&(set, _)) = device.rx.front() {
                iface.poll_ingress_single(ts, &mut device, &mut sockets[set]);
            }
            poll_tcp_egress(&mut iface, ts, &mut device, &mut sockets);
            let (reap_at, streaming) = pump_tcp_bridges(&mut sockets, &mut tcp_flows);
            // Each egress pass can emit only one segment per socket. A short
            // burst amortizes bridge scans without starving ingress or timers.
            poll_tcp_egress(&mut iface, now_smol(), &mut device, &mut sockets);
            if streaming {
                for _ in 1..8 {
                    if device.tx.len() >= 32
                        || !poll_tcp_egress(&mut iface, now_smol(), &mut device, &mut sockets)
                    {
                        break;
                    }
                }
            }
            let now = Instant::now();
            let ts = now_smol();
            next_poll = sockets.iter_mut().filter_map(|set| iface.poll_delay(ts, set)).min()
                .map(|d| now + Duration::from_micros(d.total_micros()))
                .into_iter().chain(reap_at).min();
        }

        // On saturation keep the head packet and wait for writer capacity.
        while let Some(out_pkt) = device.tx.pop_front() {
            match tx_out.try_send(out_pkt) {
                Ok(()) => {}
                Err(mpsc::error::TrySendError::Full(pkt)) => {
                    if tx_out.send(pkt).await.is_err() {
                        break 'stack;
                    }
                }
                Err(mpsc::error::TrySendError::Closed(_)) => break 'stack,
            }
        }
        // Let a small set of UDP workers drain before dispatching more input.
        // Large flow tables and concurrent TCP need uninterrupted polling.
        if device.udp_batch >= 16 && udp_flows.len() <= 64 && tcp_flows.is_empty()
            && !rx_in.is_empty() && cfg!(windows) && !crate::LOW_MEMORY
        {
            tokio::task::yield_now().await;
        }
    }

    tasks.shutdown().await;
}

#[allow(clippy::too_many_arguments)]
fn dispatch_udp(
    src: SocketAddr,
    dst: SocketAddr,
    payload: UdpPayload,
    device: &mut VirtualDevice,
    udp_flows: &mut HashMap<(SocketAddr, SocketAddr), UdpNatEntry>,
    tasks: &mut JoinSet<()>,
    tx_out: &mpsc::Sender<Vec<u8>>,
    c: &Arc<Config>,
    stats: &Arc<Stats>,
    dns_hijack: bool,
) {
    if dns_hijack && dst.port() == 53 {
        let mut scratch = [0; 287];
        if let Some(resp) = dns::local_reply(c, payload.bytes(), &mut device.dns_name, &mut scratch) {
            if let Some(pkt) = build_ip_udp(dst, src, resp) {
                device.tx.push_back(pkt);
            }
            return;
        }
        let c = c.clone();
        let tx_out = tx_out.clone();
        tasks.spawn(async move {
            if let Ok(resp) = dns::answer_packet(&c, payload.bytes()).await {
                if let Some(ip_pkt) = build_ip_udp(dst, src, &resp) {
                    let _ = tx_out.send(ip_pkt).await;
                }
            }
        });
        return;
    }
    device.udp_batch += 1;
    let key = (src, dst);
    let now = Instant::now();
    if let Some(entry) = udp_flows.get_mut(&key).filter(|e| !e.tx.is_closed()) {
        entry.last_used = now;
        if entry.tx.try_send(payload).is_err() {
            stats.udp_drops.fetch_add(1, Relaxed);
        }
        return;
    }
    if udp_flows.len() >= MAX_TUN_UDP {
        udp_flows.retain(|_, f| !f.tx.is_closed());
        if udp_flows.len() >= MAX_TUN_UDP {
            if let Some(oldest) = udp_flows.iter()
                .min_by_key(|(_, f)| f.last_used)
                .map(|(k, _)| *k)
            {
                udp_flows.remove(&oldest);
            }
        }
    }
    let (tx, rx) = mpsc::channel(UDP_DEPTH);
    // Publish the first datagram before spawning the sole receiver.
    if tx.try_send(payload).is_err() {
        stats.udp_drops.fetch_add(1, Relaxed);
        return;
    }
    let (c, stats, tx_out) = (c.clone(), stats.clone(), tx_out.clone());
    tasks.spawn(async move {
        let _ = handle_tun_udp(key.0, key.1, c, stats, rx, tx_out).await;
    });
    udp_flows.insert(key, UdpNatEntry { tx, last_used: now });
}

#[allow(clippy::too_many_arguments)]
fn dispatch_tcp(
    raw_pkt: Vec<u8>,
    src: SocketAddr,
    dst: SocketAddr,
    flags: u8,
    device: &mut VirtualDevice,
    sockets: &mut TcpSets,
    tcp_flows: &mut HashMap<(SocketAddr, SocketAddr), TcpBridge>,
    tasks: &mut JoinSet<()>,
    wake_tx: &mpsc::Sender<()>,
    c: &Arc<Config>,
    stats: &Arc<Stats>,
    dns_hijack: bool,
) {
    let key = (src, dst);
    use std::hash::BuildHasher;
    let set = tcp_flows.hasher().hash_one(key) as usize & (TCP_SETS - 1);
    // Pure SYN (SYN=1, ACK=0) opens a new virtual smoltcp listener for this 4-tuple
    if (flags & 0x12) == 0x02 && !tcp_flows.contains_key(&key)
        && tcp_flows.len() < MAX_TUN_TCP && src.port() != 0 && dst.port() != 0
    {
        let capacity = tcp_buffer_size(tcp_flows.len());
        let mut sock = TcpSocket::new(
            TcpBuffer::new(vec![0u8; capacity]),
            TcpBuffer::new(vec![0u8; capacity]),
        );
        sock.set_nagle_enabled(false);
        sock.set_keep_alive(Some(smoltcp::time::Duration::from_secs(30)));
        sock.set_timeout(Some(smoltcp::time::Duration::from_secs(120)));
        let smol_addr = match dst.ip() {
            IpAddr::V4(v4) => IpAddress::Ipv4(v4),
            IpAddr::V6(v6) => IpAddress::Ipv6(v6),
        };
        let ep = IpListenEndpoint {
            addr: Some(smol_addr),
            port: dst.port(),
        };
        if sock.listen(ep).is_ok() {
            let handle = sockets[set].add(sock);
            let (to_app_tx, to_app_rx) = mpsc::channel(BRIDGE_DEPTH);
            let (from_app_tx, from_app_rx) = mpsc::channel(BRIDGE_DEPTH);
            let stream = TunTcpStream {
                rx: to_app_rx,
                tx: tokio_util::sync::PollSender::new(from_app_tx),
                wake: wake_tx.clone(),
                read_buf: Vec::new(),
                read_pos: 0,
                shutdown: false,
            };
            let (c, stats) = (c.clone(), stats.clone());
            if dns_hijack && dst.port() == 53 {
                tasks.spawn(async move {
                    let _ = handle_tun_dns_tcp(stream, c).await;
                });
            } else {
                tasks.spawn(async move {
                    let _ = handle_tun_tcp(stream, key.0, key.1, c, stats).await;
                });
            }
            tcp_flows.insert(
                key,
                TcpBridge {
                    set,
                    handle,
                    to_app: to_app_tx,
                    from_app: from_app_rx,
                    pending_tx: Vec::new(),
                    pending_pos: 0,
                    app_eof: false,
                    last_active: Instant::now(),
                },
            );
        }
    }
    device.rx.push_back((set, raw_pkt));
}

#[allow(clippy::too_many_arguments)]
fn dispatch_packet(
    mut pkt: Vec<u8>,
    device: &mut VirtualDevice,
    sockets: &mut TcpSets,
    tcp_flows: &mut HashMap<(SocketAddr, SocketAddr), TcpBridge>,
    udp_flows: &mut HashMap<(SocketAddr, SocketAddr), UdpNatEntry>,
    tasks: &mut JoinSet<()>,
    wake_tx: &mpsc::Sender<()>,
    tx_out: &mpsc::Sender<Vec<u8>>,
    c: &Arc<Config>,
    stats: &Arc<Stats>,
    dns_hijack: bool,
) {
    if pkt.is_empty() {
        return;
    }
    match pkt[0] >> 4 {
        4 => {
            if pkt.len() < 20 {
                return;
            }
            let ihl = ((pkt[0] & 0x0f) as usize) * 4;
            if ihl < 20 || pkt.len() < ihl {
                return;
            }
            let total_len = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
            if total_len < ihl || total_len > pkt.len() {
                return;
            }
            let src_ip = Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]);
            let dst_ip = Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]);
            if dst_ip.is_multicast() || dst_ip.is_broadcast() || dst_ip.is_loopback() {
                return;
            }
            match pkt[9] {
                1 => {
                    if let Some(reply) = build_icmp_echo_reply(&pkt[..total_len]) {
                        device.tx.push_back(reply);
                    }
                }
                17 => {
                    if total_len < ihl + 8 {
                        return;
                    }
                    let src_port = u16::from_be_bytes([pkt[ihl], pkt[ihl + 1]]);
                    let dst_port = u16::from_be_bytes([pkt[ihl + 2], pkt[ihl + 3]]);
                    let udp_len = u16::from_be_bytes([pkt[ihl + 4], pkt[ihl + 5]]) as usize;
                    if udp_len < 8 || ihl + udp_len > total_len || src_port == 0 || dst_port == 0 {
                        return;
                    }
                    pkt.truncate(ihl + udp_len);
                    dispatch_udp(
                        SocketAddr::new(IpAddr::V4(src_ip), src_port),
                        SocketAddr::new(IpAddr::V4(dst_ip), dst_port),
                        UdpPayload { frame: pkt, offset: ihl + 8 },
                        device,
                        udp_flows,
                        tasks,
                        tx_out,
                        c,
                        stats,
                        dns_hijack,
                    );
                }
                6 => {
                    if total_len < ihl + 20 {
                        return;
                    }
                    let src_port = u16::from_be_bytes([pkt[ihl], pkt[ihl + 1]]);
                    let dst_port = u16::from_be_bytes([pkt[ihl + 2], pkt[ihl + 3]]);
                    let flags = pkt[ihl + 13];
                    pkt.truncate(total_len);
                    dispatch_tcp(
                        pkt,
                        SocketAddr::new(IpAddr::V4(src_ip), src_port),
                        SocketAddr::new(IpAddr::V4(dst_ip), dst_port),
                        flags,
                        device,
                        sockets,
                        tcp_flows,
                        tasks,
                        wake_tx,
                        c,
                        stats,
                        dns_hijack,
                    );
                }
                _ => {}
            }
        }
        6 => {
            if pkt.len() < 40 {
                return;
            }
            let payload_len = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
            let total_len = 40 + payload_len;
            if total_len > pkt.len() {
                return;
            }
            let mut sb = [0u8; 16];
            let mut db = [0u8; 16];
            sb.copy_from_slice(&pkt[8..24]);
            db.copy_from_slice(&pkt[24..40]);
            let src_ip = Ipv6Addr::from(sb);
            let dst_ip = Ipv6Addr::from(db);
            if dst_ip.is_multicast() || dst_ip.is_loopback() || dst_ip.is_unspecified() {
                return;
            }
            match pkt[6] {
                58 => {
                    if let Some(reply) = build_icmpv6_echo_reply(&pkt[..total_len]) {
                        device.tx.push_back(reply);
                    }
                }
                17 => {
                    if payload_len < 8 {
                        return;
                    }
                    let src_port = u16::from_be_bytes([pkt[40], pkt[41]]);
                    let dst_port = u16::from_be_bytes([pkt[42], pkt[43]]);
                    let udp_len = u16::from_be_bytes([pkt[44], pkt[45]]) as usize;
                    if udp_len < 8 || udp_len > payload_len || src_port == 0 || dst_port == 0 {
                        return;
                    }
                    pkt.truncate(40 + udp_len);
                    dispatch_udp(
                        SocketAddr::new(IpAddr::V6(src_ip), src_port),
                        SocketAddr::new(IpAddr::V6(dst_ip), dst_port),
                        UdpPayload { frame: pkt, offset: 48 },
                        device,
                        udp_flows,
                        tasks,
                        tx_out,
                        c,
                        stats,
                        dns_hijack,
                    );
                }
                6 => {
                    if payload_len < 20 {
                        return;
                    }
                    let src_port = u16::from_be_bytes([pkt[40], pkt[41]]);
                    let dst_port = u16::from_be_bytes([pkt[42], pkt[43]]);
                    let flags = pkt[53];
                    pkt.truncate(total_len);
                    dispatch_tcp(
                        pkt,
                        SocketAddr::new(IpAddr::V6(src_ip), src_port),
                        SocketAddr::new(IpAddr::V6(dst_ip), dst_port),
                        flags,
                        device,
                        sockets,
                        tcp_flows,
                        tasks,
                        wake_tx,
                        c,
                        stats,
                        dns_hijack,
                    );
                }
                _ => {}
            }
        }
        _ => {}
    }
}

async fn handle_tun_dns_tcp(mut stream: TunTcpStream, c: Arc<Config>) -> io::Result<()> {
    let _ = timeout(Duration::from_secs(10), async {
        loop {
            let len = stream.read_u16().await? as usize;
            if !(12..=4096).contains(&len) {
                return Err::<(), _>(bad());
            }
            let mut data = vec![0u8; len];
            stream.read_exact(&mut data).await?;
            let reply = dns::answer_packet(&c, &data).await?;
            stream.write_u16(reply.len() as u16).await?;
            stream.write_all(&reply).await?;
            stream.flush().await?;
        }
    })
    .await;
    Ok(())
}

fn pump_tcp_bridges(
    sockets: &mut TcpSets,
    tcp_flows: &mut HashMap<(SocketAddr, SocketAddr), TcpBridge>,
) -> (Option<Instant>, bool) {
    let mut reap_at = None;
    // Batching only paid off consistently with a large socket table.
    let many_flows = tcp_flows.len() > 256;
    let mut streaming = false;
    let mut remove_keys = Vec::new();
    let now = Instant::now();
    for (&key, bridge) in tcp_flows.iter_mut() {
        let sock = sockets[bridge.set].get_mut::<TcpSocket>(bridge.handle);

        // 1. smoltcp -> Tokio app
        while sock.can_recv() {
            let Ok(slot) = bridge.to_app.try_reserve() else { break };
            let mut data = vec![0; sock.recv_queue().min(READ_CHUNK)];
            let Ok(n) = sock.recv_slice(&mut data) else { break };
            if n == 0 { break; }
            data.truncate(n);
            bridge.last_active = now;
            slot.send(data);
        }

        // 2. Tokio app -> smoltcp
        if sock.can_send() {
            loop {
                if bridge.pending_pos < bridge.pending_tx.len() {
                    match sock.send_slice(&bridge.pending_tx[bridge.pending_pos..]) {
                        Ok(n) if n > 0 => {
                            bridge.last_active = now;
                            bridge.pending_pos += n;
                            if bridge.pending_pos >= bridge.pending_tx.len() {
                                bridge.pending_tx = Vec::new();
                                bridge.pending_pos = 0;
                            }
                            continue;
                        }
                        _ => break,
                    }
                }
                if bridge.app_eof {
                    if sock.state() == tcp::State::Established
                        || sock.state() == tcp::State::CloseWait
                    {
                        sock.close();
                    }
                    break;
                }
                match bridge.from_app.try_recv() {
                    Ok(chunk) => {
                        if chunk.is_empty() {
                            bridge.app_eof = true;
                        } else {
                            bridge.pending_tx = chunk;
                            bridge.pending_pos = 0;
                        }
                    }
                    Err(mpsc::error::TryRecvError::Disconnected) => {
                        bridge.app_eof = true;
                        if sock.state() == tcp::State::Established
                            || sock.state() == tcp::State::CloseWait
                        {
                            sock.close();
                        }
                        break;
                    }
                    Err(mpsc::error::TryRecvError::Empty) => break,
                }
            }
        }

        streaming |= many_flows && sock.send_queue() >= 4096;
        // 3. Reap closed or abandoned sockets
        let state = sock.state();
        let deadline = bridge.last_active + Duration::from_secs(16);
        let dead = matches!(state, tcp::State::Closed)
            || (bridge.to_app.is_closed() && bridge.app_eof && !sock.is_active())
            || (state == tcp::State::Listen && now >= deadline);
        if dead {
            remove_keys.push((key, bridge.set, bridge.handle));
        } else if state == tcp::State::Listen {
            reap_at = Some(deadline.min(reap_at.unwrap_or(deadline)));
        }
    }
    for (key, set, handle) in remove_keys {
        tcp_flows.remove(&key);
        sockets[set].remove(handle);
    }
    (reap_at, streaming)
}

/// Handle to a running TUN instance; dropping it cleanly tears down routes and the adapter.
pub struct TunHandle {
    stop: Arc<AtomicBool>,
    task: Option<tokio::task::JoinHandle<()>>,
    watcher: Option<tokio::task::JoinHandle<()>>,
    #[cfg(windows)]
    reader: Option<std::thread::JoinHandle<()>>,
    #[cfg(windows)]
    reader_stop: Arc<tokio::sync::Notify>,
    #[cfg(windows)]
    session: Arc<std::sync::Mutex<Option<win::WinTunGuard>>>,
}

impl TunHandle {
    pub fn shutdown(&mut self) {
        self.stop.store(true, Relaxed);
        if let Some(w) = self.watcher.take() {
            w.abort();
        }
        if let Some(t) = self.task.take() {
            t.abort();
        }
        #[cfg(windows)]
        {
            self.reader_stop.notify_one();
            // Stop the receiver and exclude the writer before closing the native session.
            if let Some(reader) = self.reader.take() {
                let _ = reader.join();
            }
            self.session.lock().unwrap().take();
        }
    }
}

impl Drop for TunHandle {
    fn drop(&mut self) {
        self.shutdown();
    }
}

pub async fn start(c: Arc<Config>, stats: Arc<Stats>, _failed: fn()) -> io::Result<Option<TunHandle>> {
    if !c.tun.enable {
        return Ok(None);
    }
    #[cfg(windows)]
    {
        win::start(c, stats).await.map(Some)
    }
    #[cfg(target_os = "macos")]
    {
        macos::start(c, stats, _failed).map(Some)
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        let _ = (c, stats);
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "TUN is unavailable on this platform",
        ))
    }
}

#[allow(dead_code)]
pub(crate) fn is_virtual_adapter(if_type: u32, hardware: bool, alias: &str, desc: &str) -> bool {
    // 24 = IF_TYPE_SOFTWARE_LOOPBACK, 131 = IF_TYPE_TUNNEL
    if if_type == 24 || if_type == 131 {
        return true;
    }
    let a = alias.to_ascii_lowercase();
    let d = desc.to_ascii_lowercase();
    const VIRTUAL_MARKERS: &[&str] = &[
        "wintun", "wireguard", "tap-windows", "tap0901", "todesk", "oppo", "heyconnect",
        "tailscale", "zerotier", "clash", "mihomo", "sing-box", "harborwing", "vethernet",
        "hyper-v", "vmware", "virtualbox", "vbox", "radmin", "hamachi", "nordlynx",
        "cloudflare", "warp", "openvpn", "anyconnect", "pangp", "fortinet", "sangfor",
        "easyconnect", "loopback", "pseudo", "wsl", "utun", "nekoray", "v2ray",
    ];
    if VIRTUAL_MARKERS.iter().any(|m| a.contains(m) || d.contains(m)) {
        return true;
    }
    !hardware && (a.contains("virtual") || d.contains("virtual") || a.contains("tunnel") || d.contains("tunnel"))
}

#[allow(dead_code)]
pub(crate) fn pick_best_outbound_if(candidates: &[(u32, u32, bool, bool)]) -> Option<u32> {
    candidates
        .iter()
        .min_by_key(|&&(_, metric, is_virtual, is_hardware)| (is_virtual, !is_hardware, metric))
        .map(|&(idx, _, _, _)| idx)
}

#[cfg(target_os = "macos")]
mod macos;

#[cfg(windows)]
mod win {
    use super::*;
    use std::ffi::c_void;
    use std::path::PathBuf;
    use windows_sys::Win32::{
        Foundation::{FreeLibrary, ERROR_BUFFER_OVERFLOW, HMODULE, WAIT_OBJECT_0},
        NetworkManagement::IpHelper::{
            CreateIpForwardEntry2, CreateUnicastIpAddressEntry,
            DeleteIpForwardEntry2, FreeMibTable, GetBestRoute2, GetIfEntry2, GetIpForwardTable2,
            InitializeIpForwardEntry, InitializeUnicastIpAddressEntry, MIB_IF_ROW2,
            MIB_IPFORWARD_ROW2, MIB_IPFORWARD_TABLE2, MIB_UNICASTIPADDRESS_ROW,
        },
        NetworkManagement::Ndis::NET_LUID_LH,
        Networking::WinSock::{AF_INET, AF_INET6, SOCKADDR_INET},
        System::LibraryLoader::{GetProcAddress, LoadLibraryW},
        System::Threading::WaitForSingleObject,
    };

    type WintunAdapter = *mut c_void;
    type WintunSession = *mut c_void;

    type FnCreateAdapter =
        unsafe extern "system" fn(*const u16, *const u16, *const u8) -> WintunAdapter;
    type FnCloseAdapter = unsafe extern "system" fn(WintunAdapter);
    type FnGetAdapterLuid = unsafe extern "system" fn(WintunAdapter, *mut u64);
    type FnStartSession = unsafe extern "system" fn(WintunAdapter, u32) -> WintunSession;
    type FnEndSession = unsafe extern "system" fn(WintunSession);
    type FnGetReadWaitEvent = unsafe extern "system" fn(WintunSession) -> *mut c_void;
    type FnReceivePacket = unsafe extern "system" fn(WintunSession, *mut u32) -> *mut u8;
    type FnReleaseReceivePacket = unsafe extern "system" fn(WintunSession, *const u8);
    type FnAllocateSendPacket = unsafe extern "system" fn(WintunSession, u32) -> *mut u8;
    type FnSendPacket = unsafe extern "system" fn(WintunSession, *const u8);

    // The native reader runs on its own OS thread. If capacity is exhausted,
    // park it without holding a driver packet or delaying a requested shutdown.
    pub(super) fn enqueue(
        rt: &tokio::runtime::Handle,
        stop: &tokio::sync::Notify,
        tx: &mpsc::Sender<Vec<u8>>,
        data: Vec<u8>,
    ) -> bool {
        match tx.try_send(data) {
            Ok(()) => true,
            Err(mpsc::error::TrySendError::Closed(_)) => false,
            Err(mpsc::error::TrySendError::Full(data)) => rt.block_on(async {
                tokio::select! {
                    biased;
                    _ = stop.notified() => false,
                    sent = tx.send(data) => sent.is_ok(),
                }
            }),
        }
    }

    pub(super) async fn write_when_ready(mut send: impl FnMut() -> io::Result<()>) -> io::Result<()> {
        let mut retries = 0;
        loop {
            match send() {
                Err(e) if e.raw_os_error() == Some(ERROR_BUFFER_OVERFLOW as i32) => {
                    if retries < 2 {
                        retries += 1;
                        tokio::task::yield_now().await;
                    } else {
                        tokio::time::sleep(Duration::from_millis(1)).await;
                    }
                }
                result => return result,
            }
        }
    }

    struct WintunApi {
        module: HMODULE,
        create_adapter: FnCreateAdapter,
        close_adapter: FnCloseAdapter,
        get_luid: FnGetAdapterLuid,
        start_session: FnStartSession,
        end_session: FnEndSession,
        get_read_event: FnGetReadWaitEvent,
        receive_packet: FnReceivePacket,
        release_packet: FnReleaseReceivePacket,
        alloc_send: FnAllocateSendPacket,
        send_packet: FnSendPacket,
    }
    unsafe impl Send for WintunApi {}
    unsafe impl Sync for WintunApi {}

    impl Drop for WintunApi {
        fn drop(&mut self) {
            unsafe {
                FreeLibrary(self.module);
            }
        }
    }

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn load_wintun() -> io::Result<Arc<WintunApi>> {
        // Use only the exact file selected by the launcher. Never search the working directory.
        let path = PathBuf::from(std::env::var_os("HARBORWING_WINTUN").ok_or_else(bad)?);
        if !path.is_absolute() || !path.is_file() || path.file_name() != Some("wintun.dll".as_ref())
        {
            return Err(bad());
        }
        let w = wide(&path.to_string_lossy());
        let module = unsafe { LoadLibraryW(w.as_ptr()) };
        if module.is_null() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "wintun.dll not found",
            ));
        }

        macro_rules! sym {
            ($name:literal, $ty:ty) => {{
                let ptr = unsafe { GetProcAddress(module, concat!($name, "\0").as_ptr()) };
                let Some(f) = ptr else {
                    unsafe { FreeLibrary(module) };
                    return Err(bad());
                };
                unsafe { std::mem::transmute::<unsafe extern "system" fn() -> isize, $ty>(f) }
            }};
        }

        Ok(Arc::new(WintunApi {
            module,
            create_adapter: sym!("WintunCreateAdapter", FnCreateAdapter),
            close_adapter: sym!("WintunCloseAdapter", FnCloseAdapter),
            get_luid: sym!("WintunGetAdapterLUID", FnGetAdapterLuid),
            start_session: sym!("WintunStartSession", FnStartSession),
            end_session: sym!("WintunEndSession", FnEndSession),
            get_read_event: sym!("WintunGetReadWaitEvent", FnGetReadWaitEvent),
            receive_packet: sym!("WintunReceivePacket", FnReceivePacket),
            release_packet: sym!("WintunReleaseReceivePacket", FnReleaseReceivePacket),
            alloc_send: sym!("WintunAllocateSendPacket", FnAllocateSendPacket),
            send_packet: sym!("WintunSendPacket", FnSendPacket),
        }))
    }

    fn utf16_z(buf: &[u16]) -> String {
        let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        String::from_utf16_lossy(&buf[..len])
    }

    fn find_physical_if_index(exclude_luid: u64) -> Option<u32> {
        unsafe {
            let mut table_ptr: *mut MIB_IPFORWARD_TABLE2 = std::ptr::null_mut();
            if GetIpForwardTable2(AF_INET, &mut table_ptr) == 0 && !table_ptr.is_null() {
                let count = (*table_ptr).NumEntries as usize;
                let rows = std::slice::from_raw_parts((*table_ptr).Table.as_ptr(), count);
                let mut candidates: Vec<(u32, u32, bool, bool)> = Vec::new();
                for row in rows {
                    if row.DestinationPrefix.PrefixLength == 0
                        && row.InterfaceLuid.Value != exclude_luid
                        && row.InterfaceIndex != 0
                    {
                        let mut if_row: MIB_IF_ROW2 = std::mem::zeroed();
                        if_row.InterfaceLuid = row.InterfaceLuid;
                        let (is_virtual, is_hardware) = if GetIfEntry2(&mut if_row) == 0 {
                            // OperStatus: 1 = IfOperStatusUp; Type: 24 = Loopback
                            if if_row.OperStatus != 1 || if_row.Type == 24 {
                                continue;
                            }
                            let hw = (if_row.InterfaceAndOperStatusFlags._bitfield & 1) != 0;
                            let alias = utf16_z(&if_row.Alias);
                            let desc = utf16_z(&if_row.Description);
                            (
                                super::is_virtual_adapter(if_row.Type, hw, &alias, &desc),
                                hw,
                            )
                        } else {
                            (false, false)
                        };
                        candidates.push((row.InterfaceIndex, row.Metric, is_virtual, is_hardware));
                    }
                }
                FreeMibTable(table_ptr.cast());
                if let Some(idx) = super::pick_best_outbound_if(&candidates) {
                    return Some(idx);
                }
            }
            let mut dest: SOCKADDR_INET = std::mem::zeroed();
            dest.Ipv4.sin_family = AF_INET;
            dest.Ipv4.sin_addr.S_un.S_addr = u32::from_ne_bytes([1, 1, 1, 1]);
            let mut route: MIB_IPFORWARD_ROW2 = std::mem::zeroed();
            let mut best_src: SOCKADDR_INET = std::mem::zeroed();
            let status = GetBestRoute2(
                std::ptr::null(),
                0,
                std::ptr::null(),
                &dest,
                0,
                &mut route,
                &mut best_src,
            );
            if status == 0 && route.InterfaceIndex != 0 && route.InterfaceLuid.Value != exclude_luid
            {
                Some(route.InterfaceIndex)
            } else {
                None
            }
        }
    }

    fn make_route(luid: u64, prefix: Ipv4Addr, prefix_len: u8) -> MIB_IPFORWARD_ROW2 {
        unsafe {
            let mut row: MIB_IPFORWARD_ROW2 = std::mem::zeroed();
            InitializeIpForwardEntry(&mut row);
            row.InterfaceLuid = NET_LUID_LH { Value: luid };
            row.DestinationPrefix.Prefix.Ipv4.sin_family = AF_INET;
            row.DestinationPrefix.Prefix.Ipv4.sin_addr.S_un.S_addr =
                u32::from_ne_bytes(prefix.octets());
            row.DestinationPrefix.PrefixLength = prefix_len;
            row.NextHop.Ipv4.sin_family = AF_INET;
            row.NextHop.Ipv4.sin_addr.S_un.S_addr = 0;
            row.Metric = 5;
            row
        }
    }

    fn make_route6(luid: u64, prefix: Ipv6Addr, prefix_len: u8) -> MIB_IPFORWARD_ROW2 {
        unsafe {
            let mut row: MIB_IPFORWARD_ROW2 = std::mem::zeroed();
            InitializeIpForwardEntry(&mut row);
            row.InterfaceLuid = NET_LUID_LH { Value: luid };
            row.DestinationPrefix.Prefix.Ipv6.sin6_family = AF_INET6;
            row.DestinationPrefix.Prefix.Ipv6.sin6_addr.u.Byte = prefix.octets();
            row.DestinationPrefix.PrefixLength = prefix_len;
            row.NextHop.Ipv6.sin6_family = AF_INET6;
            row.NextHop.Ipv6.sin6_addr.u.Byte = [0u8; 16];
            row.Metric = 5;
            row
        }
    }

    pub struct WinTunGuard {
        api: Arc<WintunApi>,
        adapter: WintunAdapter,
        session: WintunSession,
        routes: Vec<MIB_IPFORWARD_ROW2>,
        outbound_if: Arc<std::sync::atomic::AtomicU32>,
    }
    unsafe impl Send for WinTunGuard {}
    unsafe impl Sync for WinTunGuard {}

    impl Drop for WinTunGuard {
        fn drop(&mut self) {
            self.outbound_if.store(0, Relaxed);
            unsafe {
                for row in &self.routes {
                    let _ = DeleteIpForwardEntry2(row);
                }
                if !self.session.is_null() {
                    (self.api.end_session)(self.session);
                }
                if !self.adapter.is_null() {
                    (self.api.close_adapter)(self.adapter);
                }
            }
        }
    }

    pub async fn start(c: Arc<Config>, stats: Arc<Stats>) -> io::Result<TunHandle> {
        let api = load_wintun()?;
        // Only undo routes created by this session. Other VPNs also use /1 prefixes.
        // Capture physical outbound interface index BEFORE adding TUN split routes
        // so all direct & proxy outbound sockets bypass TUN via IP_UNICAST_IF.
        if c.tun.auto_route {
            let if_idx = find_physical_if_index(0).ok_or_else(bad)?;
            c.outbound_if.store(if_idx, Relaxed);
        }

        let name_w = wide(&c.tun.device);
        let type_w = wide("HarborWing");
        let adapter =
            unsafe { (api.create_adapter)(name_w.as_ptr(), type_w.as_ptr(), std::ptr::null()) };
        if adapter.is_null() {
            c.outbound_if.store(0, Relaxed);
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "failed to create Wintun adapter (admin privileges required)",
            ));
        }

        let mut luid: u64 = 0;
        unsafe { (api.get_luid)(adapter, &mut luid) };

        let tun_ip = Ipv4Addr::new(172, 19, 0, 1);
        unsafe {
            let mut addr: MIB_UNICASTIPADDRESS_ROW = std::mem::zeroed();
            InitializeUnicastIpAddressEntry(&mut addr);
            addr.InterfaceLuid = NET_LUID_LH { Value: luid };
            addr.Address.Ipv4.sin_family = AF_INET;
            addr.Address.Ipv4.sin_addr.S_un.S_addr = u32::from_ne_bytes(tun_ip.octets());
            addr.OnLinkPrefixLength = 30;
            addr.DadState = 4; // IpDadStatePreferred
            let st = CreateUnicastIpAddressEntry(&addr);
            if st != 0 && st != 0x800700b7 && st != 183 {
                (api.close_adapter)(adapter);
                c.outbound_if.store(0, Relaxed);
                return Err(io::Error::from_raw_os_error(st as i32));
            }
            // Auto-routing requires both address families or a clean rollback.
            let tun_ip6 = Ipv6Addr::new(0xfdfe, 0xdcba, 0x9876, 0, 0, 0, 0, 1);
            let mut addr6: MIB_UNICASTIPADDRESS_ROW = std::mem::zeroed();
            InitializeUnicastIpAddressEntry(&mut addr6);
            addr6.InterfaceLuid = NET_LUID_LH { Value: luid };
            addr6.Address.Ipv6.sin6_family = AF_INET6;
            addr6.Address.Ipv6.sin6_addr.u.Byte = tun_ip6.octets();
            addr6.OnLinkPrefixLength = 126;
            addr6.DadState = 4;
            let st = CreateUnicastIpAddressEntry(&addr6);
            if c.tun.auto_route && st != 0 && st != 183 && st != 0x800700b7 {
                (api.close_adapter)(adapter);
                c.outbound_if.store(0, Relaxed);
                return Err(io::Error::from_raw_os_error(st as i32));
            }
        }

        let mut routes = Vec::new();
        if c.tun.auto_route {
            for (prefix, len) in [
                (Ipv4Addr::new(0, 0, 0, 0), 1),
                (Ipv4Addr::new(128, 0, 0, 0), 1),
            ] {
                let row = make_route(luid, prefix, len);
                let st = unsafe { CreateIpForwardEntry2(&row) };
                if st != 0 {
                    for prior in &routes {
                        unsafe { DeleteIpForwardEntry2(prior) };
                    }
                    unsafe { (api.close_adapter)(adapter) };
                    c.outbound_if.store(0, Relaxed);
                    return Err(io::Error::from_raw_os_error(st as i32));
                }
                routes.push(row);
            }
            // Roll back the entire transaction if either IPv6 route fails.
            for (prefix6, len6) in [
                (Ipv6Addr::UNSPECIFIED, 1),
                (Ipv6Addr::new(0x8000, 0, 0, 0, 0, 0, 0, 0), 1),
            ] {
                let row6 = make_route6(luid, prefix6, len6);
                let st = unsafe { CreateIpForwardEntry2(&row6) };
                if st != 0 {
                    for prior in &routes {
                        unsafe { DeleteIpForwardEntry2(prior) };
                    }
                    unsafe { (api.close_adapter)(adapter) };
                    c.outbound_if.store(0, Relaxed);
                    return Err(io::Error::from_raw_os_error(st as i32));
                }
                routes.push(row6);
            }
        }

        let session = unsafe { (api.start_session)(adapter, 0x400000) }; // 4 MiB ring buffer
        if session.is_null() {
            for row in &routes {
                unsafe { DeleteIpForwardEntry2(row) };
            }
            unsafe { (api.close_adapter)(adapter) };
            c.outbound_if.store(0, Relaxed);
            return Err(io::Error::other("WintunStartSession failed"));
        }

        let stop = Arc::new(AtomicBool::new(false));
        let (rx_tx, rx_in) = mpsc::channel::<Vec<u8>>(512);
        let (tx_out, mut tx_rx) = mpsc::channel::<Vec<u8>>(512);

        // Reader OS thread pumping Wintun ring -> Tokio channel
        let api_r = api.clone();
        let stop_r = stop.clone();
        let reader_stop = Arc::new(tokio::sync::Notify::new());
        let cancel = reader_stop.clone();
        let runtime = tokio::runtime::Handle::current();
        let sess_r = session as usize;
        let live = Arc::new(std::sync::Mutex::new(Some(WinTunGuard {
            api,
            adapter,
            session,
            routes,
            outbound_if: c.outbound_if.clone(),
        })));
        let reader = std::thread::Builder::new().spawn(move || {
            let sess = sess_r as WintunSession;
            let event = unsafe { (api_r.get_read_event)(sess) };
            while !stop_r.load(Relaxed) {
                let mut size: u32 = 0;
                let ptr = unsafe { (api_r.receive_packet)(sess, &mut size) };
                if !ptr.is_null() {
                    let data = unsafe { std::slice::from_raw_parts(ptr, size as usize) }.to_vec();
                    unsafe { (api_r.release_packet)(sess, ptr) };
                    if !enqueue(&runtime, &cancel, &rx_tx, data) {
                        break;
                    }
                } else if !event.is_null() {
                    let wait = unsafe { WaitForSingleObject(event, 50) };
                    if wait != WAIT_OBJECT_0 && stop_r.load(Relaxed) {
                        break;
                    }
                } else {
                    std::thread::sleep(Duration::from_millis(2));
                }
            }
            // This event belongs to the Wintun session.
        })?;

        let writer = live.clone();
        tokio::spawn(async move {
            while let Some(pkt) = tx_rx.recv().await {
                // Drop the guard before any retry waits so shutdown can close
                // the session even when the driver ring remains full.
                let sent = write_when_ready(|| {
                    let guard = writer.lock().unwrap();
                    let owner = guard.as_ref().ok_or(io::ErrorKind::BrokenPipe)?;
                    let api_w = &owner.api;
                    let sess = owner.session;
                    let ptr = unsafe { (api_w.alloc_send)(sess, pkt.len() as u32) };
                    if ptr.is_null() {
                        return Err(io::Error::last_os_error());
                    }
                    unsafe {
                        std::ptr::copy_nonoverlapping(pkt.as_ptr(), ptr, pkt.len());
                        (api_w.send_packet)(sess, ptr);
                    }
                    Ok(())
                }).await;
                if sent.is_err_and(|e| e.kind() == io::ErrorKind::BrokenPipe
                    || e.raw_os_error() == Some(windows_sys::Win32::Foundation::ERROR_HANDLE_EOF as i32))
                {
                    break;
                }
            }
        });

        let dns_hijack = c.tun.dns_hijack;
        let mtu = c.tun.mtu;
        let stack_task = tokio::spawn(run_stack(
            rx_in,
            tx_out,
            c.clone(),
            stats,
            tun_ip,
            mtu,
            dns_hijack,
        ));

        let watcher = if c.tun.auto_route {
            let config = c.clone();
            let stop_w = stop.clone();
            Some(tokio::spawn(async move {
                let mut tick = tokio::time::interval(Duration::from_secs(2));
                tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                loop {
                    tick.tick().await;
                    if stop_w.load(Relaxed) {
                        break;
                    }
                    if let Some(new_if) = find_physical_if_index(luid) {
                        if config.outbound_if.swap(new_if, Relaxed) != new_if {
                            config.network_changed();
                        }
                    }
                }
            }))
        } else {
            None
        };

        Ok(TunHandle {
            stop,
            task: Some(stack_task),
            watcher,
            reader: Some(reader),
            reader_stop,
            session: live,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tcp_reaping_is_local_to_the_owning_set() {
        if TCP_SETS < 2 {
            return;
        }
        let mut sets: TcpSets = std::array::from_fn(|_| SocketSet::new(Vec::new()));
        let mut flows = HashMap::new();
        let dst = SocketAddr::from(([192, 0, 2, 1], 443));
        for (set, sockets) in sets.iter_mut().take(2).enumerate() {
            let mut socket = TcpSocket::new(
                TcpBuffer::new(vec![0; 1024]),
                TcpBuffer::new(vec![0; 1024]),
            );
            if set == 1 {
                socket.listen(443).unwrap();
            }
            let src = SocketAddr::from(([192, 0, 2, 2], 10000 + set as u16));
            flows.insert((src, dst), TcpBridge {
                set,
                handle: sockets.add(socket),
                to_app: mpsc::channel(1).0,
                from_app: mpsc::channel(1).1,
                pending_tx: Vec::new(),
                pending_pos: 0,
                app_eof: false,
                last_active: Instant::now(),
            });
        }
        let (deadline, _) = pump_tcp_bridges(&mut sets, &mut flows);
        assert!(deadline.is_some());
        assert_eq!(flows.len(), 1);
        let live = flows.values().next().unwrap();
        assert_eq!(live.set, 1);
        assert_eq!(sets[live.set].get::<TcpSocket>(live.handle).state(), tcp::State::Listen);
        flows.values_mut().next().unwrap().last_active -= Duration::from_secs(17);
        assert_eq!(pump_tcp_bridges(&mut sets, &mut flows), (None, false));
        assert!(flows.is_empty());
    }

    #[test]
    fn tcp_windows_stay_within_the_original_memory_budget() {
        let bytes = (0..MAX_TUN_TCP).map(|i| 2 * tcp_buffer_size(i)).sum::<usize>();
        let budget_mib = if crate::LOW_MEMORY { 2 } else { 64 };
        assert!(bytes <= budget_mib * 1024 * 1024);
        assert!(tcp_buffer_size(MAX_TUN_TCP - 1) >= 16384);
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn native_input_preserves_order_and_stops_while_full() {
        let (tx, mut rx) = mpsc::channel(1);
        let stop = Arc::new(tokio::sync::Notify::new());
        let runtime = tokio::runtime::Handle::current();
        let cancel = stop.clone();
        let (armed, ready) = tokio::sync::oneshot::channel();
        let reader = std::thread::spawn(move || {
            for id in 0..1024u16 {
                assert!(win::enqueue(&runtime, &cancel, &tx, id.to_be_bytes().to_vec()));
            }
            assert!(win::enqueue(&runtime, &cancel, &tx, vec![1]));
            armed.send(()).unwrap();
            win::enqueue(&runtime, &cancel, &tx, vec![2])
        });
        for id in 0..1024u16 {
            let frame = timeout(Duration::from_secs(2), rx.recv()).await.unwrap().unwrap();
            assert_eq!(frame, id.to_be_bytes());
        }
        timeout(Duration::from_secs(2), ready).await.unwrap().unwrap();
        stop.notify_one();
        assert!(!reader.join().unwrap());
        assert_eq!(rx.try_recv().unwrap(), [1]);
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn native_output_retries_only_buffer_pressure() {
        use windows_sys::Win32::Foundation::ERROR_BUFFER_OVERFLOW;
        let mut sent = Vec::new();
        let mut attempts = 0;
        for i in 0..1024 {
            let mut full = i % 4 == 0;
            win::write_when_ready(|| {
                attempts += 1;
                if std::mem::take(&mut full) {
                    return Err(io::Error::from_raw_os_error(ERROR_BUFFER_OVERFLOW as i32));
                }
                sent.push(i);
                Ok(())
            }).await.unwrap();
        }
        assert_eq!(sent, (0..1024).collect::<Vec<_>>());
        assert_eq!(attempts, 1280);
        let err = win::write_when_ready(|| Err(io::ErrorKind::BrokenPipe.into())).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
    }

    #[tokio::test]
    async fn direct_receive_preserves_large_and_empty_datagrams() {
        let sender = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let receiver = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let src = sender.local_addr().unwrap();
        let dst = receiver.local_addr().unwrap();
        receiver.connect(src).await.unwrap();
        let socket = crate::tunnel::Datagram::Direct(receiver);
        let mut scratch = Vec::new();
        for len in [32768, 0, 13] {
            let data = vec![0x5a; len];
            sender.send_to(&data, dst).await.unwrap();
            let (n, pkt) = timeout(
                Duration::from_secs(2), receive_udp(&socket, &mut scratch, src, dst),
            ).await.unwrap().unwrap();
            assert_eq!(n, len);
            assert_eq!(&pkt.unwrap()[28..], data);
            assert_eq!(scratch.capacity(), 0);
        }
    }

    #[tokio::test]
    async fn bridge_read_notifies_only_when_releasing_backpressure() {
        let (tx, rx) = mpsc::channel(3);
        let (wake, mut events) = mpsc::channel(1);
        let mut stream = TunTcpStream {
            rx, tx: tokio_util::sync::PollSender::new(mpsc::channel(1).0),
            wake, read_buf: Vec::new(), read_pos: 0, shutdown: false,
        };
        tx.try_send(vec![0]).unwrap();
        assert_eq!(stream.read_u8().await.unwrap(), 0);
        assert!(events.try_recv().is_err());
        for n in 1..=3 {
            tx.try_send(vec![n]).unwrap();
        }
        assert_eq!(stream.read_u8().await.unwrap(), 1);
        assert!(events.try_recv().is_ok());
        assert_eq!(stream.read_u8().await.unwrap(), 2);
        assert!(events.try_recv().is_err());
    }

    #[tokio::test]
    async fn udp_bursts_keep_order_and_account_once_under_backpressure() {
        let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = echo.local_addr().unwrap().port();
        let ip = Ipv4Addr::new(172, 19, 0, 1);
        let dst = Ipv4Addr::new(198, 18, 0, 7);
        let cfg = Config::read(&json!({
            "proxies": [], "rules": ["MATCH,DIRECT"],
            "dns": {"enable": true, "enhanced-mode": "fake-ip",
                    "leases": [["127.0.0.1", u32::from(dst)]]}
        })).unwrap();
        let stats = Arc::new(Stats::default());
        let (input, rx) = mpsc::channel(32);
        let (tx, mut output) = mpsc::channel(1);
        let stack = tokio::spawn(run_stack(rx, tx, Arc::new(cfg), stats.clone(), ip, 1500, true));
        let burst = UDP_DEPTH.min(16);
        let count = 1024;
        let responder = tokio::spawn(async move {
            let mut bytes = [0; 8];
            for i in 0..count {
                let (len, peer) = echo.recv_from(&mut bytes).await.unwrap();
                assert_eq!(&bytes[..len], &(i as u32).to_be_bytes());
                echo.send_to(&bytes[..len], peer).await.unwrap();
            }
        });
        for base in (0..count).step_by(burst) {
            for seq in base..base + burst {
                let data = (seq as u32).to_be_bytes();
                input.send(build_ipv4_udp(ip, 40000, dst, port, &data).unwrap()).await.unwrap();
            }
            for seq in base..base + burst {
                let pkt = timeout(Duration::from_secs(3), output.recv()).await.unwrap().unwrap();
                assert_eq!(&pkt[28..], &(seq as u32).to_be_bytes());
            }
        }
        responder.await.unwrap();
        assert_eq!(stats.udp_drops.load(Relaxed), 0);
        assert_eq!(stats.total.up.load(Relaxed), 4 * count as u64);
        assert_eq!(stats.total.down.load(Relaxed), 4 * count as u64);
        drop(input);
        timeout(Duration::from_secs(3), stack).await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn saturated_stack_preserves_every_echo_in_order() {
        let cfg = Arc::new(Config::read(&json!({
            "proxies": [], "rules": ["MATCH,DIRECT"]
        })).unwrap());
        let (input, rx) = mpsc::channel(64);
        let (tx, mut output) = mpsc::channel(1);
        let ip = Ipv4Addr::new(172, 19, 0, 1);
        let mut ping = vec![0u8; 28];
        ping[0] = 0x45;
        ping[2..4].copy_from_slice(&28u16.to_be_bytes());
        ping[8] = 64;
        ping[9] = 1;
        ping[12..16].copy_from_slice(&ip.octets());
        ping[16..20].copy_from_slice(&[198, 18, 0, 5]);
        ping[20] = 8;
        for seq in 0..64 {
            ping[27] = seq;
            input.try_send(ping.clone()).unwrap();
        }
        let stack = tokio::spawn(run_stack(rx, tx, cfg, Arc::default(), ip, 1500, true));
        tokio::task::yield_now().await;
        for seq in 0..64 {
            let pkt = timeout(Duration::from_secs(2), output.recv()).await.unwrap().unwrap();
            assert_eq!((pkt[20], pkt[27]), (0, seq));
        }
        drop(input);
        timeout(Duration::from_secs(2), stack).await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn bridge_full_queue_parks_then_drains_before_eof() {
        let (sender, mut receiver) = mpsc::channel(1);
        let (wake, _events) = mpsc::channel(1);
        let mut stream = TunTcpStream {
            rx: mpsc::channel(1).1, tx: tokio_util::sync::PollSender::new(sender),
            wake, read_buf: Vec::new(), read_pos: 0, shutdown: false,
        };
        stream.write_all(b"first").await.unwrap();
        assert!(timeout(Duration::from_millis(10), stream.write_all(b"blocked")).await.is_err());
        assert_eq!(receiver.recv().await.unwrap(), b"first");
        stream.write_all(b"last").await.unwrap();
        stream.shutdown().await.unwrap();
        assert_eq!(receiver.recv().await.unwrap(), b"last");
        assert!(receiver.recv().await.is_none());
    }

    use serde_json::json;
    use smoltcp::wire::IpEndpoint;
    use tokio::net::{TcpListener, UdpSocket};

    #[test]
    fn icmp_and_udp_packet_checksums() {
        let pkt = build_ipv4_udp(
            Ipv4Addr::new(198, 18, 0, 2),
            53,
            Ipv4Addr::new(172, 19, 0, 1),
            54321,
            b"dns-reply",
        )
        .unwrap();
        assert_eq!(internet_checksum(&pkt[..20]), 0);
        // Build ICMP Echo Request and verify Echo Reply
        let mut req = vec![0u8; 28];
        req[0] = 0x45;
        req[2..4].copy_from_slice(&28u16.to_be_bytes());
        req[8] = 64;
        req[9] = 1;
        req[12..16].copy_from_slice(&[172, 19, 0, 1]);
        req[16..20].copy_from_slice(&[198, 18, 0, 9]);
        req[20] = 8; // Echo Request
        req[24..28].copy_from_slice(b"ping");
        let rep = build_icmp_echo_reply(&req).unwrap();
        assert_eq!(rep[20], 0);
        assert_eq!(&rep[12..16], &[198, 18, 0, 9]);
        assert_eq!(&rep[16..20], &[172, 19, 0, 1]);
        assert_eq!(internet_checksum(&rep[..20]), 0);
        assert_eq!(internet_checksum(&rep[20..]), 0);
    }

    #[tokio::test]
    async fn tun_stack_end_to_end_tcp_udp_dns_fakeip_icmp() {
        // Start real local TCP echo and UDP echo servers
        let tcp_srv = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tcp_port = tcp_srv.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = tcp_srv.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 8192];
                    while let Ok(n) = s.read(&mut buf).await {
                        if n == 0 {
                            break;
                        }
                        if s.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });

        let udp_srv = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let udp_port = udp_srv.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            while let Ok((n, peer)) = udp_srv.recv_from(&mut buf).await {
                let _ = udp_srv.send_to(&buf[..n], peer).await;
            }
        });

        let cfg = Arc::new(
            Config::read(&json!({
                "proxies": [],
                "rules": ["DOMAIN,blocked.example,REJECT", "MATCH,DIRECT"],
                "dns": {
                    "enable": true,
                    "listen": "127.0.0.1:1053",
                    "enhanced-mode": "fake-ip",
                    "fake-ip-range": "198.18.0.1/16",
                    "nameserver": ["system"]
                }
            }))
            .unwrap(),
        );
        let stats = Arc::new(Stats::default());

        let (to_stack_tx, to_stack_rx) = mpsc::channel::<Vec<u8>>(256);
        let (from_stack_tx, mut from_stack_rx) = mpsc::channel::<Vec<u8>>(256);
        let tun_ip = Ipv4Addr::new(172, 19, 0, 1);
        let stack = tokio::spawn(run_stack(
            to_stack_rx,
            from_stack_tx,
            cfg.clone(),
            stats.clone(),
            tun_ip,
            1500,
            true,
        ));

        // 1. Test ICMP Ping through TUN
        let mut ping = vec![0u8; 28];
        ping[0] = 0x45;
        ping[2..4].copy_from_slice(&28u16.to_be_bytes());
        ping[8] = 64;
        ping[9] = 1;
        ping[12..16].copy_from_slice(&tun_ip.octets());
        ping[16..20].copy_from_slice(&[198, 18, 0, 5]);
        ping[20] = 8;
        to_stack_tx.send(ping).await.unwrap();
        let pong = timeout(Duration::from_secs(2), from_stack_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(pong[9], 1);
        assert_eq!(pong[20], 0);

        // 2. Test DNS Hijack (any:53) -> Fake-IP allocation for "localhost"
        let dns_query = [
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 9, b'l', b'o',
            b'c', b'a', b'l', b'h', b'o', b's', b't', 0, 0x00, 0x01, 0x00, 0x01,
        ];
        let dns_pkt =
            build_ipv4_udp(tun_ip, 40000, Ipv4Addr::new(8, 8, 8, 8), 53, &dns_query).unwrap();
        to_stack_tx.send(dns_pkt).await.unwrap();
        let dns_reply_pkt = timeout(Duration::from_secs(2), from_stack_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(dns_reply_pkt[9], 17);
        let fake_ip = Ipv4Addr::new(
            dns_reply_pkt[dns_reply_pkt.len() - 4],
            dns_reply_pkt[dns_reply_pkt.len() - 3],
            dns_reply_pkt[dns_reply_pkt.len() - 2],
            dns_reply_pkt[dns_reply_pkt.len() - 1],
        );
        assert_eq!(fake_ip.octets()[0..2], [198, 18]);

        // 3. Test L3 UDP NAT using the Fake-IP (restored to "localhost" -> 127.0.0.1:udp_port)
        let udp_pkt = build_ipv4_udp(tun_ip, 40001, fake_ip, udp_port, b"tun-udp-ok").unwrap();
        to_stack_tx.send(udp_pkt).await.unwrap();
        let udp_rep = timeout(Duration::from_secs(2), from_stack_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&udp_rep[28..], b"tun-udp-ok");
        assert_eq!(
            Ipv4Addr::new(udp_rep[12], udp_rep[13], udp_rep[14], udp_rep[15]),
            fake_ip
        );

        // 4. Test L3 TCP through client-side smoltcp stack to the Fake-IP -> TCP echo server
        let mut cdev = VirtualDevice::new(1500);
        let cstart = Instant::now();
        let cnow = || SmolInstant::from_millis(cstart.elapsed().as_millis() as i64);
        let mut ciface = Interface::new(IfaceConfig::new(HardwareAddress::Ip), &mut cdev, cnow());
        ciface.update_ip_addrs(|a| {
            let _ = a.push(IpCidr::new(IpAddress::Ipv4(tun_ip), 8));
        });
        let _ = ciface
            .routes_mut()
            .add_default_ipv4_route(fake_ip);
        let mut csockets = SocketSet::new(Vec::new());
        let mut csock = TcpSocket::new(
            TcpBuffer::new(vec![0u8; 65536]),
            TcpBuffer::new(vec![0u8; 65536]),
        );
        csock
            .connect(
                ciface.context(),
                IpEndpoint::new(IpAddress::Ipv4(fake_ip), tcp_port),
                45000,
            )
            .unwrap();
        let ch = csockets.add(csock);

        let payload: Vec<u8> = (0..16384).map(|i| (i % 251) as u8).collect();
        let mut sent = 0usize;
        let mut received = Vec::with_capacity(payload.len());

        let deadline = Instant::now() + Duration::from_secs(5);
        while received.len() < payload.len() && Instant::now() < deadline {
            ciface.poll(cnow(), &mut cdev, &mut csockets);
            while let Some(p) = cdev.tx.pop_front() {
                let _ = to_stack_tx.send(p).await;
            }
            let s = csockets.get_mut::<TcpSocket>(ch);
            if s.can_send() && sent < payload.len() {
                if let Ok(n) = s.send_slice(&payload[sent..]) {
                    sent += n;
                }
            }
            if s.can_recv() {
                let mut tmp = [0u8; 8192];
                if let Ok(n) = s.recv_slice(&mut tmp) {
                    received.extend_from_slice(&tmp[..n]);
                }
            }
            ciface.poll(cnow(), &mut cdev, &mut csockets);
            while let Some(p) = cdev.tx.pop_front() {
                let _ = to_stack_tx.send(p).await;
            }
            if let Ok(Some(in_pkt)) = timeout(Duration::from_millis(10), from_stack_rx.recv()).await
            {
                cdev.rx.push_back((0, in_pkt));
                while let Ok(more) = from_stack_rx.try_recv() {
                    cdev.rx.push_back((0, more));
                }
            }
        }
        assert_eq!(received, payload);
        stack.abort();
    }

    #[tokio::test]
    async fn tun_stack_ipv6_icmpv6_udp_and_tcp() {
        let tcp_srv = TcpListener::bind("[::1]:0").await.unwrap();
        let tcp_port = tcp_srv.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = tcp_srv.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 8192];
                    while let Ok(n) = s.read(&mut buf).await {
                        if n == 0 || s.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });

        let cfg = Arc::new(
            Config::read(&json!({
                "proxies": [],
                "rules": ["MATCH,DIRECT"],
                "dns": {
                    "enable": true,
                    "listen": "127.0.0.1:1053",
                    "enhanced-mode": "fake-ip",
                    "fake-ip-range": "198.18.0.1/16",
                    "nameserver": ["system"]
                }
            }))
            .unwrap(),
        );
        let stats = Arc::new(Stats::default());
        let (to_stack_tx, to_stack_rx) = mpsc::channel::<Vec<u8>>(256);
        let (from_stack_tx, mut from_stack_rx) = mpsc::channel::<Vec<u8>>(256);
        let tun_ip = Ipv4Addr::new(172, 19, 0, 1);
        let tun_ip6 = Ipv6Addr::new(0xfdfe, 0xdcba, 0x9876, 0, 0, 0, 0, 1);
        let dst_ip6 = Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1);

        let stack = tokio::spawn(run_stack(
            to_stack_rx,
            from_stack_tx,
            cfg,
            stats,
            tun_ip,
            1500,
            true,
        ));

        // 1. ICMPv6 Echo Request -> Echo Reply
        let mut ping6 = vec![0u8; 52];
        ping6[0] = 0x60;
        ping6[4..6].copy_from_slice(&12u16.to_be_bytes());
        ping6[6] = 58;
        ping6[7] = 64;
        ping6[8..24].copy_from_slice(&tun_ip6.octets());
        ping6[24..40].copy_from_slice(&dst_ip6.octets());
        ping6[40] = 128; // Echo Request
        ping6[48..52].copy_from_slice(b"v6ok");
        let ck = ipv6_pseudo_checksum(tun_ip6, dst_ip6, 58, &ping6[40..]);
        ping6[42..44].copy_from_slice(&ck.to_be_bytes());
        to_stack_tx.send(ping6).await.unwrap();
        let pong6 = timeout(Duration::from_secs(2), from_stack_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(pong6[6], 58);
        assert_eq!(pong6[40], 129); // Echo Reply
        assert_eq!(&pong6[48..52], b"v6ok");

        // 2. IPv6 DNS hijack on port 53
        let dns_query = [
            0xab, 0xcd, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 9, b'l', b'o',
            b'c', b'a', b'l', b'h', b'o', b's', b't', 0, 0x00, 0x01, 0x00, 0x01,
        ];
        let dns6 = build_ipv6_udp(tun_ip6, 50000, dst_ip6, 53, &dns_query).unwrap();
        to_stack_tx.send(dns6).await.unwrap();
        let dns6_rep = timeout(Duration::from_secs(2), from_stack_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(dns6_rep[0] >> 4, 6);
        assert_eq!(dns6_rep[6], 17);
        assert_eq!(&dns6_rep[48..50], &[0xab, 0xcd]);

        // 3. IPv6 TCP handshake + HTTP Host sniff to `[::1]:tcp_port` is tested via client smoltcp stack
        // Verify smoltcp accepts IPv6 SYN and completes 3-way handshake on dst_ip6:tcp_port
        let mut cdev = VirtualDevice::new(1500);
        let cstart = Instant::now();
        let cnow = || SmolInstant::from_millis(cstart.elapsed().as_millis() as i64);
        let mut ciface = Interface::new(IfaceConfig::new(HardwareAddress::Ip), &mut cdev, cnow());
        ciface.update_ip_addrs(|a| {
            let _ = a.push(IpCidr::new(IpAddress::Ipv6(tun_ip6), 126));
        });
        let _ = ciface
            .routes_mut()
            .add_default_ipv6_route(dst_ip6);
        let mut csockets = SocketSet::new(Vec::new());
        let mut csock = TcpSocket::new(
            TcpBuffer::new(vec![0u8; 32768]),
            TcpBuffer::new(vec![0u8; 32768]),
        );
        csock
            .connect(
                ciface.context(),
                IpEndpoint::new(IpAddress::Ipv6(dst_ip6), tcp_port),
                51000,
            )
            .unwrap();
        let ch = csockets.add(csock);
        let mut established = false;
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            ciface.poll(cnow(), &mut cdev, &mut csockets);
            while let Some(p) = cdev.tx.pop_front() {
                let _ = to_stack_tx.send(p).await;
            }
            if csockets.get::<TcpSocket>(ch).state() == tcp::State::Established {
                established = true;
                break;
            }
            if let Ok(Some(in_pkt)) = timeout(Duration::from_millis(15), from_stack_rx.recv()).await
            {
                cdev.rx.push_back((0, in_pkt));
                while let Ok(more) = from_stack_rx.try_recv() {
                    cdev.rx.push_back((0, more));
                }
            }
        }
        assert!(established, "IPv6 TCP 3-way handshake through smoltcp failed");
        stack.abort();
    }

    #[test]
    fn virtual_adapter_detection_and_outbound_ranking() {
        // Real physical NICs must NOT be flagged as virtual
        assert!(!is_virtual_adapter(6, true, "Ethernet", "Realtek PCIe GbE Family Controller"));
        assert!(!is_virtual_adapter(71, true, "WLAN", "Intel(R) Wi-Fi 6E AX211 160MHz"));
        // Third-party Wintun / remote-desktop / VPN / VM adapters MUST be flagged
        assert!(is_virtual_adapter(53, false, "OPPO Connect", "Wintun Userspace Tunnel"));
        assert!(is_virtual_adapter(6, false, "ToDesk", "ToDesk Virtual Adapter"));
        assert!(is_virtual_adapter(53, false, "Tailscale", "Tailscale Tunnel"));
        assert!(is_virtual_adapter(6, false, "vEthernet (WSL)", "Hyper-V Virtual Ethernet Adapter"));
        assert!(is_virtual_adapter(131, false, "Custom", "Generic Tunnel"));
        assert!(is_virtual_adapter(24, false, "Loopback", "Software Loopback"));

        // Physical Wi-Fi (metric 35) must beat OPPO Wintun (metric 1) and ToDesk (metric 5)
        let picked = pick_best_outbound_if(&[
            (12, 1, true, false),  // OPPO Wintun
            (14, 5, true, false),  // ToDesk
            (7, 35, false, true),  // Physical Wi-Fi
            (9, 25, false, true),  // Physical Ethernet
        ]);
        assert_eq!(picked, Some(9));

        // Non-virtual non-hardware (e.g. VM guest NIC) still beats virtual tunnel
        let vm_picked = pick_best_outbound_if(&[
            (12, 1, true, false),
            (4, 20, false, false),
        ]);
        assert_eq!(vm_picked, Some(4));
    }
}
