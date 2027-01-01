//! Pure-Rust Hysteria2 client over QUIC (quinn) + HTTP/3 auth (status 233)
//! with optional Salamander BLAKE2b-256 UDP obfuscation, TCP stream multiplexing,
//! QUIC DATAGRAM UDP relay (with fragmentation/reassembly), and SHA-256 cert pinning.
use crate::{
    bad,
    route::Config,
    upstream::{bind_interface, build_tls_client_config, Pipe},
    Endpoint,
};
use blake2::{digest::typenum::U32, Blake2b, Blake2b512, Digest};
use bytes::Bytes;
use quinn::{
    congestion::{Controller, ControllerFactory, CubicConfig},
    crypto::rustls::QuicClientConfig,
    udp::{RecvMeta, Transmit},
    AckFrequencyConfig, AsyncUdpSocket, ClientConfig, Connection, Endpoint as QuicEndpoint,
    EndpointConfig, MtuDiscoveryConfig, RecvStream, SendStream, TokioRuntime, TransportConfig,
    UdpPoller, VarInt,
};
use ring::rand::{SecureRandom, SystemRandom};
use serde_json::Value;
use socket2::{Domain, Protocol, Socket, Type};
use std::{
    any::Any,
    collections::HashMap,
    fmt, io,
    net::SocketAddr,
    pin::Pin,
    sync::{
        atomic::{AtomicU16, AtomicU32, AtomicU64, Ordering},
        Arc, Mutex as StdMutex,
    },
    task::{Context, Poll},
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::UdpSocket,
    sync::{mpsc, Mutex as AsyncMutex},
};

type Blake2b256 = Blake2b<U32>;

const TCP_REQUEST_ID: u64 = 0x401;
const UDP_SESSION_QUEUE: usize = 64;
const MAX_REASSEMBLY_ENTRIES: usize = 32;

// ---------------------------------------------------------------------------
// QUIC VarInt helpers (RFC 9000 §16)
// ---------------------------------------------------------------------------

pub fn encode_varint(v: u64, out: &mut Vec<u8>) -> io::Result<()> {
    if v < (1 << 6) {
        out.push(v as u8);
    } else if v < (1 << 14) {
        out.extend_from_slice(&(((v as u16) | 0x4000).to_be_bytes()));
    } else if v < (1 << 30) {
        out.extend_from_slice(&(((v as u32) | 0x8000_0000).to_be_bytes()));
    } else if v < (1 << 62) {
        out.extend_from_slice(&((v | 0xc000_0000_0000_0000).to_be_bytes()));
    } else {
        return Err(bad());
    }
    Ok(())
}

pub fn decode_varint(data: &[u8]) -> io::Result<(u64, usize)> {
    let &first = data.first().ok_or_else(bad)?;
    let prefix = first >> 6;
    let len = 1usize << prefix;
    if data.len() < len {
        return Err(bad());
    }
    let mut v = (first & 0x3f) as u64;
    for &b in &data[1..len] {
        v = (v << 8) | (b as u64);
    }
    Ok((v, len))
}

fn varint_len(v: u64) -> usize {
    if v < (1 << 6) {
        1
    } else if v < (1 << 14) {
        2
    } else if v < (1 << 30) {
        4
    } else {
        8
    }
}

fn random_ascii_padding(min_len: usize, max_len: usize) -> Vec<u8> {
    const ALPHA: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
    let mut r = [0u8; 2];
    let _ = SystemRandom::new().fill(&mut r);
    let span = (max_len - min_len).max(1);
    let len = min_len + (u16::from_be_bytes(r) as usize % span);
    let mut raw = vec![0u8; len];
    let _ = SystemRandom::new().fill(&mut raw);
    for b in &mut raw {
        *b = ALPHA[(*b as usize) % ALPHA.len()];
    }
    raw
}

// ---------------------------------------------------------------------------
// Bandwidth string parser ("100 Mbps", "50 mbps", integer Mbps -> bytes/sec)
// ---------------------------------------------------------------------------

// Allow two bandwidth-delay products after authentication. Without a rate
// hint reserve for at least 1 Gbit/s, capped by the original 64 MiB ceiling.
fn send_budget(rtt: Duration, bytes_per_sec: u64) -> u64 {
    let rate = bytes_per_sec.max(125_000_000) as u128;
    let flight = rate * rtt.as_micros().min(1_000_000) * 2 / 1_000_000;
    let (floor, ceiling) = if crate::LOW_MEMORY { (2, 16) } else { (4, 64) };
    flight.clamp(floor << 20, ceiling << 20) as u64
}

pub fn parse_bandwidth_bps(v: &Value) -> u64 {
    if let Some(n) = v.as_u64() {
        return n.saturating_mul(125_000); // integer Mbps -> bytes/sec
    }
    let Some(s) = v.as_str() else {
        return 0;
    };
    let s = s.trim();
    if s.is_empty() {
        return 0;
    }
    let split = s
        .find(|c: char| !c.is_ascii_digit() && c != '.')
        .unwrap_or(s.len());
    let num: f64 = match s[..split].trim().parse::<f64>() {
        Ok(x) if x > 0.0 && x.is_finite() => x,
        _ => return 0,
    };
    let unit = s[split..].trim().to_ascii_lowercase();
    let mult: f64 = match unit.as_str() {
        "" | "mbps" | "m" => 125_000.0,
        "kbps" | "k" => 125.0,
        "gbps" | "g" => 125_000_000.0,
        "bps" => 0.125,
        "b" | "bytes" => 1.0,
        "kb" => 1_000.0,
        "mb" => 1_000_000.0,
        "gb" => 1_000_000_000.0,
        _ => 125_000.0,
    };
    (num * mult) as u64
}

// ---------------------------------------------------------------------------
// Port Hopping range parser ("20000-30000", "443,20000-20010,30000")
// ---------------------------------------------------------------------------

pub fn parse_port_ranges(v: &Value) -> io::Result<Vec<(u16, u16)>> {
    if v.is_null() {
        return Ok(Vec::new());
    }
    if let Some(p) = v.as_u64() {
        if (1..=65535).contains(&p) {
            return Ok(vec![(p as u16, p as u16)]);
        }
        return Err(bad());
    }
    let Some(s) = v.as_str() else {
        return Err(bad());
    };
    let s = s.trim();
    if s.is_empty() {
        return Ok(Vec::new());
    }
    let mut ranges = Vec::new();
    for part in s.split(',') {
        let item = part.trim();
        if item.is_empty() {
            return Err(bad());
        }
        if let Some((a, b)) = item.split_once('-') {
            let start: u16 = a.trim().parse().map_err(|_| bad())?;
            let end: u16 = b.trim().parse().map_err(|_| bad())?;
            if start == 0 || end < start {
                return Err(bad());
            }
            ranges.push((start, end));
        } else {
            let p: u16 = item.parse().map_err(|_| bad())?;
            if p == 0 {
                return Err(bad());
            }
            ranges.push((p, p));
        }
    }
    Ok(ranges)
}

fn total_ports(ranges: &[(u16, u16)]) -> u64 {
    ranges
        .iter()
        .map(|&(s, e)| (e as u64).saturating_sub(s as u64) + 1)
        .sum()
}

fn pick_port(ranges: &[(u16, u16)], rand_val: u64) -> Option<u16> {
    pick_other_port(ranges, rand_val, 0)
}

// Remove every occurrence of the active port, including overlapping ranges.
// A retry loop can otherwise silently skip an entire hop interval.
fn pick_other_port(ranges: &[(u16, u16)], rand_val: u64, current: u16) -> Option<u16> {
    let excluded = ranges.iter().filter(|&&(s,e)| s <= current && current <= e).count();
    let available = total_ports(ranges) - excluded as u64;
    if available == 0 {
        return None;
    }
    let mut idx = rand_val % available;
    for &(s, e) in ranges {
        let skip = (s..=e).contains(&current);
        let len = (e - s) as u64 + 1 - u64::from(skip);
        if idx < len {
            let port = s + idx as u16;
            return Some(port + u16::from(skip && port >= current));
        }
        idx -= len;
    }
    None
}

// ---------------------------------------------------------------------------
// Hysteria2 Brutal Congestion Controller (falls back to Cubic when bps == 0)
// ---------------------------------------------------------------------------

struct Hy2BrutalFactory {
    target_bps: Arc<AtomicU64>,
}

impl ControllerFactory for Hy2BrutalFactory {
    fn build(self: Arc<Self>, now: Instant, current_mtu: u16) -> Box<dyn Controller> {
        let mut cubic = CubicConfig::default();
        cubic.initial_window(512 * 1024);
        let fallback = Arc::new(cubic).build(now, current_mtu);
        Box::new(Hy2BrutalController {
            target_bps: self.target_bps.clone(),
            fallback,
            epoch: now,
            slots: [(0, 0, 0); 5],
            last_rtt_secs: 0.05,
            mtu: current_mtu as u64,
        })
    }
}

struct Hy2BrutalController {
    target_bps: Arc<AtomicU64>,
    fallback: Box<dyn Controller>,
    epoch: Instant,
    slots: [(u64, u64, u64); 5], // (sec, ack_bytes, loss_bytes)
    last_rtt_secs: f64,
    mtu: u64,
}

impl Hy2BrutalController {
    fn record_slot(&mut self, now: Instant, acked: u64, lost: u64) {
        let sec = now.saturating_duration_since(self.epoch).as_secs();
        let idx = (sec % 5) as usize;
        if self.slots[idx].0 != sec {
            self.slots[idx] = (sec, acked, lost);
        } else {
            self.slots[idx].1 = self.slots[idx].1.saturating_add(acked);
            self.slots[idx].2 = self.slots[idx].2.saturating_add(lost);
        }
    }

    fn ack_rate(&self) -> f64 {
        let mut acks = 0u64;
        let mut losses = 0u64;
        for &(_, a, l) in &self.slots {
            acks = acks.saturating_add(a);
            losses = losses.saturating_add(l);
        }
        let total = acks.saturating_add(losses);
        if total < 16384 {
            1.0
        } else {
            (acks as f64 / total as f64).clamp(0.8, 1.0)
        }
    }
}

impl Controller for Hy2BrutalController {
    fn on_sent(&mut self, now: Instant, bytes: u64, last_packet_number: u64) {
        if self.target_bps.load(Ordering::Relaxed) == 0 {
            self.fallback.on_sent(now, bytes, last_packet_number);
        }
    }

    fn on_ack(
        &mut self,
        now: Instant,
        sent: Instant,
        bytes: u64,
        app_limited: bool,
        rtt: &quinn_proto::RttEstimator,
    ) {
        self.record_slot(now, bytes, 0);
        self.last_rtt_secs = rtt.get().as_secs_f64();
        if self.target_bps.load(Ordering::Relaxed) == 0 {
            self.fallback.on_ack(now, sent, bytes, app_limited, rtt);
        }
    }

    fn on_end_acks(
        &mut self,
        now: Instant,
        in_flight: u64,
        app_limited: bool,
        largest_packet_num_acked: Option<u64>,
    ) {
        if self.target_bps.load(Ordering::Relaxed) == 0 {
            self.fallback
                .on_end_acks(now, in_flight, app_limited, largest_packet_num_acked);
        }
    }

    fn on_congestion_event(
        &mut self,
        now: Instant,
        sent: Instant,
        is_persistent_congestion: bool,
        lost_bytes: u64,
    ) {
        self.record_slot(now, 0, lost_bytes);
        if self.target_bps.load(Ordering::Relaxed) == 0 {
            self.fallback
                .on_congestion_event(now, sent, is_persistent_congestion, lost_bytes);
        }
    }

    fn on_mtu_update(&mut self, new_mtu: u16) {
        self.mtu = new_mtu as u64;
        self.fallback.on_mtu_update(new_mtu);
    }

    fn window(&self) -> u64 {
        let bps = self.target_bps.load(Ordering::Relaxed);
        if bps == 0 {
            return self.fallback.window();
        }
        let tx_bps = (bps as f64) / self.ack_rate();
        let cwnd = (tx_bps * self.last_rtt_secs.clamp(0.005, 2.0) * 2.0) as u64;
        cwnd.clamp(4 * self.mtu.max(1200), 64 * 1024 * 1024)
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(Self {
            target_bps: self.target_bps.clone(),
            fallback: self.fallback.clone_box(),
            epoch: self.epoch,
            slots: self.slots,
            last_rtt_secs: self.last_rtt_secs,
            mtu: self.mtu,
        })
    }

    fn initial_window(&self) -> u64 {
        self.fallback.initial_window()
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}

// ---------------------------------------------------------------------------
// Salamander UDP Obfuscator + Port Hopping AsyncUdpSocket
// ---------------------------------------------------------------------------

#[inline]
fn xor_with_key32(data: &mut [u8], key: &[u8; 32]) {
    let mut chunks = data.chunks_exact_mut(32);
    for chunk in &mut chunks {
        for i in 0..32 {
            chunk[i] ^= key[i];
        }
    }
    for (i, b) in chunks.into_remainder().iter_mut().enumerate() {
        *b ^= key[i];
    }
}

#[cfg(test)]
pub fn salamander_mask(password: &[u8], salt: &[u8; 8], data: &mut [u8]) {
    let mut h = Blake2b256::new();
    h.update(password);
    h.update(salt);
    let key: [u8; 32] = h.finalize().into();
    xor_with_key32(data, &key);
}

#[inline]
fn salamander_mask_prehashed(base: &Blake2b256, salt: &[u8; 8], data: &mut [u8]) {
    let mut h = base.clone();
    h.update(salt);
    let key: [u8; 32] = h.finalize().into();
    xor_with_key32(data, &key);
}

#[cfg(test)]
pub fn salamander_encode(password: &[u8], payload: &[u8], out: &mut Vec<u8>) -> io::Result<()> {
    let mut salt = [0u8; 8];
    SystemRandom::new().fill(&mut salt).map_err(|_| bad())?;
    out.clear();
    out.reserve(8 + payload.len());
    out.extend_from_slice(&salt);
    out.extend_from_slice(payload);
    salamander_mask(password, &salt, &mut out[8..]);
    Ok(())
}

#[cfg(test)]
pub fn salamander_decode(password: &[u8], packet: &[u8], out: &mut [u8]) -> Option<usize> {
    if packet.len() < 8 {
        return None;
    }
    let payload_len = packet.len() - 8;
    if payload_len > out.len() {
        return None;
    }
    let mut salt = [0u8; 8];
    salt.copy_from_slice(&packet[..8]);
    out[..payload_len].copy_from_slice(&packet[8..]);
    salamander_mask(password, &salt, &mut out[..payload_len]);
    Some(payload_len)
}

#[inline]
fn salamander_decode_prehashed(base: &Blake2b256, packet: &[u8], out: &mut [u8]) -> Option<usize> {
    if packet.len() < 8 {
        return None;
    }
    let payload_len = packet.len() - 8;
    if payload_len > out.len() {
        return None;
    }
    let mut salt = [0u8; 8];
    salt.copy_from_slice(&packet[..8]);
    out[..payload_len].copy_from_slice(&packet[8..]);
    salamander_mask_prehashed(base, &salt, &mut out[..payload_len]);
    Some(payload_len)
}

// Cheap CSPRNG stream for per-datagram Salamander salts: one OS seed, then
// keyed BLAKE2b counter blocks instead of a syscall for every send batch.
#[derive(Debug)]
struct SaltStream {
    key: [u8; 32],
    counter: u64,
    block: [u8; 64],
    offset: usize,
}

impl SaltStream {
    fn new() -> io::Result<Self> {
        let mut key = [0u8; 32];
        SystemRandom::new().fill(&mut key).map_err(|_| bad())?;
        Ok(Self { key, counter: 0, block: [0; 64], offset: 64 })
    }

    fn fill(&mut self, mut out: &mut [u8]) {
        // Non-GSO platforms often need a single 8-byte salt. Consume all
        // eight disjoint salts in each counter block before deriving the next.
        while !out.is_empty() {
            if self.offset == self.block.len() {
                let mut h = Blake2b512::new();
                h.update(self.key);
                h.update(self.counter.to_le_bytes());
                self.counter = self.counter.wrapping_add(1);
                self.block = h.finalize().into();
                self.offset = 0;
            }
            let n = out.len().min(self.block.len() - self.offset);
            out[..n].copy_from_slice(&self.block[self.offset..self.offset + n]);
            self.offset += n;
            out = &mut out[n..];
        }
    }
}

#[derive(Debug)]
struct BatchState {
    scratch: Vec<u8>,
    salts: SaltStream,
}

// Let the OS split a single send into UDP packets. Each segment still has
// its own Salamander header, and the last segment may be short.
#[derive(Debug)]
struct BatchSocket {
    inner: Arc<dyn AsyncUdpSocket>,
    mask: Option<Blake2b256>,
    state: StdMutex<BatchState>,
}

impl BatchSocket {
    fn new(inner: Arc<dyn AsyncUdpSocket>, mask: Option<Blake2b256>) -> io::Result<Self> {
        Ok(Self {
            inner,
            mask,
            state: StdMutex::new(BatchState {
                scratch: Vec::with_capacity(64 * 1024),
                salts: SaltStream::new()?,
            }),
        })
    }
}

impl AsyncUdpSocket for BatchSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        self.inner.clone().create_io_poller()
    }

    fn try_send(&self, tx: &Transmit) -> io::Result<()> {
        let Some(base) = &self.mask else { return self.inner.try_send(tx) };
        let stride = tx.segment_size.unwrap_or(tx.contents.len()).max(1);
        let count = tx.contents.len().div_ceil(stride);
        if count == 0 || count > 32 { return Err(bad()); }
        let mut state = self.state.lock().unwrap();
        let BatchState { scratch: out, salts: gen } = &mut *state;
        out.clear();
        let mut salts = [0u8; 8 * 32];
        gen.fill(&mut salts[..8 * count]);
        for (piece, salt) in tx.contents.chunks(stride).zip(salts.chunks_exact(8)) {
            out.extend_from_slice(salt);
            let start = out.len();
            out.extend_from_slice(piece);
            salamander_mask_prehashed(base, salt.try_into().unwrap(), &mut out[start..]);
        }
        self.inner.try_send(&Transmit {
            destination: tx.destination, ecn: tx.ecn, src_ip: tx.src_ip,
            segment_size: tx.segment_size.map(|s| s + 8), contents: out,
        })
    }

    fn poll_recv(&self, cx: &mut Context, bufs: &mut [io::IoSliceMut<'_>], meta: &mut [RecvMeta])
        -> Poll<io::Result<usize>>
    {
        let n = std::task::ready!(self.inner.poll_recv(cx, bufs, meta))?;
        if let Some(base) = &self.mask {
            for (buf, m) in bufs.iter_mut().zip(meta.iter_mut()).take(n) {
                let stride = m.stride.max(1);
                let mut used = 0;
                for off in (0..m.len).step_by(stride) {
                    let end = (off + stride).min(m.len);
                    if end - off <= 8 { break; }
                    let salt = buf[off..off+8].try_into().unwrap();
                    salamander_mask_prehashed(base, &salt, &mut buf[off+8..end]);
                    buf.copy_within(off+8..end, used);
                    used += end-off-8;
                }
                m.len = used;
                m.stride = stride.saturating_sub(8).max(1);
            }
        }
        Poll::Ready(Ok(n))
    }

    fn local_addr(&self) -> io::Result<SocketAddr> { self.inner.local_addr() }
    fn max_transmit_segments(&self) -> usize { self.inner.max_transmit_segments().min(32) }
    fn max_receive_segments(&self) -> usize { self.inner.max_receive_segments() }
    fn may_fragment(&self) -> bool { self.inner.may_fragment() }
}

struct SalamanderPoller {
    sock: Arc<UdpSocket>,
}

impl fmt::Debug for SalamanderPoller {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SalamanderPoller").finish()
    }
}

impl UdpPoller for SalamanderPoller {
    fn poll_writable(self: Pin<&mut Self>, cx: &mut Context) -> Poll<io::Result<()>> {
        self.sock.poll_send_ready(cx)
    }
}

struct Hy2UdpSocket {
    sock: Arc<UdpSocket>,
    connected: bool,
    salamander_base: Option<Blake2b256>,
    rng_state: AtomicU64,
    canonical_server: SocketAddr,
    hop_ranges: Vec<(u16, u16)>,
    hop_interval_ms: u64,
    active_port: AtomicU16,
    last_hop_ms: AtomicU64,
    started: Instant,
    pending: StdMutex<Option<(Vec<u8>, SocketAddr)>>,
}

impl Hy2UdpSocket {
    fn new(
        sock: UdpSocket,
        connected: bool,
        obfs_password: Option<&[u8]>,
        canonical_server: SocketAddr,
        hop_ranges: Vec<(u16, u16)>,
        hop_interval_secs: u64,
    ) -> io::Result<Self> {
        let salamander_base = obfs_password.map(|pw| {
            let mut h = Blake2b256::new();
            h.update(pw);
            h
        });
        let mut seed = [0u8; 8];
        SystemRandom::new().fill(&mut seed).map_err(|_| bad())?;
        let seed_u64 = u64::from_ne_bytes(seed);
        let init_port = pick_port(&hop_ranges, seed_u64).unwrap_or(canonical_server.port());
        Ok(Self {
            sock: Arc::new(sock),
            connected,
            salamander_base,
            rng_state: AtomicU64::new(seed_u64),
            canonical_server,
            hop_ranges,
            hop_interval_ms: hop_interval_secs.saturating_mul(1000),
            active_port: AtomicU16::new(init_port),
            last_hop_ms: AtomicU64::new(0),
            started: Instant::now(),
            pending: StdMutex::new(None),
        })
    }

    #[inline]
    fn next_rand(&self) -> u64 {
        let mut z = self
            .rng_state
            .fetch_add(0x9E37_79B9_7F4A_7C15, Ordering::Relaxed)
            .wrapping_add(0x9E37_79B9_7F4A_7C15);
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    #[inline]
    fn maybe_hop_destination(&self, mut dest: SocketAddr) -> SocketAddr {
        if self.hop_ranges.is_empty() || dest.ip() != self.canonical_server.ip() {
            return dest;
        }
        let elapsed_ms = self.started.elapsed().as_millis() as u64;
        let last = self.last_hop_ms.load(Ordering::Relaxed);
        if self.hop_interval_ms > 0
            && elapsed_ms.saturating_sub(last) >= self.hop_interval_ms
            && self
                .last_hop_ms
                .compare_exchange(last, elapsed_ms, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
        {
            let cur = self.active_port.load(Ordering::Relaxed);
            let next = pick_other_port(&self.hop_ranges, self.next_rand(), cur).unwrap_or(cur);
            self.active_port.store(next, Ordering::Relaxed);
        }
        dest.set_port(self.active_port.load(Ordering::Relaxed));
        dest
    }

    #[inline]
    fn map_source(&self, from: SocketAddr) -> SocketAddr {
        if !self.hop_ranges.is_empty() && from.ip() == self.canonical_server.ip() {
            self.canonical_server
        } else {
            from
        }
    }
    #[inline]
    fn send_one(&self, payload: &[u8], use_conn: bool, dest: SocketAddr) -> io::Result<()> {
        let Some(base) = self.salamander_base.as_ref() else {
            if use_conn {
                self.sock.try_send(payload)?;
            } else {
                self.sock.try_send_to(payload, dest)?;
            }
            return Ok(());
        };
        let salt = self.next_rand().to_le_bytes();
        let total = 8 + payload.len();
        if total <= 2048 {
            let mut stack = [0u8; 2048];
            stack[..8].copy_from_slice(&salt);
            stack[8..total].copy_from_slice(payload);
            salamander_mask_prehashed(base, &salt, &mut stack[8..total]);
            if use_conn {
                self.sock.try_send(&stack[..total])?;
            } else {
                self.sock.try_send_to(&stack[..total], dest)?;
            }
        } else {
            let mut buf = Vec::with_capacity(total);
            buf.extend_from_slice(&salt);
            buf.extend_from_slice(payload);
            salamander_mask_prehashed(base, &salt, &mut buf[8..]);
            if use_conn {
                self.sock.try_send(&buf)?;
            } else {
                self.sock.try_send_to(&buf, dest)?;
            }
        }
        Ok(())
    }

    #[inline]
    fn try_recv_decoded(&self, raw: &mut [u8], out: &mut [u8]) -> io::Result<Option<(usize, SocketAddr)>> {
        let res = if self.connected {
            self.sock
                .try_recv(raw)
                .map(|len| (len, self.canonical_server))
        } else {
            self.sock.try_recv_from(raw)
        };
        match res {
            Ok((len, from)) => {
                let mapped = self.map_source(from);
                if let Some(base) = self.salamander_base.as_ref() {
                    Ok(salamander_decode_prehashed(base, &raw[..len], out).map(|n| (n, mapped)))
                } else if len <= out.len() {
                    out[..len].copy_from_slice(&raw[..len]);
                    Ok(Some((len, mapped)))
                } else {
                    Ok(None)
                }
            }
            Err(e) => Err(e),
        }
    }
}

impl fmt::Debug for Hy2UdpSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Hy2UdpSocket").finish()
    }
}

impl AsyncUdpSocket for Hy2UdpSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(SalamanderPoller {
            sock: self.sock.clone(),
        })
    }

    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        let use_conn = self.connected && transmit.destination == self.canonical_server;
        let dest = if use_conn {
            self.canonical_server
        } else {
            self.maybe_hop_destination(transmit.destination)
        };
        let seg = transmit
            .segment_size
            .unwrap_or(transmit.contents.len())
            .max(1);
        for (idx, chunk) in transmit.contents.chunks(seg).enumerate() {
            if let Err(e) = self.send_one(chunk, use_conn, dest) {
                if idx == 0 || e.kind() != io::ErrorKind::WouldBlock {
                    return Err(e);
                }
                break;
            }
        }
        Ok(())
    }

    fn poll_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [io::IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let cap = bufs.len().min(meta.len());
        if cap == 0 {
            return Poll::Ready(Ok(0));
        }

        let buf = &mut bufs[0];
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        let mut raw_tmp = [0u8; 2048];
        let mut dec_tmp = [0u8; 2048];

        // 1. Obtain the first datagram (from pending slot or socket poll).
        let (first_len, first_addr) = if let Some((pkt, from)) = self.pending.lock().unwrap().take() {
            let n = pkt.len().min(buf.len());
            buf[..n].copy_from_slice(&pkt[..n]);
            (n, from)
        } else {
            loop {
                let mut rb = ReadBuf::new(&mut raw_tmp);
                let res = if self.connected {
                    self.sock
                        .poll_recv(cx, &mut rb)
                        .map_ok(|()| self.canonical_server)
                } else {
                    self.sock.poll_recv_from(cx, &mut rb)
                };
                match res {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) => {
                        #[cfg(windows)]
                        if e.raw_os_error() == Some(10054) {
                            continue;
                        }
                        return Poll::Ready(Err(e));
                    }
                    Poll::Ready(Ok(from)) => {
                        let filled = rb.filled();
                        let mapped = self.map_source(from);
                        if let Some(base) = self.salamander_base.as_ref() {
                            if let Some(n) = salamander_decode_prehashed(base, filled, buf) {
                                if n > 0 {
                                    break (n, mapped);
                                }
                            }
                        } else if !filled.is_empty() && filled.len() <= buf.len() {
                            buf[..filled.len()].copy_from_slice(filled);
                            break (filled.len(), mapped);
                        }
                    }
                }
            }
        };

        // 2. Software GRO: coalesce up to 32 ready datagrams of matching stride into bufs[0]
        // so Quinn processes bursts in a single poll cycle even on Windows (BATCH_SIZE == 1).
        let stride = first_len;
        let mut total = first_len;
        let mut segs = 1usize;
        if stride > 0 && buf.len() >= stride * 2 {
            while segs < 32 && total < buf.len() {
                match self.try_recv_decoded(&mut raw_tmp, &mut dec_tmp) {
                    Ok(Some((n, from))) if n > 0 => {
                        if from == first_addr && n == stride && total + n <= buf.len() {
                            buf[total..total + n].copy_from_slice(&dec_tmp[..n]);
                            total += n;
                            segs += 1;
                        } else if from == first_addr && n < stride && total + n <= buf.len() {
                            // Final slice in `buf[..total].chunks(stride)` may be shorter.
                            buf[total..total + n].copy_from_slice(&dec_tmp[..n]);
                            total += n;
                            break;
                        } else {
                            *self.pending.lock().unwrap() = Some((dec_tmp[..n].to_vec(), from));
                            break;
                        }
                    }
                    Ok(_) => continue,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    #[cfg(windows)]
                    Err(e) if e.raw_os_error() == Some(10054) => continue,
                    Err(_) => break,
                }
            }
        }

        meta[0] = RecvMeta {
            addr: first_addr,
            len: total,
            stride,
            ecn: None,
            dst_ip: None,
        };
        Poll::Ready(Ok(1))
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.sock.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        // An unconnected hopping socket cannot atomically submit a multi-segment batch.
        1
    }

    fn max_receive_segments(&self) -> usize {
        32
    }
}

// ---------------------------------------------------------------------------
// Hysteria2 Session & Connection Pool
// ---------------------------------------------------------------------------

const FRAGMENT_TTL: Duration = Duration::from_secs(5);
type Fragments = HashMap<(u32, u16), ReassemblyEntry>;

struct ReassemblyEntry {
    created: Instant,
    frag_count: u8,
    received: u8,
    parts: Vec<Option<Vec<u8>>>,
}

fn assemble(
    map: &mut Fragments, key: (u32, u16), fid: u8, count: u8, payload: &[u8], now: Instant,
) -> Option<Vec<u8>> {
    if fid >= count {
        return None;
    }
    if count == 1 {
        return Some(payload.to_vec());
    }
    // Reject expired pieces even below capacity, including reused packet IDs.
    if map.get(&key).is_some_and(|v| now.duration_since(v.created) >= FRAGMENT_TTL) {
        map.remove(&key);
    }
    if map.len() >= MAX_REASSEMBLY_ENTRIES && !map.contains_key(&key) {
        map.retain(|_, v| now.duration_since(v.created) < FRAGMENT_TTL);
        if map.len() >= MAX_REASSEMBLY_ENTRIES {
            let oldest = *map.iter().min_by_key(|(_, v)| v.created)?.0;
            map.remove(&oldest);
        }
    }
    let entry = map.entry(key).or_insert_with(|| ReassemblyEntry {
        created: now,
        frag_count: count,
        received: 0,
        parts: vec![None; count as usize],
    });
    if entry.frag_count != count {
        map.remove(&key);
        return None;
    }
    if entry.parts[fid as usize].is_none() {
        entry.parts[fid as usize] = Some(payload.to_vec());
        entry.received += 1;
    }
    if entry.received != count {
        return None;
    }
    let parts = map.remove(&key)?.parts;
    let mut full = Vec::with_capacity(parts.iter().flatten().map(Vec::len).sum());
    for part in parts.into_iter().flatten() {
        full.extend_from_slice(&part);
    }
    Some(full)
}

type UdpSender = Arc<mpsc::Sender<Vec<u8>>>;
type UdpSessions = StdMutex<HashMap<u32, UdpSender>>;
const SENDER_SLOTS: usize = if crate::LOW_MEMORY { 64 } else { 1024 };

// Sequential session IDs map to distinct slots until wrap. Weak references
// release channel storage as soon as the registry drops its sender.
#[derive(Default)]
struct UdpSenders(Vec<(u32, std::sync::Weak<mpsc::Sender<Vec<u8>>>)>);

impl UdpSenders {
    fn get(&mut self, sessions: &UdpSessions, sid: u32) -> Option<UdpSender> {
        let index = sid as usize % SENDER_SLOTS;
        if let Some((id, sender)) = self.0.get(index) {
            if *id == sid {
                if let Some(tx) = sender.upgrade() {
                    return Some(tx);
                }
            }
        }
        let tx = sessions.lock().unwrap().get(&sid)?.clone();
        if self.0.len() <= index {
            self.0.resize_with(index + 1, Default::default);
        }
        self.0[index] = (sid, Arc::downgrade(&tx));
        Some(tx)
    }
}

pub struct Hy2Session {
    born: std::time::Instant,
    conn: Connection,
    _endpoint: QuicEndpoint,
    _h3_sender: AsyncMutex<h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>>,
    udp_enabled: bool,
    next_udp_sid: AtomicU32,
    udp_sessions: Arc<UdpSessions>,
}

// Active streams hold their own Arc. Close background QUIC tasks only when
// the last stream and the pool have both released this generation.
impl Drop for Hy2Session {
    fn drop(&mut self) {
        self.conn.close(VarInt::from_u32(0), b"session retired");
    }
}

impl Hy2Session {
    fn is_alive(&self) -> bool {
        self.conn.close_reason().is_none()
    }

    fn spawn_udp_dispatcher(&self) {
        let conn = self.conn.clone();
        let sessions = self.udp_sessions.clone();
        tokio::spawn(async move {
            let mut reassembly = Fragments::new();
            let mut cache = UdpSenders::default();
            while let Ok(dgram) = conn.read_datagram().await {
                let Ok((sid, pid, fid, fcnt, payload)) = decode_udp_datagram(&dgram) else {
                    continue;
                };
                let Some(tx) = cache.get(&sessions, sid) else { continue };
                if fcnt == 1 && fid == 0 {
                    if let Ok(permit) = tx.try_reserve() {
                        permit.send(payload.to_vec());
                    }
                } else if let Some(assembled) = assemble(
                    &mut reassembly, (sid, pid), fid, fcnt, payload, Instant::now(),
                ) {
                    let _ = tx.try_send(assembled);
                }
            }
        });
    }
}

#[derive(Default)]
struct Hy2Slot {
    current: Option<Arc<Hy2Session>>,
    retry_after: Option<std::time::Instant>,
}

pub struct Hy2Pool {
    sessions: StdMutex<HashMap<usize, Arc<AsyncMutex<Hy2Slot>>>>,
}

impl Default for Hy2Pool {
    fn default() -> Self {
        Self {
            sessions: StdMutex::new(HashMap::new()),
        }
    }
}

impl Hy2Pool {
    fn slot(&self, node_idx: usize) -> Arc<AsyncMutex<Hy2Slot>> {
        self.sessions
            .lock()
            .unwrap()
            .entry(node_idx)
            .or_default()
            .clone()
    }

    pub async fn get(
        &self,
        c: &Config,
        node_idx: usize,
        n: &Value,
    ) -> io::Result<Arc<Hy2Session>> {
        let slot = self.slot(node_idx);
        let mut guard = slot.lock().await;
        if !self
            .sessions
            .lock()
            .unwrap()
            .get(&node_idx)
            .is_some_and(|s| Arc::ptr_eq(s, &slot))
        {
            return Err(io::ErrorKind::Interrupted.into());
        }
        if guard
            .retry_after
            .is_some_and(|t| t > std::time::Instant::now())
        {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        if let Some(sess) = guard.current.as_ref() {
            if sess.is_alive() {
                return Ok(sess.clone());
            }
        }
        let sess = match connect_session(c, n).await {
            Ok(session) => Arc::new(session),
            Err(e) => {
                // Waiters share a failed cold start rather than each retrying QUIC auth.
                guard.retry_after = Some(std::time::Instant::now() + Duration::from_millis(350));
                return Err(e);
            }
        };
        guard.retry_after = None;
        if !self
            .sessions
            .lock()
            .unwrap()
            .get(&node_idx)
            .is_some_and(|s| Arc::ptr_eq(s, &slot))
        {
            return Err(io::ErrorKind::Interrupted.into());
        }
        let weak_slot = Arc::downgrade(&slot);
        let old = Arc::downgrade(&sess);
        let conn = sess.conn.clone();
        tokio::spawn(async move {
            conn.closed().await;
            if let (Some(slot), Some(old)) = (weak_slot.upgrade(), old.upgrade()) {
                let mut guard = slot.lock().await;
                if guard
                    .current
                    .as_ref()
                    .is_some_and(|cur| Arc::ptr_eq(cur, &old))
                {
                    guard.current = None;
                }
            }
        });
        guard.current = Some(sess.clone());
        Ok(sess)
    }

    pub fn clear(&self) {
        self.sessions.lock().unwrap().clear();
    }

    pub fn evict_before(&self, index: usize, started: std::time::Instant) {
        let slot = self.sessions.lock().unwrap().get(&index).cloned();
        if let Some(slot) = slot {
            if let Ok(mut guard) = slot.try_lock() {
                if guard.current.as_ref().is_some_and(|s| s.born <= started) {
                    guard.current = None;
                }
            }
        }
    }

    pub async fn invalidate(&self, node_idx: usize, old: &Arc<Hy2Session>) {
        let slot = self.slot(node_idx);
        let mut guard = slot.lock().await;
        if let Some(cur) = guard.current.as_ref() {
            if Arc::ptr_eq(cur, old) {
                guard.current = None;
            }
        }
    }
}

fn create_std_udp_socket(v4: bool, if_index: u32, is_loopback: bool) -> io::Result<std::net::UdpSocket> {
    let domain = if v4 { Domain::IPV4 } else { Domain::IPV6 };
    let sock = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    let _ = sock.set_send_buffer_size(8 * 1024 * 1024);
    let _ = sock.set_recv_buffer_size(8 * 1024 * 1024);
    if if_index != 0 && !is_loopback {
        bind_interface(&sock, if_index, v4)?;
    }
    sock.set_nonblocking(true)?;
    let bind_addr: SocketAddr = if v4 {
        SocketAddr::from(([0, 0, 0, 0], 0))
    } else {
        SocketAddr::from(([0u16; 8], 0))
    };
    sock.bind(&bind_addr.into())?;
    Ok(sock.into())
}

async fn connect_session(c: &Config, n: &Value) -> io::Result<Hy2Session> {
    let host = n["server"].as_str().ok_or_else(bad)?;
    let port = n["port"].as_u64().ok_or_else(bad)? as u16;
    let if_index = c.outbound_if.load(Ordering::Relaxed);
    crate::dialer::race(host, port, c.port, if_index, true, |server_addr| {
        connect_address(n, host, if_index, server_addr)
    }).await
}

async fn connect_address(n: &Value, host: &str, if_index: u32, server_addr: SocketAddr) -> io::Result<Hy2Session> {
    let password = n["password"].as_str().filter(|s| !s.is_empty()).ok_or_else(bad)?;
    let sni = n["sni"]
        .as_str()
        .or(n["servername"].as_str())
        .filter(|s| !s.is_empty())
        .unwrap_or(host);
    let fingerprint = n["fingerprint"].as_str().filter(|s| !s.is_empty());

    let alpn: Vec<Vec<u8>> = if let Some(arr) = n["alpn"].as_array() {
        let list: Vec<Vec<u8>> = arr
            .iter()
            .filter_map(|v| v.as_str().map(|s| s.as_bytes().to_vec()))
            .collect();
        if list.is_empty() {
            vec![b"h3".to_vec()]
        } else {
            list
        }
    } else {
        vec![b"h3".to_vec()]
    };

    let tls_cfg = build_tls_client_config(Some(&alpn), fingerprint)?;
    let quic_crypto = QuicClientConfig::try_from(tls_cfg).map_err(|_| bad())?;
    let mut client_cfg = ClientConfig::new(Arc::new(quic_crypto));

    let brutal_bps = Arc::new(AtomicU64::new(0));
    let mut transport = TransportConfig::default();
    transport.congestion_controller_factory(Arc::new(Hy2BrutalFactory {
        target_bps: brutal_bps.clone(),
    }));
    transport.keep_alive_interval(Some(Duration::from_secs(10)));
    if let Ok(idle) = Duration::from_secs(60).try_into() {
        transport.max_idle_timeout(Some(idle));
    }
    transport.datagram_receive_buffer_size(Some(4 * 1024 * 1024));
    transport.datagram_send_buffer_size(4 * 1024 * 1024);
    transport.receive_window(VarInt::from_u32(64 * 1024 * 1024));
    transport.stream_receive_window(VarInt::from_u32(32 * 1024 * 1024));
    transport.send_window(64 << 20);
    transport.initial_mtu(1350);
    transport.initial_rtt(Duration::from_millis(100));
    transport.mtu_discovery_config(Some(MtuDiscoveryConfig::default()));
    transport.packet_threshold(5);
    transport.time_threshold(1.5);
    let mut ack_cfg = AckFrequencyConfig::default();
    ack_cfg.ack_eliciting_threshold(VarInt::from_u32(10));
    transport.ack_frequency_config(Some(ack_cfg));
    transport.send_fairness(false);
    transport.max_concurrent_bidi_streams(VarInt::from_u32(256));
    client_cfg.transport_config(Arc::new(transport));

    let std_sock = create_std_udp_socket(
        server_addr.is_ipv4(),
        if_index,
        server_addr.ip().is_loopback(),
    )?;

    let hop_ranges = parse_port_ranges(&n["ports"])?;
    let hop_interval = n["hop-interval"].as_u64().unwrap_or(30).clamp(1, 300);
    let obfs = n["obfs"].as_str().unwrap_or("");
    let obfs_pass: Option<&[u8]> = match obfs {
        "" => None,
        "salamander" => Some(
            n["obfs-password"]
                .as_str()
                .filter(|s| !s.is_empty())
                .ok_or_else(bad)?
                .as_bytes(),
        ),
        _ => return Err(bad()),
    };

    // Only a fixed destination can safely share one OS-segmented send.
    let mut endpoint = if hop_ranges.is_empty() {
        let socket = quinn::Runtime::wrap_udp_socket(&TokioRuntime, std_sock)?;
        let udp_sock: Arc<dyn AsyncUdpSocket> = if let Some(password) = obfs_pass {
            let mut base = Blake2b256::new();
            base.update(password);
            Arc::new(BatchSocket::new(socket, Some(base))?)
        } else {
            socket
        };
        QuicEndpoint::new_with_abstract_socket(
            EndpointConfig::default(), None, udp_sock, Arc::new(TokioRuntime),
        )?
    } else {
        let connected = hop_ranges.is_empty() && std_sock.connect(server_addr).is_ok();
        let tokio_sock = UdpSocket::from_std(std_sock)?;
        let wrapped = Hy2UdpSocket::new(
            tokio_sock,
            connected,
            obfs_pass,
            server_addr,
            hop_ranges,
            hop_interval,
        )?;
        QuicEndpoint::new_with_abstract_socket(
            EndpointConfig::default(),
            None,
            Arc::new(wrapped),
            Arc::new(TokioRuntime),
        )?
    };
    endpoint.set_default_client_config(client_cfg);

    let conn = endpoint
        .connect(server_addr, sni)
        .map_err(|_| bad())?
        .await
        .map_err(|e| io::Error::new(io::ErrorKind::ConnectionRefused, e.to_string()))?;

    // HTTP/3 Authentication: POST https://hysteria/auth -> expect status 233
    let (mut driver, mut send_req) = h3::client::new(h3_quinn::Connection::new(conn.clone()))
        .await
        .map_err(|e| io::Error::other(e.to_string()))?;

    // Authentication may still lose an address race or be cancelled by the dial
    // budget. Tie the driver to that attempt until a session takes ownership.
    let mut drivers = tokio::task::JoinSet::new();
    drivers.spawn(async move {
        let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
    });

    let cc_rx = parse_bandwidth_bps(&n["down"]);
    let pad = String::from_utf8(random_ascii_padding(64, 192)).unwrap_or_else(|_| "0000".into());
    let req = http::Request::builder()
        .method(http::Method::POST)
        .uri("https://hysteria/auth")
        .header("hysteria-auth", password)
        .header("hysteria-cc-rx", cc_rx.to_string())
        .header("hysteria-padding", pad)
        .body(())
        .map_err(|_| bad())?;

    let mut req_stream = send_req
        .send_request(req)
        .await
        .map_err(|e| io::Error::other(e.to_string()))?;
    req_stream
        .finish()
        .await
        .map_err(|e| io::Error::other(e.to_string()))?;
    let resp = req_stream
        .recv_response()
        .await
        .map_err(|e| io::Error::other(e.to_string()))?;

    if resp.status().as_u16() != 233 {
        conn.close(VarInt::from_u32(0), b"auth failed");
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "hysteria2 auth rejected",
        ));
    }

    let up_bps = parse_bandwidth_bps(&n["up"]);
    if up_bps > 0 {
        let server_rx = resp
            .headers()
            .get("hysteria-cc-rx")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(0);
        let effective = if server_rx > 0 {
            up_bps.min(server_rx)
        } else {
            up_bps
        };
        brutal_bps.store(effective, Ordering::Relaxed);
    }

    conn.set_send_window(send_budget(conn.rtt(), brutal_bps.load(Ordering::Relaxed)));

    let udp_enabled = resp
        .headers()
        .get("hysteria-udp")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.eq_ignore_ascii_case("true"))
        .unwrap_or(false);

    drivers.detach_all();
    let session = Hy2Session {
        born: std::time::Instant::now(),
        conn,
        _endpoint: endpoint,
        _h3_sender: AsyncMutex::new(send_req),
        udp_enabled,
        next_udp_sid: AtomicU32::new(1),
        udp_sessions: Arc::new(StdMutex::new(HashMap::new())),
    };
    if udp_enabled {
        session.spawn_udp_dispatcher();
    }
    Ok(session)
}

// ---------------------------------------------------------------------------
// Hysteria2 TCP Stream
// ---------------------------------------------------------------------------

enum Hy2RespState {
    Status,
    MsgLen { buf: [u8; 8], pos: usize, need: usize },
    MsgBody { rem: usize },
    PadLen { buf: [u8; 8], pos: usize, need: usize },
    PadBody { rem: usize },
    Ready,
}

struct Hy2Stream {
    _session: Arc<Hy2Session>,
    send: SendStream,
    recv: RecvStream,
    resp_state: Hy2RespState,
    resp_status: u8,
}

impl Hy2Stream {
    fn new(session: Arc<Hy2Session>, send: SendStream, recv: RecvStream) -> Self {
        Self {
            _session: session,
            send,
            recv,
            resp_state: Hy2RespState::Status,
            resp_status: 0,
        }
    }
}

impl AsyncRead for Hy2Stream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            match &mut this.resp_state {
                Hy2RespState::Ready => return Pin::new(&mut this.recv).poll_read(cx, buf),
                Hy2RespState::Status => {
                    let mut b = [0u8; 1];
                    let mut rb = ReadBuf::new(&mut b);
                    match Pin::new(&mut this.recv).poll_read(cx, &mut rb) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(())) => {
                            if rb.filled().is_empty() {
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::UnexpectedEof,
                                    "hysteria2 tcp status eof",
                                )));
                            }
                            this.resp_status = b[0];
                            this.resp_state = Hy2RespState::MsgLen {
                                buf: [0; 8],
                                pos: 0,
                                need: 1,
                            };
                        }
                    }
                }
                Hy2RespState::MsgLen { buf: vb, pos, need } => {
                    let mut rb = ReadBuf::new(&mut vb[*pos..*need]);
                    match Pin::new(&mut this.recv).poll_read(cx, &mut rb) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(())) => {
                            let n = rb.filled().len();
                            if n == 0 {
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::UnexpectedEof,
                                    "hysteria2 msg len eof",
                                )));
                            }
                            *pos += n;
                            if *pos == 1 && *need == 1 {
                                *need = 1usize << (vb[0] >> 6);
                            }
                            if *pos == *need {
                                let (len, _) = decode_varint(&vb[..*need])?;
                                if len > 4096 {
                                    return Poll::Ready(Err(bad()));
                                }
                                let rem = len as usize;
                                this.resp_state = if rem > 0 {
                                    Hy2RespState::MsgBody { rem }
                                } else {
                                    Hy2RespState::PadLen {
                                        buf: [0; 8],
                                        pos: 0,
                                        need: 1,
                                    }
                                };
                            }
                        }
                    }
                }
                Hy2RespState::MsgBody { rem } => {
                    let mut scratch = [0u8; 512];
                    let want = (*rem).min(scratch.len());
                    let mut rb = ReadBuf::new(&mut scratch[..want]);
                    match Pin::new(&mut this.recv).poll_read(cx, &mut rb) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(())) => {
                            let n = rb.filled().len();
                            if n == 0 {
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::UnexpectedEof,
                                    "hysteria2 msg body eof",
                                )));
                            }
                            *rem -= n;
                            if *rem == 0 {
                                this.resp_state = Hy2RespState::PadLen {
                                    buf: [0; 8],
                                    pos: 0,
                                    need: 1,
                                };
                            }
                        }
                    }
                }
                Hy2RespState::PadLen { buf: vb, pos, need } => {
                    let mut rb = ReadBuf::new(&mut vb[*pos..*need]);
                    match Pin::new(&mut this.recv).poll_read(cx, &mut rb) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(())) => {
                            let n = rb.filled().len();
                            if n == 0 {
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::UnexpectedEof,
                                    "hysteria2 pad len eof",
                                )));
                            }
                            *pos += n;
                            if *pos == 1 && *need == 1 {
                                *need = 1usize << (vb[0] >> 6);
                            }
                            if *pos == *need {
                                let (len, _) = decode_varint(&vb[..*need])?;
                                if len > 4096 {
                                    return Poll::Ready(Err(bad()));
                                }
                                let rem = len as usize;
                                this.resp_state = if rem > 0 {
                                    Hy2RespState::PadBody { rem }
                                } else {
                                    if this.resp_status != 0 {
                                        return Poll::Ready(Err(io::Error::new(
                                            io::ErrorKind::ConnectionRefused,
                                            "hysteria2 tcp rejected",
                                        )));
                                    }
                                    Hy2RespState::Ready
                                };
                            }
                        }
                    }
                }
                Hy2RespState::PadBody { rem } => {
                    let mut scratch = [0u8; 512];
                    let want = (*rem).min(scratch.len());
                    let mut rb = ReadBuf::new(&mut scratch[..want]);
                    match Pin::new(&mut this.recv).poll_read(cx, &mut rb) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(())) => {
                            let n = rb.filled().len();
                            if n == 0 {
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::UnexpectedEof,
                                    "hysteria2 pad body eof",
                                )));
                            }
                            *rem -= n;
                            if *rem == 0 {
                                if this.resp_status != 0 {
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::ConnectionRefused,
                                        "hysteria2 tcp rejected",
                                    )));
                                }
                                this.resp_state = Hy2RespState::Ready;
                            }
                        }
                    }
                }
            }
        }
    }
}

impl AsyncWrite for Hy2Stream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        AsyncWrite::poll_write(Pin::new(&mut self.send), cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        AsyncWrite::poll_flush(Pin::new(&mut self.send), cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        AsyncWrite::poll_shutdown(Pin::new(&mut self.send), cx)
    }
}

async fn open_tcp_on_session(session: Arc<Hy2Session>, d: &Endpoint) -> io::Result<Pipe> {
    let (mut send, recv) = session
        .conn
        .open_bi()
        .await
        .map_err(|e| io::Error::new(io::ErrorKind::BrokenPipe, e.to_string()))?;

    let addr = d.authority();
    let pad = random_ascii_padding(64, 256);
    let mut req = Vec::with_capacity(8 + addr.len() + pad.len());
    encode_varint(TCP_REQUEST_ID, &mut req)?;
    encode_varint(addr.len() as u64, &mut req)?;
    req.extend_from_slice(addr.as_bytes());
    encode_varint(pad.len() as u64, &mut req)?;
    req.extend_from_slice(&pad);
    send.write_all(&req)
        .await
        .map_err(|e| io::Error::new(io::ErrorKind::BrokenPipe, e.to_string()))?;

    Ok(Box::new(Hy2Stream::new(session, send, recv)))
}

pub async fn dial_tcp(c: &Config, node_idx: usize, n: &Value, d: &Endpoint) -> io::Result<Pipe> {
    let session = c.hy2.get(c, node_idx, n).await?;
    match open_tcp_on_session(session.clone(), d).await {
        Ok(pipe) => Ok(pipe),
        Err(e) if !session.is_alive() => {
            c.hy2.invalidate(node_idx, &session).await;
            let fresh = c.hy2.get(c, node_idx, n).await?;
            open_tcp_on_session(fresh, d).await.map_err(|_| e)
        }
        Err(e) => Err(e),
    }
}

// ---------------------------------------------------------------------------
// Hysteria2 UDP Relay (QUIC DATAGRAM)
// ---------------------------------------------------------------------------

pub fn encode_udp_datagram(
    session_id: u32,
    packet_id: u16,
    frag_id: u8,
    frag_count: u8,
    addr: &str,
    payload: &[u8],
) -> io::Result<Bytes> {
    let mut out = Vec::with_capacity(12 + addr.len() + payload.len());
    out.extend_from_slice(&session_id.to_be_bytes());
    out.extend_from_slice(&packet_id.to_be_bytes());
    out.push(frag_id);
    out.push(frag_count);
    encode_varint(addr.len() as u64, &mut out)?;
    out.extend_from_slice(addr.as_bytes());
    out.extend_from_slice(payload);
    Ok(Bytes::from(out))
}

pub fn decode_udp_datagram(data: &[u8]) -> io::Result<(u32, u16, u8, u8, &[u8])> {
    if data.len() < 9 {
        return Err(bad());
    }
    let session_id = u32::from_be_bytes([data[0], data[1], data[2], data[3]]);
    let packet_id = u16::from_be_bytes([data[4], data[5]]);
    let frag_id = data[6];
    let frag_count = data[7];
    let (addr_len, vlen) = decode_varint(&data[8..])?;
    let payload_start = 8 + vlen + (addr_len as usize);
    if payload_start > data.len() {
        return Err(bad());
    }
    Ok((
        session_id,
        packet_id,
        frag_id,
        frag_count,
        &data[payload_start..],
    ))
}

pub struct Hy2Udp {
    session: Arc<Hy2Session>,
    session_id: u32,
    packet_id: AtomicU16,
    addr: String,
    rx: AsyncMutex<mpsc::Receiver<Vec<u8>>>,
}

impl Drop for Hy2Udp {
    fn drop(&mut self) {
        self.session
            .udp_sessions
            .lock()
            .unwrap()
            .remove(&self.session_id);
    }
}

impl Hy2Udp {
    pub async fn send(&self, data: &[u8]) -> io::Result<()> {
        let max_dgram = self.session.conn.max_datagram_size().unwrap_or(1200);
        let hdr_len = 8 + varint_len(self.addr.len() as u64) + self.addr.len();
        if max_dgram <= hdr_len + 16 {
            return Err(bad());
        }
        let max_chunk = max_dgram - hdr_len;
        let pid = self.packet_id.fetch_add(1, Ordering::Relaxed);
        if data.len() <= max_chunk {
            let pkt = encode_udp_datagram(self.session_id, pid, 0, 1, &self.addr, data)?;
            self.session
                .conn
                .send_datagram(pkt)
                .map_err(|e| io::Error::new(io::ErrorKind::BrokenPipe, e.to_string()))?;
            return Ok(());
        }
        let chunks: Vec<&[u8]> = data.chunks(max_chunk).collect();
        if chunks.len() > 255 {
            return Err(bad());
        }
        let fcnt = chunks.len() as u8;
        for (i, chunk) in chunks.into_iter().enumerate() {
            let pkt = encode_udp_datagram(self.session_id, pid, i as u8, fcnt, &self.addr, chunk)?;
            self.session
                .conn
                .send_datagram(pkt)
                .map_err(|e| io::Error::new(io::ErrorKind::BrokenPipe, e.to_string()))?;
        }
        Ok(())
    }

    pub async fn recv(&self, buf: &mut [u8]) -> io::Result<usize> {
        let mut rx = self.rx.lock().await;
        let data = rx
            .recv()
            .await
            .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "hysteria2 udp closed"))?;
        if data.len() > buf.len() {
            return Err(bad());
        }
        buf[..data.len()].copy_from_slice(&data);
        Ok(data.len())
    }
}

pub async fn dial_udp(c: &Config, node_idx: usize, n: &Value, d: &Endpoint) -> io::Result<Hy2Udp> {
    let session = c.hy2.get(c, node_idx, n).await?;
    if !session.udp_enabled {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "hysteria2 server udp disabled",
        ));
    }
    let mut sid = session.next_udp_sid.fetch_add(1, Ordering::Relaxed);
    if sid == 0 {
        sid = session.next_udp_sid.fetch_add(1, Ordering::Relaxed);
    }
    let (tx, rx) = mpsc::channel(UDP_SESSION_QUEUE);
    session.udp_sessions.lock().unwrap().insert(sid, Arc::new(tx));
    Ok(Hy2Udp {
        session,
        session_id: sid,
        packet_id: AtomicU16::new(0),
        addr: d.authority(),
        rx: AsyncMutex::new(rx),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn send_budget_has_a_floor_and_tracks_long_paths() {
        let floor = if crate::LOW_MEMORY { 2 } else { 4 } << 20;
        let ceiling = if crate::LOW_MEMORY { 16 } else { 64 } << 20;
        assert_eq!(send_budget(Duration::ZERO, 0), floor);
        assert_eq!(send_budget(Duration::from_millis(40), 0), 10_000_000);
        assert_eq!(send_budget(Duration::from_millis(10), 500_000_000), 10_000_000);
        assert_eq!(send_budget(Duration::MAX, u64::MAX), ceiling);
    }

    #[test]
    fn single_sends_consume_distinct_salt_slices_across_blocks() {
        let mut stream = SaltStream::new().unwrap();
        let mut batch = SaltStream { key: stream.key, counter: 0, block: [0; 64], offset: 64 };
        let mut actual = [0; 136];
        for salt in actual.chunks_mut(8) {
            stream.fill(salt);
        }
        assert_eq!((stream.counter, stream.offset), (3, 8));
        let mut expected = [0; 136];
        batch.fill(&mut expected);
        assert_eq!(actual, expected);
    }

    #[test]
    fn varint_roundtrip() {
        for v in [0u64, 1, 63, 64, 0x401, 16383, 16384, 1_073_741_823, 1_073_741_824] {
            let mut buf = Vec::new();
            encode_varint(v, &mut buf).unwrap();
            let (got, n) = decode_varint(&buf).unwrap();
            assert_eq!(got, v);
            assert_eq!(n, buf.len());
            assert_eq!(n, varint_len(v));
        }
    }

    #[test]
    fn salamander_roundtrip() {
        let pass = b"secret-salamander-key";
        let plain = b"hello quic packet payload over salamander obfuscation";
        let mut wire = Vec::new();
        salamander_encode(pass, plain, &mut wire).unwrap();
        assert_eq!(wire.len(), plain.len() + 8);
        assert_ne!(&wire[8..], plain);
        let mut out = vec![0u8; 128];
        let n = salamander_decode(pass, &wire, &mut out).unwrap();
        assert_eq!(&out[..n], plain);
        // Too-short packet rejected
        assert!(salamander_decode(pass, &[1, 2, 3], &mut out).is_none());
    }

    #[test]
    fn fragment_pressure_preserves_fresh_packets_and_expires_reused_ids() {
        let mut map = Fragments::new();
        let start = Instant::now();
        for id in 0..32 {
            let now = start + Duration::from_millis(id as u64);
            assert!(assemble(&mut map, (1, id), 0, 2, b"a", now).is_none());
        }
        let now = start + FRAGMENT_TTL;
        assert!(assemble(&mut map, (1, 32), 0, 2, b"x", now).is_none());
        assert_eq!(map.len(), 32);
        assert!(!map.contains_key(&(1, 0)));
        assert!(assemble(&mut map, (1, 33), 0, 2, b"x", now).is_none());
        assert!(!map.contains_key(&(1, 1)));
        assert_eq!(assemble(&mut map, (1, 2), 1, 2, b"b", now).unwrap(), b"ab");
        let later = now + FRAGMENT_TTL;
        assert!(assemble(&mut map, (1, 32), 1, 2, b"y", later).is_none());
        assert!(assemble(&mut map, (1, 32), 1, 2, b"y", later).is_none());
        assert_eq!(assemble(&mut map, (1, 32), 0, 2, b"z", later).unwrap(), b"zy");
        assert!(assemble(&mut map, (1, 32), 1, 1, b"d", later).is_none());
    }

    #[test]
    fn dispatcher_cache_handles_collision_and_closed_receiver() {
        let sessions = UdpSessions::default();
        let mut cache = UdpSenders::default();
        let (a, rx) = mpsc::channel(1);
        let (b, mut other) = mpsc::channel(1);
        let collision = 1 + SENDER_SLOTS as u32;
        sessions.lock().unwrap().insert(1, Arc::new(a));
        sessions.lock().unwrap().insert(collision, Arc::new(b.clone()));
        assert!(cache.get(&sessions, 1).is_some());
        cache.get(&sessions, collision).unwrap().try_send(vec![17]).unwrap();
        assert_eq!(other.try_recv().unwrap(), [17]);
        assert!(cache.get(&sessions, 1).is_some());
        sessions.lock().unwrap().remove(&1);
        assert!(cache.get(&sessions, 1).is_none());
        drop(rx);
        sessions.lock().unwrap().insert(1, Arc::new(b));
        cache.get(&sessions, 1).unwrap().try_send(vec![1]).unwrap();
        assert_eq!(other.try_recv().unwrap(), [1]);
    }

    #[test]
    fn udp_datagram_codec_roundtrip() {
        let pkt = encode_udp_datagram(42, 7, 1, 2, "127.0.0.1:5353", b"dns-payload").unwrap();
        let (sid, pid, fid, fcnt, payload) = decode_udp_datagram(&pkt).unwrap();
        assert_eq!((sid, pid, fid, fcnt), (42, 7, 1, 2));
        assert_eq!(payload, b"dns-payload");
    }

    #[test]
    fn bandwidth_parser() {
        assert_eq!(parse_bandwidth_bps(&json!(100)), 12_500_000);
        assert_eq!(parse_bandwidth_bps(&json!("200 Mbps")), 25_000_000);
        assert_eq!(parse_bandwidth_bps(&json!("1 Gbps")), 125_000_000);
        assert_eq!(parse_bandwidth_bps(&json!("500 kbps")), 62_500);
        assert_eq!(parse_bandwidth_bps(&json!("")), 0);
        assert_eq!(parse_bandwidth_bps(&json!(null)), 0);
    }

    #[test]
    fn hops_always_leave_current_port_when_an_alternative_exists() {
        let ranges = [(1, 3), (2, 2), (65534, 65535)];
        for current in [1, 2, 3, 65534, 65535] {
            for seed in 0..64 {
                let port = pick_other_port(&ranges, seed, current).unwrap();
                assert_ne!(port, current);
                assert!(ranges.iter().any(|&(a,b)| (a..=b).contains(&port)));
            }
        }
        assert_eq!(pick_other_port(&[(443,443), (443,443)], 1, 443), None);
    }

    #[test]
    fn port_range_parser_and_picker() {
        let r = parse_port_ranges(&json!("443,20000-20002")).unwrap();
        assert_eq!(r, vec![(443, 443), (20000, 20002)]);
        assert_eq!(total_ports(&r), 4);
        assert_eq!(pick_port(&r, 0), Some(443));
        assert_eq!(pick_port(&r, 1), Some(20000));
        assert_eq!(pick_port(&r, 3), Some(20002));
        assert!(parse_port_ranges(&json!("30000-20000")).is_err());
        assert!(parse_port_ranges(&json!("0")).is_err());
        assert!(parse_port_ranges(&json!("bad")).is_err());
    }

    #[tokio::test]
    async fn software_gro_coalesces_same_stride_and_preserves_pending() {
        let sender = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let recv_raw = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let sender_addr = sender.local_addr().unwrap();
        let recv_addr = recv_raw.local_addr().unwrap();
        let wrapped = Hy2UdpSocket::new(recv_raw, false, None, sender_addr, Vec::new(), 30).unwrap();

        // Send 2 same-size packets (100B), then a larger packet (140B) which must go to pending,
        // and a shorter tail packet (30B) after it.
        sender.send_to(&[0xAA; 100], recv_addr).await.unwrap();
        sender.send_to(&[0xBB; 100], recv_addr).await.unwrap();
        sender.send_to(&[0xCC; 140], recv_addr).await.unwrap();
        sender.send_to(&[0xDD; 30], recv_addr).await.unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;

        let mut backing = vec![0u8; 4096];
        let mut meta = [RecvMeta::default()];
        let n1 = std::future::poll_fn(|cx| {
            let mut slices = [io::IoSliceMut::new(&mut backing)];
            wrapped.poll_recv(cx, &mut slices, &mut meta)
        })
        .await
        .unwrap();
        assert_eq!(n1, 1);
        assert_eq!(meta[0].stride, 100);
        assert_eq!(meta[0].len, 200);
        assert_eq!(&backing[..100], &vec![0xAA; 100][..]);
        assert_eq!(&backing[100..200], &vec![0xBB; 100][..]);

        // Second poll must drain pending (140B) AND coalesce the shorter tail (30B)!
        let n2 = std::future::poll_fn(|cx| {
            let mut slices = [io::IoSliceMut::new(&mut backing)];
            wrapped.poll_recv(cx, &mut slices, &mut meta)
        })
        .await
        .unwrap();
        assert_eq!(n2, 1);
        assert_eq!(meta[0].stride, 140);
        assert_eq!(meta[0].len, 170);
        assert_eq!(&backing[..140], &vec![0xCC; 140][..]);
        assert_eq!(&backing[140..170], &vec![0xDD; 30][..]);
    }
}
