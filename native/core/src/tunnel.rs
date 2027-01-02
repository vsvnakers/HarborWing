//! Protocol adapters: Shadowsocks (AEAD + 2022), zero-copy VMess AEAD, VLESS, Trojan, and SOCKS5 UDP.
use crate::{
    bad, protocol,
    route::{Config, Exit},
    upstream::{bind_interface, encode_socks5_addr, open_node_idx, socks5_handshake, Pipe},
    Endpoint,
};
use marmo_proto::{vless as vl, vmess as vm};
use ring::rand::{SecureRandom, SystemRandom};
use serde_json::Value;
use sha2::{Digest, Sha224};
use shadowsocks::{
    config::ServerType,
    context::Context,
    crypto::CipherKind,
    relay::{socks5::Address, udprelay::options::UdpSocketControlData},
    ProxyClientStream, ProxySocket, ServerConfig,
};
use socket2::{Domain, Protocol, Socket, Type};
use std::{
    io,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::atomic::{AtomicU64, Ordering},
    task::{Context as TaskContext, Poll},
    time::{SystemTime, UNIX_EPOCH},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader, ReadBuf},
    net::UdpSocket,
};

// Keep the first frame within the tested inbound read window. Subsequent
// frames can use a larger payload without changing VMess framing.
const FIRST_FRAME: usize = 4096;
const VMESS_TCP_CHUNK: usize = 15000;
const VMESS_WRITE_BATCH: usize = 65536;
// Enough for a 16 KiB record plus framing. Large reads bypass the staging
// buffer below, so idle and short-lived flows need not retain 80 KiB each.
const SS_PIPE_READ_BUF: usize = 20 * 1024;
// Small AEAD records still benefit from batching. A full AEAD-2022 record
// is already one large write, so don't copy it into a second staging buffer.
const SS_DIRECT_THRESHOLD: usize = 32 * 1024;
const SS_WRITE_BATCH: usize = 65532;

fn ss(n: &Value, d: &Endpoint) -> io::Result<(ServerConfig, Address)> {
    let method = n["cipher"].as_str().ok_or_else(bad)?;
    if !matches!(
        method,
        "aes-128-gcm"
            | "aes-256-gcm"
            | "chacha20-ietf-poly1305"
            | "2022-blake3-aes-128-gcm"
            | "2022-blake3-aes-256-gcm"
            | "2022-blake3-chacha20-poly1305"
    ) {
        return Err(bad());
    }
    let server = ServerConfig::new(
        (
            n["server"].as_str().ok_or_else(bad)?,
            n["port"].as_u64().ok_or_else(bad)? as u16,
        ),
        n["password"].as_str().ok_or_else(bad)?,
        method.parse::<CipherKind>().map_err(|_| bad())?,
    )
    .map_err(|_| bad())?;
    let address = match d.host.parse() {
        Ok(ip) => Address::SocketAddress(SocketAddr::new(ip, d.port)),
        Err(_) => Address::DomainNameAddress(d.host.clone(), d.port),
    };
    Ok((server, address))
}

fn random<const N: usize>() -> io::Result<[u8; N]> {
    let mut data = [0; N];
    SystemRandom::new().fill(&mut data).map_err(|_| bad())?;
    Ok(data)
}

fn trojan_hash(password: &str) -> [u8; 56] {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let digest = Sha224::digest(password.as_bytes());
    let mut out = [0u8; 56];
    for (i, &b) in digest.iter().enumerate() {
        out[i * 2] = HEX[(b >> 4) as usize];
        out[i * 2 + 1] = HEX[(b & 0x0f) as usize];
    }
    out
}

fn trojan_header(password: &str, cmd: u8, d: &Endpoint) -> io::Result<Vec<u8>> {
    let hash = trojan_hash(password);
    let mut out = Vec::with_capacity(64 + d.host.len());
    out.extend_from_slice(&hash);
    out.extend_from_slice(b"\r\n");
    out.push(cmd);
    encode_socks5_addr(d, &mut out)?;
    out.extend_from_slice(b"\r\n");
    Ok(out)
}

/// Zero-overhead direct VLESS stream: strips the 2-byte (+addon) response header once
/// on first read, then acts as a direct passthrough with zero duplex copies or background tasks.
struct VlessStream {
    inner: Pipe,
    hdr: [u8; 2],
    hdr_pos: usize,
    addon_rem: Option<usize>,
    ready: bool,
}

impl VlessStream {
    fn new(inner: Pipe) -> Self {
        Self {
            inner,
            hdr: [0; 2],
            hdr_pos: 0,
            addon_rem: None,
            ready: false,
        }
    }
}

impl AsyncRead for VlessStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        while !this.ready {
            if this.hdr_pos < 2 {
                let mut rb = ReadBuf::new(&mut this.hdr[this.hdr_pos..]);
                match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Ready(Ok(())) => {
                        let n = rb.filled().len();
                        if n == 0 {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "vless response eof",
                            )));
                        }
                        this.hdr_pos += n;
                    }
                }
                if this.hdr_pos == 2 {
                    let addons = vl::response_addons(&this.hdr).map_err(|_| bad())?;
                    if addons == 0 {
                        this.ready = true;
                        break;
                    }
                    this.addon_rem = Some(addons);
                }
            } else if let Some(rem) = this.addon_rem {
                let mut discard = [0u8; 255];
                let want = rem.min(discard.len());
                let mut rb = ReadBuf::new(&mut discard[..want]);
                match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Ready(Ok(())) => {
                        let n = rb.filled().len();
                        if n == 0 {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "vless addon eof",
                            )));
                        }
                        if n >= rem {
                            this.addon_rem = None;
                            this.ready = true;
                        } else {
                            this.addon_rem = Some(rem - n);
                        }
                    }
                }
            }
        }
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for VlessStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

fn md5_digest(parts: &[&[u8]]) -> [u8; 16] {
    const S: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
        5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
        4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
        6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    const K: [u32; 64] = [
        0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501,
        0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821,
        0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8,
        0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed, 0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a,
        0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70,
        0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665,
        0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
        0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391,
    ];
    let total: usize = parts.iter().map(|p| p.len()).sum();
    let mut msg = Vec::with_capacity(total + 72);
    for p in parts {
        msg.extend_from_slice(p);
    }
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&((total as u64) * 8).to_le_bytes());

    let (mut a0, mut b0, mut c0, mut d0) = (0x67452301u32, 0xefcdab89u32, 0x98badcfeu32, 0x10325476u32);
    for chunk in msg.chunks_exact(64) {
        let mut m = [0u32; 16];
        for (i, w) in chunk.chunks_exact(4).enumerate() {
            m[i] = u32::from_le_bytes([w[0], w[1], w[2], w[3]]);
        }
        let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
        for i in 0..64 {
            let (f, g) = match i {
                0..=15 => ((b & c) | ((!b) & d), i),
                16..=31 => ((d & b) | ((!d) & c), (5 * i + 1) % 16),
                32..=47 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | (!d)), (7 * i) % 16),
            };
            let tmp = d;
            d = c;
            c = b;
            let sum = a.wrapping_add(f).wrapping_add(K[i]).wrapping_add(m[g]);
            b = b.wrapping_add(sum.rotate_left(S[i]));
            a = tmp;
        }
        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        c0 = c0.wrapping_add(c);
        d0 = d0.wrapping_add(d);
    }
    let mut out = [0u8; 16];
    out[0..4].copy_from_slice(&a0.to_le_bytes());
    out[4..8].copy_from_slice(&b0.to_le_bytes());
    out[8..12].copy_from_slice(&c0.to_le_bytes());
    out[12..16].copy_from_slice(&d0.to_le_bytes());
    out
}

fn hmac_md5(key: &[u8], msg: &[u8]) -> [u8; 16] {
    let mut k_block = [0u8; 64];
    if key.len() > 64 {
        let h = md5_digest(&[key]);
        k_block[..16].copy_from_slice(&h);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= k_block[i];
        opad[i] ^= k_block[i];
    }
    let inner = md5_digest(&[&ipad, msg]);
    md5_digest(&[&opad, &inner])
}

fn fnv1a_32(data: &[u8]) -> u32 {
    let mut h = 0x811c9dc5u32;
    for &b in data {
        h ^= b as u32;
        h = h.wrapping_mul(0x01000193);
    }
    h
}

const AES_SBOX: [u8; 256] = [
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16,
];

fn aes128_expand_key(key: &[u8; 16]) -> [[u8; 16]; 11] {
    const RCON: [u8; 10] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36];
    let mut rk = [[0u8; 16]; 11];
    rk[0] = *key;
    for r in 1..=10 {
        let prev = rk[r - 1];
        let t = [
            AES_SBOX[prev[13] as usize] ^ RCON[r - 1],
            AES_SBOX[prev[14] as usize],
            AES_SBOX[prev[15] as usize],
            AES_SBOX[prev[12] as usize],
        ];
        for i in 0..4 {
            rk[r][i] = t[i] ^ prev[i];
        }
        for c in 1..4 {
            for i in 0..4 {
                let idx = c * 4 + i;
                rk[r][idx] = rk[r][idx - 4] ^ prev[idx];
            }
        }
    }
    rk
}

fn aes128_encrypt_block(rk: &[[u8; 16]; 11], input: &[u8; 16]) -> [u8; 16] {
    let xtime = |x: u8| -> u8 { (x << 1) ^ if (x & 0x80) != 0 { 0x1b } else { 0 } };
    let mut s = *input;
    for i in 0..16 {
        s[i] ^= rk[0][i];
    }
    for (r, round_key) in rk.iter().enumerate().skip(1) {
        for b in &mut s {
            *b = AES_SBOX[*b as usize];
        }
        // ShiftRows (column-major)
        let t1 = s[1]; s[1] = s[5]; s[5] = s[9]; s[9] = s[13]; s[13] = t1;
        let t2 = s[2]; let t6 = s[6]; s[2] = s[10]; s[6] = s[14]; s[10] = t2; s[14] = t6;
        let t15 = s[15]; s[15] = s[11]; s[11] = s[7]; s[7] = s[3]; s[3] = t15;
        if r < 10 {
            for c in 0..4 {
                let i = c * 4;
                let (a0, a1, a2, a3) = (s[i], s[i + 1], s[i + 2], s[i + 3]);
                let tmp = a0 ^ a1 ^ a2 ^ a3;
                s[i] ^= tmp ^ xtime(a0 ^ a1);
                s[i + 1] ^= tmp ^ xtime(a1 ^ a2);
                s[i + 2] ^= tmp ^ xtime(a2 ^ a3);
                s[i + 3] ^= tmp ^ xtime(a3 ^ a0);
            }
        }
        for i in 0..16 {
            s[i] ^= round_key[i];
        }
    }
    s
}

fn aes128_cfb_encrypt(key: &[u8; 16], iv: &[u8; 16], data: &[u8]) -> Vec<u8> {
    let rk = aes128_expand_key(key);
    let mut out = Vec::with_capacity(data.len());
    let mut state = *iv;
    for chunk in data.chunks(16) {
        let mask = aes128_encrypt_block(&rk, &state);
        let mut next = [0u8; 16];
        for (i, &b) in chunk.iter().enumerate() {
            let c = b ^ mask[i];
            out.push(c);
            next[i] = c;
        }
        state = next;
    }
    out
}

fn aes128_cfb_decrypt(key: &[u8; 16], iv: &[u8; 16], data: &[u8]) -> Vec<u8> {
    let rk = aes128_expand_key(key);
    let mut out = Vec::with_capacity(data.len());
    let mut state = *iv;
    for chunk in data.chunks(16) {
        let mask = aes128_encrypt_block(&rk, &state);
        let mut next = [0u8; 16];
        for (i, &c) in chunk.iter().enumerate() {
            out.push(c ^ mask[i]);
            next[i] = c;
        }
        state = next;
    }
    out
}

pub(crate) enum VmessMeta {
    Aead(vm::Request),
    Legacy {
        security: vm::Security,
        body_key: [u8; 16],
        body_iv: [u8; 16],
        option: u8,
        response_auth: u8,
    },
}

impl From<vm::Request> for VmessMeta {
    fn from(r: vm::Request) -> Self {
        Self::Aead(r)
    }
}

impl VmessMeta {
    fn security(&self) -> vm::Security {
        match self {
            Self::Aead(r) => r.security,
            Self::Legacy { security, .. } => *security,
        }
    }
    fn body_key(&self) -> &[u8; 16] {
        match self {
            Self::Aead(r) => &r.body_key,
            Self::Legacy { body_key, .. } => body_key,
        }
    }
    fn body_iv(&self) -> &[u8; 16] {
        match self {
            Self::Aead(r) => &r.body_iv,
            Self::Legacy { body_iv, .. } => body_iv,
        }
    }
    fn option(&self) -> u8 {
        match self {
            Self::Aead(r) => r.option,
            Self::Legacy { option, .. } => *option,
        }
    }
    fn response_progress(&self, slice: &[u8]) -> vm::ResponseProgress {
        match self {
            Self::Aead(r) => vm::response_progress(slice, r),
            Self::Legacy {
                body_key,
                body_iv,
                response_auth,
                ..
            } => {
                if slice.len() < 4 {
                    return vm::ResponseProgress::NeedMore { needed: 4 };
                }
                let rk = md5_digest(&[body_key]);
                let ri = md5_digest(&[body_iv]);
                let hdr = aes128_cfb_decrypt(&rk, &ri, &slice[..4]);
                if hdr[0] != *response_auth {
                    return vm::ResponseProgress::Invalid;
                }
                let needed = 4 + hdr[3] as usize;
                if slice.len() < needed {
                    return vm::ResponseProgress::NeedMore { needed };
                }
                vm::ResponseProgress::Complete { consumed: needed }
            }
        }
    }
    fn response_decoder(&self) -> vm::ChunkDecoder {
        match self {
            Self::Aead(r) => {
                let (key, iv) = vm::response_keys(&r.body_key, &r.body_iv);
                vm::ChunkDecoder::new(r.security, &key, &iv, r.option)
            }
            Self::Legacy {
                security,
                body_key,
                body_iv,
                option,
                ..
            } => {
                let key = md5_digest(&[body_key]);
                let iv = md5_digest(&[body_iv]);
                vm::ChunkDecoder::new(*security, &key, &iv, *option)
            }
        }
    }
}

fn vm_request_legacy(
    security: vm::Security,
    uuid: &vl::Uuid,
    host: &str,
    port: u16,
    cmd: u8,
) -> io::Result<(Vec<u8>, VmessMeta)> {
    let uid = uuid.as_bytes();
    let alt_id = md5_digest(&[uid, b"16167dc8-16b6-4e6d-b8bb-65dd68113a81"]);
    let cmd_key = md5_digest(&[uid, b"c48619fe-8f02-49e0-b9e9-edf763e17e21"]);
    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| bad())?
        .as_secs();
    let ts_be = timestamp.to_be_bytes();
    let auth_id = hmac_md5(&alt_id, &ts_be);
    let hdr_iv = md5_digest(&[&ts_be, &ts_be, &ts_be, &ts_be]);
    let body_iv: [u8; 16] = random()?;
    let body_key: [u8; 16] = random()?;
    let response_auth = random::<1>()?[0];
    let padding: [u8; 8] = random()?;
    let option: u8 = 0x05; // OptionChunkStream | OptionChunkMasking
    let sec_code: u8 = match security {
        vm::Security::Aes128Gcm => 3,
        vm::Security::ChaCha20Poly1305 => 4,
    };
    let mut plain = Vec::with_capacity(96);
    plain.push(1);
    plain.extend_from_slice(&body_iv);
    plain.extend_from_slice(&body_key);
    plain.push(response_auth);
    plain.push(option);
    plain.push(((padding.len() as u8) << 4) | sec_code);
    plain.push(0);
    plain.push(cmd);
    plain.extend_from_slice(&port.to_be_bytes());
    match host.parse::<IpAddr>() {
        Ok(IpAddr::V4(ip)) => {
            plain.push(1);
            plain.extend_from_slice(&ip.octets());
        }
        Ok(IpAddr::V6(ip)) => {
            plain.push(3);
            plain.extend_from_slice(&ip.octets());
        }
        Err(_) => {
            let b = host.as_bytes();
            if b.len() > 255 {
                return Err(bad());
            }
            plain.push(2);
            plain.push(b.len() as u8);
            plain.extend_from_slice(b);
        }
    }
    plain.extend_from_slice(&padding);
    plain.extend_from_slice(&fnv1a_32(&plain).to_be_bytes());
    let enc_hdr = aes128_cfb_encrypt(&cmd_key, &hdr_iv, &plain);
    let mut wire = Vec::with_capacity(16 + enc_hdr.len());
    wire.extend_from_slice(&auth_id);
    wire.extend_from_slice(&enc_hdr);
    Ok((
        wire,
        VmessMeta::Legacy {
            security,
            body_key,
            body_iv,
            option,
            response_auth,
        },
    ))
}

fn vm_request_any(
    n: &Value,
    uuid: &vl::Uuid,
    d: &Endpoint,
    cmd: u8,
) -> io::Result<(Vec<u8>, VmessMeta)> {
    let alter_id = n["alterId"].as_u64().unwrap_or(0);
    if alter_id > 0 {
        let security = match n["cipher"].as_str().unwrap_or("auto") {
            "auto" | "aes-128-gcm" => vm::Security::Aes128Gcm,
            "chacha20-poly1305" => vm::Security::ChaCha20Poly1305,
            _ => return Err(bad()),
        };
        return vm_request_legacy(security, uuid, &d.host, d.port, cmd);
    }
    let target = match d.host.parse() {
        Ok(ip) => marmo_net::Endpoint::from_ip(ip, d.port),
        Err(_) => marmo_net::Endpoint::from_domain(&d.host, d.port).map_err(|_| bad())?,
    };
    let (head, req) = vm_request(n, uuid, &target, cmd)?;
    Ok((head, VmessMeta::Aead(req)))
}

fn vm_request(
    n: &Value,
    uuid: &vl::Uuid,
    target: &marmo_net::Endpoint,
    cmd: u8,
) -> io::Result<(Vec<u8>, vm::Request)> {
    let security = match n["cipher"].as_str().unwrap_or("auto") {
        "auto" | "aes-128-gcm" => vm::Security::Aes128Gcm,
        "chacha20-poly1305" => vm::Security::ChaCha20Poly1305,
        _ => return Err(bad()),
    };
    let key = vm::CmdKey::derive(uuid);
    let secrets = vm::RequestSecrets {
        body_iv: random()?,
        body_key: random()?,
        response_auth: random::<1>()?[0],
        auth_rand: random()?,
        connection_nonce: random()?,
    };
    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| bad())?
        .as_secs();
    let padding = random::<8>()?;
    let spec = vm::RequestSpec {
        target,
        command: cmd,
        security,
        timestamp,
        padding: &padding,
        secrets: &secrets,
    };
    let mut bytes = vec![0; vm::REQUEST_HEADER_MAX];
    let len = vm::encode_request(&key, &spec, &mut bytes).map_err(|_| bad())?;
    bytes.truncate(len);
    let vm::RequestProgress::Complete(req) = vm::request_progress(&bytes, &key, timestamp) else {
        return Err(bad());
    };
    Ok((bytes, req))
}

/// Direct zero-duplex VMess AEAD stream implementing AsyncRead + AsyncWrite.
/// Eliminates duplex buffers, BiLock contention, and background tasks while coalescing
/// multiple 4 KiB VMess chunks into a single underlying write / WebSocket frame.
struct VmessStream {
    inner: Pipe,
    req: VmessMeta,
    encoder: vm::ChunkEncoder,
    decoder: Option<vm::ChunkDecoder>,
    write_buf: Vec<u8>,
    write_pos: usize,
    chunk_tmp: Vec<u8>,
    first_frame: bool,
    eof_sent: bool,
    raw_buf: Vec<u8>,
    raw_pos: usize,
    plain_buf: Vec<u8>,
    plain_pos: usize,
    read_eof: bool,
    invalid_frame: bool,
}

impl VmessStream {
    fn new(
        inner: Pipe,
        req: impl Into<VmessMeta>,
        encoder: vm::ChunkEncoder,
        initial_header: Vec<u8>,
    ) -> Self {
        Self {
            inner,
            req: req.into(),
            encoder,
            decoder: None,
            write_buf: initial_header,
            write_pos: 0,
            chunk_tmp: Vec::with_capacity(VMESS_TCP_CHUNK + 128),
            first_frame: true,
            eof_sent: false,
            raw_buf: Vec::with_capacity(64 * 1024),
            raw_pos: 0,
            plain_buf: Vec::new(),
            plain_pos: 0,
            read_eof: false,
            invalid_frame: false,
        }
    }

    fn poll_flush_write(&mut self, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        while self.write_pos < self.write_buf.len() {
            match Pin::new(&mut self.inner).poll_write(cx, &self.write_buf[self.write_pos..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "vmess write zero",
                    )));
                }
                Poll::Ready(Ok(n)) => {
                    self.write_pos += n;
                }
            }
        }
        if !self.write_buf.is_empty() {
            self.write_buf.clear();
            self.write_pos = 0;
        }
        Poll::Ready(Ok(()))
    }

    fn compact_raw(&mut self) {
        if self.raw_pos > 0 {
            if self.raw_pos >= self.raw_buf.len() {
                self.raw_buf.clear();
                self.raw_pos = 0;
            } else if self.raw_pos >= 32768 && self.raw_buf.capacity() - self.raw_buf.len() < 16384 {
                self.raw_buf.drain(..self.raw_pos);
                self.raw_pos = 0;
            }
        }
    }
}

impl AsyncRead for VmessStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.invalid_frame { return Poll::Ready(Err(bad())); }
        let start = buf.filled().len();
        if start == buf.capacity() {
            return Poll::Ready(Ok(()));
        }
        loop {
            if this.write_pos < this.write_buf.len() {
                if let Poll::Ready(Err(e)) = this.poll_flush_write(cx) {
                    return Poll::Ready(Err(e));
                }
            }
            if this.plain_pos < this.plain_buf.len() {
                let rem = &this.plain_buf[this.plain_pos..];
                let n = rem.len().min(buf.remaining());
                buf.put_slice(&rem[..n]);
                this.plain_pos += n;
                if this.plain_pos >= this.plain_buf.len() {
                    this.plain_buf.clear();
                    this.plain_pos = 0;
                }
                // Coalesce already buffered records, never wait for another TCP read.
                if buf.remaining() < 16384 || this.raw_pos == this.raw_buf.len() {
                    return Poll::Ready(Ok(()));
                }
                continue;
            }
            if this.read_eof {
                return Poll::Ready(Ok(()));
            }

            let slice = &this.raw_buf[this.raw_pos..];
            if this.decoder.is_none() {
                match this.req.response_progress(slice) {
                    vm::ResponseProgress::Complete { consumed } => {
                        this.raw_pos += consumed;
                        this.decoder = Some(this.req.response_decoder());
                        this.compact_raw();
                        continue;
                    }
                    vm::ResponseProgress::NeedMore { .. } => {}
                    vm::ResponseProgress::Invalid => return Poll::Ready(Err(bad())),
                }
            } else if let Some(dec) = this.decoder.as_mut() {
                let progress = match dec.progress(slice) {
                    Ok(p) => p,
                    Err(_) if buf.filled().len() != start => {
                        this.read_eof = true;
                        this.invalid_frame = true;
                        return Poll::Ready(Ok(()));
                    }
                    Err(_) => return Poll::Ready(Err(bad())),
                };
                match progress {
                    vm::ChunkProgress::Complete { consumed, data } => {
                        this.raw_pos += consumed;
                        this.compact_raw();
                        if data.is_empty() {
                            this.read_eof = true;
                            return Poll::Ready(Ok(()));
                        }
                        this.plain_buf = data;
                        this.plain_pos = 0;
                        continue;
                    }
                    vm::ChunkProgress::NeedMore { .. } => {}
                }
            }

            this.compact_raw();
            if buf.filled().len() != start { return Poll::Ready(Ok(())); }
            // Read into spare capacity and commit only bytes initialized by poll_read.
            this.raw_buf.reserve(16384);
            let mut rb = ReadBuf::uninit(this.raw_buf.spare_capacity_mut());
            match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {
                    let n = rb.filled().len();
                    if n == 0 {
                        this.read_eof = true;
                        return Poll::Ready(Ok(()));
                    }
                    // SAFETY: ReadBuf guarantees its filled prefix is initialized.
                    unsafe {
                        this.raw_buf.set_len(this.raw_buf.len() + n);
                    }
                }
            }
        }
    }
}

impl AsyncWrite for VmessStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        match this.poll_flush_write(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let take = buf.len().min(VMESS_WRITE_BATCH);
        this.write_buf.clear();
        this.write_pos = 0;
        this.write_buf.reserve(take + 256);
        let mut remaining = &buf[..take];
        while !remaining.is_empty() {
            let limit = if this.first_frame {
                FIRST_FRAME
            } else {
                VMESS_TCP_CHUNK
            };
            let (piece, rest) = remaining.split_at(remaining.len().min(limit));
            this.first_frame = false;
            remaining = rest;
            this.encoder
                .encode(piece, &mut this.chunk_tmp)
                .map_err(|_| bad())?;
            this.write_buf.extend_from_slice(&this.chunk_tmp);
        }
        match this.poll_flush_write(cx) {
            Poll::Pending | Poll::Ready(Ok(())) => Poll::Ready(Ok(take)),
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match this.poll_flush_write(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match this.poll_flush_write(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        if !this.eof_sent {
            this.encoder
                .encode(&[], &mut this.chunk_tmp)
                .map_err(|_| bad())?;
            this.write_buf.extend_from_slice(&this.chunk_tmp);
            this.write_pos = 0;
            this.eof_sent = true;
            match this.poll_flush_write(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {}
            }
        }
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

/// Buffered transport underneath `ProxyClientStream` so Shadowsocks AEAD and
/// AEAD-2022 avoid per-record `read(18)` / `read(len)` syscalls and coalesce
/// multiple encrypted chunks into a single underlying write syscall.
struct SsPipe {
    inner: Pipe,
    read_buf: Vec<u8>,
    read_pos: usize,
    read_len: usize,
    write_buf: Vec<u8>,
    write_pos: usize,
}

impl SsPipe {
    fn new(inner: Pipe) -> Self {
        Self {
            inner,
            read_buf: Vec::new(),
            read_pos: 0,
            read_len: 0,
            write_buf: Vec::new(),
            write_pos: 0,
        }
    }

    fn has_buffered_read(&self) -> bool {
        self.read_pos < self.read_len
    }

    fn has_pending_write(&self) -> bool {
        self.write_pos < self.write_buf.len()
    }

    fn poll_flush_write(&mut self, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        while self.write_pos < self.write_buf.len() {
            match Pin::new(&mut self.inner).poll_write(cx, &self.write_buf[self.write_pos..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "ss write zero",
                    )));
                }
                Poll::Ready(Ok(n)) => {
                    self.write_pos += n;
                }
            }
        }
        if !self.write_buf.is_empty() {
            self.write_buf.clear();
            self.write_pos = 0;
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncRead for SsPipe {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let this = self.get_mut();
        if this.read_pos < this.read_len {
            let avail = &this.read_buf[this.read_pos..this.read_len];
            let n = avail.len().min(buf.remaining());
            buf.put_slice(&avail[..n]);
            this.read_pos += n;
            if this.read_pos >= this.read_len {
                this.read_pos = 0;
                this.read_len = 0;
            }
            return Poll::Ready(Ok(()));
        }
        if buf.remaining() >= SS_DIRECT_THRESHOLD {
            return Pin::new(&mut this.inner).poll_read(cx, buf);
        }
        if this.read_buf.is_empty() {
            this.read_buf.resize(if crate::LOW_MEMORY { 8192 } else { SS_PIPE_READ_BUF }, 0);
        }
        let mut rb = ReadBuf::new(&mut this.read_buf);
        match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {
                let filled = rb.filled().len();
                if filled == 0 {
                    return Poll::Ready(Ok(()));
                }
                let n = filled.min(buf.remaining());
                buf.put_slice(&this.read_buf[..n]);
                if n < filled {
                    this.read_pos = n;
                    this.read_len = filled;
                }
                Poll::Ready(Ok(()))
            }
        }
    }
}

impl AsyncWrite for SsPipe {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.len() >= SS_DIRECT_THRESHOLD && !self.has_pending_write() {
            // The record belongs to the cipher writer only for this poll.
            // Accept it atomically and retain just the unsent suffix on backpressure.
            let sent = match Pin::new(&mut self.inner).poll_write(cx, buf) {
                Poll::Ready(Ok(0)) => return Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
                Poll::Ready(Ok(n)) => n,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => 0,
            };
            self.write_buf.extend_from_slice(&buf[sent..]);
            return Poll::Ready(Ok(buf.len()));
        }
        self.write_buf.extend_from_slice(buf);
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        match self.poll_flush_write(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        match self.poll_flush_write(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Leave space for the destination address within the first AEAD record while
/// coalescing reads and writes across buffered AEAD / AEAD-2022 chunks.
struct SsStream {
    inner: ProxyClientStream<SsPipe>,
    first_write: bool,
    pending_read_err: Option<io::Error>,
}

impl SsStream {
    fn new(pipe: Pipe, cfg: &ServerConfig, addr: Address) -> Self {
        Self {
            inner: ProxyClientStream::from_stream(
                Context::new_shared(ServerType::Local),
                SsPipe::new(pipe),
                cfg,
                addr,
            ),
            first_write: true,
            pending_read_err: None,
        }
    }
}

impl AsyncRead for SsStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if let Some(err) = self.pending_read_err.take() {
            return Poll::Ready(Err(err));
        }
        if self.inner.get_ref().has_pending_write() {
            if let Poll::Ready(Err(e)) = self.inner.get_mut().poll_flush_write(cx) {
                return Poll::Ready(Err(e));
            }
        }
        let start = buf.filled().len();
        loop {
            let before = buf.filled().len();
            match Pin::new(&mut self.inner).poll_read(cx, buf) {
                Poll::Pending => {
                    return if buf.filled().len() > start {
                        Poll::Ready(Ok(()))
                    } else {
                        Poll::Pending
                    };
                }
                Poll::Ready(Err(e)) => {
                    if buf.filled().len() > start {
                        self.pending_read_err = Some(e);
                        return Poll::Ready(Ok(()));
                    }
                    return Poll::Ready(Err(e));
                }
                Poll::Ready(Ok(())) => {
                    let added = buf.filled().len() - before;
                    if added == 0
                        || buf.remaining() < 16384
                        || !self.inner.get_ref().has_buffered_read()
                    {
                        return Poll::Ready(Ok(()));
                    }
                }
            }
        }
    }
}

impl AsyncWrite for SsStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.inner.get_ref().has_pending_write() {
            match self.inner.get_mut().poll_flush_write(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {}
            }
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let take = buf.len().min(SS_WRITE_BATCH);
        let mut written = 0;
        while written < take {
            let slice = if self.first_write && take - written > 16000 {
                &buf[written..written + 16000]
            } else {
                &buf[written..take]
            };
            match Pin::new(&mut self.inner).poll_write(cx, slice) {
                Poll::Ready(Ok(n)) => {
                    self.first_write = false;
                    if n == 0 {
                        break;
                    }
                    written += n;
                }
                Poll::Ready(Err(e)) => {
                    return if written > 0 {
                        Poll::Ready(Ok(written))
                    } else {
                        Poll::Ready(Err(e))
                    };
                }
                Poll::Pending => {
                    return if written > 0 {
                        Poll::Ready(Ok(written))
                    } else {
                        Poll::Pending
                    };
                }
            }
        }
        match self.inner.get_mut().poll_flush_write(cx) {
            Poll::Pending | Poll::Ready(Ok(())) => Poll::Ready(Ok(written)),
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
        }
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

pub async fn connect(mut pipe: Pipe, n: &Value, d: &Endpoint) -> io::Result<Pipe> {
    match n["type"].as_str() {
        Some("ss") => {
            let (cfg, addr) = ss(n, d)?;
            Ok(Box::new(SsStream::new(pipe, &cfg, addr)))
        }
        Some("trojan") => {
            let pass = n["password"].as_str().ok_or_else(bad)?;
            let head = trojan_header(pass, 1, d)?;
            pipe.write_all(&head).await?;
            pipe.flush().await?;
            Ok(pipe)
        }
        Some("vless") => {
            let dest = match d.host.parse() {
                Ok(ip) => marmo_net::Endpoint::from_ip(ip, d.port),
                Err(_) => marmo_net::Endpoint::from_domain(&d.host, d.port).map_err(|_| bad())?,
            };
            let uuid = vl::Uuid::parse(n["uuid"].as_str().ok_or_else(bad)?).map_err(|_| bad())?;
            let mut head = [0; vl::REQUEST_HEADER_MAX];
            let len = vl::encode_request(&uuid, &dest, 1, &mut head).map_err(|_| bad())?;
            pipe.write_all(&head[..len]).await?;
            Ok(Box::new(VlessStream::new(pipe)))
        }
        Some("vmess") => {
            let uuid = vl::Uuid::parse(n["uuid"].as_str().ok_or_else(bad)?).map_err(|_| bad())?;
            let (head, req) = vm_request_any(n, &uuid, d, 1)?;
            let encoder = vm::ChunkEncoder::new(
                req.security(),
                req.body_key(),
                req.body_iv(),
                req.option(),
                random()?,
            );
            // Queue the request header before accepting any payload writes.
            Ok(Box::new(VmessStream::new(pipe, req, encoder, head)))
        }
        _ => Err(bad()),
    }
}

pub(crate) struct VmessUdpTx {
    batch_ws: bool,
    writer: tokio::io::WriteHalf<Pipe>,
    encoder: vm::ChunkEncoder,
    pending_head: Option<Vec<u8>>,
    chunk_tmp: Vec<u8>,
    out: Vec<u8>,
}

pub(crate) struct VmessUdpRx {
    reader: BufReader<tokio::io::ReadHalf<Pipe>>,
    req: VmessMeta,
    decoder: Option<vm::ChunkDecoder>,
    buf: Vec<u8>,
}

pub(crate) struct VmessUdpState {
    tx: tokio::sync::Mutex<VmessUdpTx>,
    rx: tokio::sync::Mutex<VmessUdpRx>,
}

pub enum Datagram {
    Direct(UdpSocket),
    Shadowsocks {
        socket: Box<ProxySocket<shadowsocks::net::UdpSocket>>,
        addr: Address,
        session_id: u64,
        packet_id: AtomicU64,
    },
    VmessUdp(Box<VmessUdpState>),
    Stream(
        tokio::sync::Mutex<tokio::io::WriteHalf<Pipe>>,
        tokio::sync::Mutex<BufReader<tokio::io::ReadHalf<Pipe>>>,
        usize,
    ),
    Trojan(
        tokio::sync::Mutex<tokio::io::WriteHalf<Pipe>>,
        tokio::sync::Mutex<BufReader<tokio::io::ReadHalf<Pipe>>>,
        Vec<u8>,
    ),
    Socks5 {
        _control: tokio::sync::Mutex<Pipe>,
        socket: UdpSocket,
        prefix: Vec<u8>,
    },
    Hysteria2(crate::hysteria2::Hy2Udp),
}

pub(crate) async fn bind_udp_for(addr: SocketAddr, if_index: u32) -> io::Result<UdpSocket> {
    if if_index == 0 || addr.ip().is_loopback() {
        let socket = UdpSocket::bind(if addr.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        })
        .await?;
        socket.connect(addr).await?;
        return Ok(socket);
    }
    let sock = Socket::new(Domain::for_address(addr), Type::DGRAM, Some(Protocol::UDP))?;
    bind_interface(&sock, if_index, addr.is_ipv4())?;
    sock.set_nonblocking(true)?;
    let local = if addr.is_ipv4() { SocketAddr::from(([0; 4], 0)) } else { SocketAddr::from(([0u16; 8], 0)) };
    sock.bind(&local.into())?;
    let socket = UdpSocket::from_std(sock.into())?;
    socket.connect(addr).await?;
    Ok(socket)
}

async fn extend_buf(
    r: &mut (impl AsyncRead + Unpin),
    buf: &mut Vec<u8>,
    len: usize,
) -> io::Result<()> {
    let start = buf.len();
    if len <= start || len > vm::CHUNK_WIRE_MAX {
        return Err(bad());
    }
    buf.resize(len, 0);
    r.read_exact(&mut buf[start..]).await?;
    Ok(())
}

// Select once per flow, before sending any datagram. Existing NAT mappings
// never migrate between exits, even when another node becomes healthier.
pub async fn udp(
    c: &Config,
    d: &Endpoint,
    exit: Exit,
) -> io::Result<(Datagram, Exit, crate::upstream::DialPlan)> {
    let mut plan = crate::upstream::DialPlan::new();
    plan.remaining = std::time::Duration::from_millis(5900);
    if exit == Exit::Direct {
        return Ok((udp_on(c, d, exit).await?, exit, plan));
    }
    let (socket, idx) = plan
        .next(c, d, exit, true, |idx| udp_on(c, d, Exit::Node(idx)))
        .await?;
    Ok((socket, Exit::Node(idx), plan))
}

async fn udp_on(c: &Config, d: &Endpoint, exit: Exit) -> io::Result<Datagram> {
    let if_index = c.outbound_if.load(Ordering::Relaxed);
    match exit {
        Exit::Direct => {
            let addr = crate::dialer::first(&d.host, d.port, c.port, if_index).await?;
            let socket = bind_udp_for(addr, if_index).await?;
            Ok(Datagram::Direct(socket))
        }
        Exit::Node(i) => {
            let n = &c.nodes[i];
            if n["udp"] == false {
                return Err(bad());
            }
            match n["type"].as_str() {
                Some("ss") => {
                    let (cfg, addr) = ss(n, d)?;
                    let opts = shadowsocks::net::ConnectOpts::default();
                    #[cfg(target_os = "macos")]
                    let opts = {
                        let mut opts = opts;
                        let host = n["server"].as_str().ok_or_else(bad)?;
                        if if_index != 0 && host != "localhost"
                            && !host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
                        {
                            opts.bind_interface = Some(
                                std::env::var("HARBORWING_OUTBOUND_NAME").map_err(|_| bad())?,
                            );
                        }
                        opts
                    };
                    let socket = ProxySocket::connect_with_opts(
                        Context::new_shared(ServerType::Local), &cfg, &opts,
                    ).await.map_err(|_| bad())?;
                    let mut sid = u64::from_be_bytes(random::<8>()?);
                    if sid == 0 {
                        sid = 1;
                    }
                    Ok(Datagram::Shadowsocks {
                        socket: Box::new(socket),
                        addr,
                        session_id: sid,
                        packet_id: AtomicU64::new(0),
                    })
                }
                Some("vmess") => {
                    let pipe = open_node_idx(c, Some(i), n).await?;
                    let uuid =
                        vl::Uuid::parse(n["uuid"].as_str().ok_or_else(bad)?).map_err(|_| bad())?;
                    let (head, req) = vm_request_any(n, &uuid, d, vm::COMMAND_UDP)?;
                    let encoder = vm::ChunkEncoder::new(
                        req.security(),
                        req.body_key(),
                        req.body_iv(),
                        req.option(),
                        random()?,
                    );
                    let (r, w) = tokio::io::split(pipe);
                    Ok(Datagram::VmessUdp(Box::new(VmessUdpState {
                        tx: tokio::sync::Mutex::new(VmessUdpTx {
                            batch_ws: n["network"] == "ws",
                            writer: w,
                            encoder,
                            pending_head: Some(head),
                            chunk_tmp: Vec::with_capacity(2048),
                            out: Vec::with_capacity(2048),
                        }),
                        rx: tokio::sync::Mutex::new(VmessUdpRx {
                            reader: BufReader::with_capacity(8192, r),
                            req,
                            decoder: None,
                            buf: Vec::with_capacity(2048),
                        }),
                    })))
                }
                Some("vless") => {
                    let mut pipe = open_node_idx(c, Some(i), n).await?;
                    let dest = match d.host.parse() {
                        Ok(ip) => marmo_net::Endpoint::from_ip(ip, d.port),
                        Err(_) => {
                            marmo_net::Endpoint::from_domain(&d.host, d.port).map_err(|_| bad())?
                        }
                    };
                    let uuid =
                        vl::Uuid::parse(n["uuid"].as_str().ok_or_else(bad)?).map_err(|_| bad())?;
                    let mut head = [0; vl::REQUEST_HEADER_MAX];
                    let len = vl::encode_request(&uuid, &dest, 2, &mut head).map_err(|_| bad())?;
                    pipe.write_all(&head[..len]).await?;
                    pipe.flush().await?;
                    let vless_pipe: Pipe = Box::new(VlessStream::new(pipe));
                    let (r, w) = tokio::io::split(vless_pipe);
                    Ok(Datagram::Stream(
                        w.into(),
                        BufReader::with_capacity(8192, r).into(),
                        65507,
                    ))
                }
                Some("trojan") => {
                    let pass = n["password"].as_str().ok_or_else(bad)?;
                    let mut pipe = open_node_idx(c, Some(i), n).await?;
                    let head = trojan_header(pass, 3, d)?;
                    pipe.write_all(&head).await?;
                    pipe.flush().await?;
                    let mut addr_bytes = Vec::with_capacity(32);
                    encode_socks5_addr(d, &mut addr_bytes)?;
                    let (r, w) = tokio::io::split(pipe);
                    Ok(Datagram::Trojan(
                        w.into(),
                        BufReader::new(r).into(),
                        addr_bytes,
                    ))
                }
                Some("socks5") => {
                    let pipe = open_node_idx(c, Some(i), n).await?;
                    let mut s = BufReader::new(pipe);
                    let user = n["username"].as_str().unwrap_or("");
                    let pass = n["password"].as_str().unwrap_or("");
                    socks5_handshake(&mut s, user, pass).await?;
                    s.write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
                    s.flush().await?;
                    let mut head = [0u8; 3];
                    s.read_exact(&mut head).await?;
                    if head != [5, 0, 0] {
                        return Err(bad());
                    }
                    let bnd_host = protocol::address(&mut s).await?;
                    let bnd_port = s.read_u16().await?;
                    if bnd_port == 0 {
                        return Err(bad());
                    }
                    let relay_addr = match bnd_host.parse::<IpAddr>() {
                        Ok(ip) if !ip.is_unspecified() => SocketAddr::new(ip, bnd_port),
                        _ => {
                            let server = n["server"].as_str().ok_or_else(bad)?;
                            crate::dialer::first(server, bnd_port, c.port, if_index).await?
                        }
                    };
                    let socket = bind_udp_for(relay_addr, if_index).await?;
                    let mut prefix = vec![0, 0, 0];
                    encode_socks5_addr(d, &mut prefix)?;
                    Ok(Datagram::Socks5 {
                        _control: tokio::sync::Mutex::new(s.into_inner()),
                        socket,
                        prefix,
                    })
                }
                Some("hysteria2") => {
                    Ok(Datagram::Hysteria2(
                        crate::hysteria2::dial_udp(c, i, n, d).await?,
                    ))
                }
                _ => Err(bad()),
            }
        }
        _ => Err(bad()),
    }
}

impl Datagram {
    pub async fn send(&self, data: &[u8]) -> io::Result<()> {
        self.send_queued(data, None).await.map(|_| ())
    }

    pub(crate) async fn send_queued(
        &self,
        data: &[u8],
        queued: Option<&mut tokio::sync::mpsc::Receiver<Vec<u8>>>,
    ) -> io::Result<usize> {
        let mut bytes = data.len();
        match self {
            Self::Direct(s) => {
                s.send(data).await?;
            }
            Self::Shadowsocks {
                socket,
                addr,
                session_id,
                packet_id,
            } => {
                let mut ctrl = UdpSocketControlData::default();
                ctrl.client_session_id = *session_id;
                ctrl.packet_id = packet_id.fetch_add(1, Ordering::Relaxed);
                socket
                    .send_with_ctrl(addr, &ctrl, data)
                    .await
                    .map_err(|_| bad())?;
            }
            Self::VmessUdp(state) => {
                if data.is_empty() || data.len() > vm::CHUNK_PLAINTEXT_MAX {
                    return Err(bad());
                }
                let mut tx = state.tx.lock().await;
                let VmessUdpTx {
                    batch_ws,
                    writer,
                    encoder,
                    pending_head,
                    chunk_tmp,
                    out,
                } = &mut *tx;
                if let Some(head) = pending_head.take() {
                    encoder.encode(data, chunk_tmp).map_err(|_| bad())?;
                    out.clear();
                    out.reserve(head.len() + chunk_tmp.len());
                    out.extend_from_slice(&head);
                    out.extend_from_slice(chunk_tmp);
                } else {
                    encoder.encode(data, out).map_err(|_| bad())?;
                    // Keep one VMess record per datagram. Only combine records
                    // already queued, never wait for a batch or delay the opener.
                    if let (true, Some(rx)) = (*batch_ws, queued) {
                        for _ in 1..8 {
                            if out.len() >= 16 * 1024 {
                                break;
                            }
                            let Ok(next) = rx.try_recv() else { break };
                            if next.is_empty() || next.len() > vm::CHUNK_PLAINTEXT_MAX {
                                writer.write_all(out).await?;
                                writer.flush().await?;
                                return Err(bad());
                            }
                            encoder.encode(&next, chunk_tmp).map_err(|_| bad())?;
                            out.extend_from_slice(chunk_tmp);
                            bytes += next.len();
                        }
                    }
                }
                writer.write_all(out).await?;
                writer.flush().await?;
            }
            Self::Stream(w, _, max) => {
                if data.is_empty() || data.len() > *max {
                    return Err(bad());
                }
                let mut frame = Vec::with_capacity(2 + data.len());
                frame.extend_from_slice(&(data.len() as u16).to_be_bytes());
                frame.extend_from_slice(data);
                let mut w = w.lock().await;
                w.write_all(&frame).await?;
                w.flush().await?;
            }
            Self::Trojan(w, _, addr_bytes) => {
                if data.is_empty() || data.len() > 65507 {
                    return Err(bad());
                }
                let mut frame = Vec::with_capacity(addr_bytes.len() + 4 + data.len());
                frame.extend_from_slice(addr_bytes);
                frame.extend_from_slice(&(data.len() as u16).to_be_bytes());
                frame.extend_from_slice(b"\r\n");
                frame.extend_from_slice(data);
                let mut w = w.lock().await;
                w.write_all(&frame).await?;
                w.flush().await?;
            }
            Self::Socks5 { socket, prefix, .. } => {
                if prefix.len() + data.len() > 65507 {
                    return Err(bad());
                }
                let mut pkt = Vec::with_capacity(prefix.len() + data.len());
                pkt.extend_from_slice(prefix);
                pkt.extend_from_slice(data);
                socket.send(&pkt).await?;
            }
            Self::Hysteria2(u) => {
                u.send(data).await?;
            }
        }
        Ok(bytes)
    }

    pub async fn recv(&self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Direct(s) => s.recv(buf).await,
            Self::Shadowsocks { socket, .. } => {
                socket.recv(buf).await.map(|v| v.0).map_err(|_| bad())
            }
            Self::VmessUdp(state) => {
                let mut rx = state.rx.lock().await;
                let VmessUdpRx {
                    reader,
                    req,
                    decoder,
                    buf: raw,
                } = &mut *rx;
                if decoder.is_none() {
                    let consumed = loop {
                        match req.response_progress(raw) {
                            vm::ResponseProgress::Complete { consumed } => break consumed,
                            vm::ResponseProgress::NeedMore { needed } => {
                                extend_buf(reader, raw, needed).await?;
                            }
                            _ => return Err(bad()),
                        }
                    };
                    *decoder = Some(req.response_decoder());
                    raw.drain(..consumed);
                }
                let dec = decoder.as_mut().unwrap();
                loop {
                    match dec.progress(raw).map_err(|_| bad())? {
                        vm::ChunkProgress::NeedMore { needed } => {
                            extend_buf(reader, raw, needed).await?;
                        }
                        vm::ChunkProgress::Complete { consumed, data } => {
                            raw.drain(..consumed);
                            if data.is_empty() {
                                return Err(io::Error::new(
                                    io::ErrorKind::UnexpectedEof,
                                    "vmess udp eof",
                                ));
                            }
                            if data.len() > buf.len() {
                                return Err(bad());
                            }
                            buf[..data.len()].copy_from_slice(&data);
                            return Ok(data.len());
                        }
                    }
                }
            }
            Self::Stream(_, r, _) => {
                let mut r = r.lock().await;
                let len = r.read_u16().await? as usize;
                if len > buf.len() {
                    return Err(bad());
                }
                r.read_exact(&mut buf[..len]).await?;
                Ok(len)
            }
            Self::Trojan(_, r, _) => {
                let mut r = r.lock().await;
                let _host = protocol::address(&mut *r).await?;
                let _port = r.read_u16().await?;
                let len = r.read_u16().await? as usize;
                let mut crlf = [0u8; 2];
                r.read_exact(&mut crlf).await?;
                if &crlf != b"\r\n" || len > buf.len() {
                    return Err(bad());
                }
                r.read_exact(&mut buf[..len]).await?;
                Ok(len)
            }
            Self::Socks5 { socket, .. } => {
                // Both callers provide a full datagram buffer. Strip the SOCKS
                // prefix in place rather than allocating another 64 KiB per receive.
                if buf.len() < 65535 { return Err(bad()); }
                let n = socket.recv(buf).await?;
                if n < 10 || !buf.starts_with(&[0, 0, 0]) {
                    return Err(bad());
                }
                let mut cursor = &buf[3..n];
                let _host = protocol::address(&mut cursor).await?;
                let _port = cursor.read_u16().await?;
                let payload_len = cursor.len();
                buf.copy_within(n - payload_len..n, 0);
                Ok(payload_len)
            }
            Self::Hysteria2(u) => u.recv(buf).await,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn ss_large_record_retains_only_unwritten_bytes() {
        for initially_full in [false, true] {
            let (mut io, mut peer) = tokio::io::duplex(113);
            if initially_full {
                io.write_all(&[7; 113]).await.unwrap();
            }
            let mut pipe = SsPipe::new(Box::new(io));
            let data: Vec<u8> = (0..65536).map(|i| (i % 251) as u8).collect();
            pipe.write_all(&data).await.unwrap();
            let sent = if initially_full { 0 } else { 113 };
            assert_eq!(pipe.write_buf, data[sent..]);
            if initially_full {
                peer.read_exact(&mut [0; 113]).await.unwrap();
            }
            let mut echo = Vec::new();
            let (written, read) = tokio::join!(pipe.shutdown(), peer.read_to_end(&mut echo));
            written.unwrap();
            assert_eq!(read.unwrap(), data.len());
            assert_eq!(echo, data);
            assert!(!pipe.has_pending_write());
        }
    }

    #[tokio::test]
    async fn vmess_partial_io_preserves_boundaries_and_payload() {
        // Keep the transport smaller than the handshake to force repeated Pending writes.
        for cipher in ["aes-128-gcm", "chacha20-poly1305"] {
            let (local, mut server) = tokio::io::duplex(257);
            let target = marmo_net::Endpoint::from_ip("127.0.0.1".parse().unwrap(), 443);
            let uuid = vl::Uuid::parse("00000000-0000-4000-8000-000000000001").unwrap();
            let (head, req) =
                vm_request(&serde_json::json!({"cipher":cipher}), &uuid, &target, 1).unwrap();
            let head_len = head.len();
            let mut response = [0; 128];
            let len = vm::encode_response(&req, &mut response).unwrap();
            let mut decoder =
                vm::ChunkDecoder::new(req.security, &req.body_key, &req.body_iv, req.option);
            let encoder = vm::ChunkEncoder::new(
                req.security,
                &req.body_key,
                &req.body_iv,
                req.option,
                random().unwrap(),
            );
            let (key, iv) = vm::response_keys(&req.body_key, &req.body_iv);
            let mut reply =
                vm::ChunkEncoder::new(req.security, &key, &iv, req.option, random().unwrap());
            let stream = VmessStream::new(Box::new(local), req, encoder, head);
            let (mut r, mut w) = tokio::io::split(stream);
            let data = (0..65537).map(|n| (n % 251) as u8).collect::<Vec<_>>();
            let send = async {
                w.write_all(&data).await.unwrap();
                w.shutdown().await.unwrap();
            };
            let receive = async {
                let mut bytes = vec![];
                r.read_to_end(&mut bytes).await.unwrap();
                assert_eq!(bytes, data);
            };
            let serve = async {
                server.read_exact(&mut vec![0; head_len]).await.unwrap();
                server.write_all(&response[..len]).await.unwrap();
                let (mut buf, mut out, mut lengths) = (vec![], vec![], vec![]);
                loop {
                    match decoder.progress(&buf).unwrap() {
                        vm::ChunkProgress::NeedMore { needed } => {
                            extend_buf(&mut server, &mut buf, needed).await.unwrap()
                        }
                        vm::ChunkProgress::Complete { data, .. } => {
                            lengths.push(data.len());
                            reply.encode(&data, &mut out).unwrap();
                            server.write_all(&out).await.unwrap();
                            if data.is_empty() {
                                break;
                            }
                            buf.clear();
                        }
                    }
                }
                assert_eq!(lengths[0], FIRST_FRAME);
                assert!(lengths.contains(&VMESS_TCP_CHUNK));
                assert_eq!(lengths.iter().sum::<usize>(), data.len());
            };
            tokio::time::timeout(std::time::Duration::from_secs(5), async {
                tokio::join!(serve, send, receive);
            })
            .await
            .unwrap();
        }
    }

    #[test]
    fn trojan_sha224_vector() {
        let hash = trojan_hash("password");
        assert_eq!(
            std::str::from_utf8(&hash).unwrap(),
            "d63dc919e201d7bc4c825630d2cf25fdc93d4b2f0d46706d29038d01"
        );
    }

    #[tokio::test]
    async fn vless_stream_strips_response_header_and_addons() {
        let (client_io, mut server_io) = tokio::io::duplex(4096);
        server_io
            .write_all(&[0, 3, 0xaa, 0xbb, 0xcc])
            .await
            .unwrap();
        server_io.write_all(b"payload-ok").await.unwrap();
        drop(server_io);
        let mut s = VlessStream::new(Box::new(client_io));
        let mut out = Vec::new();
        s.read_to_end(&mut out).await.unwrap();
        assert_eq!(out, b"payload-ok");
    }

    #[tokio::test]
    async fn ss_stream_coalesces_aead_and_2022_round_trip() {
        use shadowsocks::relay::tcprelay::proxy_stream::ProxyServerStream;
        let cases = [
            ("aes-256-gcm", "test-secret-password".to_string()),
            (
                "2022-blake3-aes-128-gcm",
                base64::Engine::encode(&base64::engine::general_purpose::STANDARD, [0x42u8; 16]),
            ),
        ];
        for (method, password) in cases {
            let (local, server_io) = tokio::io::duplex(257);
            let cfg = ServerConfig::new(
                ("127.0.0.1", 8388),
                password,
                method.parse::<CipherKind>().unwrap(),
            )
            .unwrap();
            let addr = Address::SocketAddress("127.0.0.1:443".parse().unwrap());
            let client = SsStream::new(Box::new(local), &cfg, addr.clone());
            let (mut cr, mut cw) = tokio::io::split(client);
            let payload: Vec<u8> = (0..(131072 + 123)).map(|i| (i % 251) as u8).collect();
            let send_buf = payload.clone();
            let send = async move {
                // Force a 65536-byte write (> 65535 SS-2022 limit) plus remainder.
                cw.write_all(&send_buf[..65536]).await.unwrap();
                cw.write_all(&send_buf[65536..]).await.unwrap();
                cw.shutdown().await.unwrap();
            };
            let recv = async {
                let mut got = Vec::with_capacity(payload.len());
                cr.read_to_end(&mut got).await.unwrap();
                assert_eq!(got, payload);
            };
            let serve = async {
                let mut srv = ProxyServerStream::from_stream(
                    Context::new_shared(ServerType::Server),
                    server_io,
                    cfg.method(),
                    cfg.key(),
                );
                let target = srv.handshake().await.unwrap();
                assert_eq!(target, addr);
                let mut buf = vec![0u8; 16384];
                loop {
                    let n = srv.read(&mut buf).await.unwrap();
                    if n == 0 {
                        srv.shutdown().await.unwrap();
                        break;
                    }
                    srv.write_all(&buf[..n]).await.unwrap();
                }
            };
            tokio::time::timeout(std::time::Duration::from_secs(10), async {
                tokio::join!(serve, send, recv);
            })
            .await
            .unwrap();
        }
    }

    #[tokio::test]
    async fn vmess_udp_coalesces_header_and_round_trips_independent_server() {
        let uuid = vl::Uuid::parse("00000000-0000-4000-8000-000000000002").unwrap();
        let key = vm::CmdKey::derive(&uuid);
        let target = marmo_net::Endpoint::from_ip("127.0.0.1".parse().unwrap(), 5353);
        for session_idx in 0..100u32 {
            let (local, mut server) = tokio::io::duplex(257);
            let (head, req) =
                vm_request(&serde_json::json!({"cipher": "aes-128-gcm"}), &uuid, &target, vm::COMMAND_UDP)
                    .unwrap();
            let encoder = vm::ChunkEncoder::new(
                req.security,
                &req.body_key,
                &req.body_iv,
                req.option,
                random().unwrap(),
            );
            let (r, w) = tokio::io::split(Box::new(local) as Pipe);
            let dgram = Datagram::VmessUdp(Box::new(VmessUdpState {
                tx: tokio::sync::Mutex::new(VmessUdpTx {
                    batch_ws: true,
                    writer: w,
                    encoder,
                    pending_head: Some(head),
                    chunk_tmp: Vec::with_capacity(2048),
                    out: Vec::with_capacity(2048),
                }),
                rx: tokio::sync::Mutex::new(VmessUdpRx {
                    reader: BufReader::with_capacity(8192, r),
                    req: req.into(),
                    decoder: None,
                    buf: Vec::with_capacity(2048),
                }),
            }));
            let packets = [
                format!("pkt-first-{session_idx}-{}", "a".repeat(900)).into_bytes(),
                format!("pkt-second-{session_idx}-{}", "b".repeat(400)).into_bytes(),
                format!("pkt-third-{session_idx}").into_bytes(),
            ];
            let serve = async {
                let mut raw = Vec::new();
                let mut tmp = [0u8; 64];
                let now = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_secs();
                let parsed = loop {
                    let n = server.read(&mut tmp).await.unwrap();
                    assert!(n > 0);
                    raw.extend_from_slice(&tmp[..n]);
                    match vm::request_progress(&raw, &key, now) {
                        vm::RequestProgress::Complete(r) => break r,
                        vm::RequestProgress::NeedMore => continue,
                        other => panic!("unexpected vmess udp request state: {other:?}"),
                    }
                };
                assert_eq!(parsed.command, vm::COMMAND_UDP);
                // Re-read how many bytes the request header consumed by finding the
                // exact prefix that completes `request_progress`.
                let head_len = (1..=raw.len())
                    .find(|&i| matches!(vm::request_progress(&raw[..i], &key, now), vm::RequestProgress::Complete(_)))
                    .unwrap();
                // Coalesced write guarantees chunk bytes arrive right alongside the header.
                let mut tail = raw.split_off(head_len);
                let mut dec = vm::ChunkDecoder::new(
                    parsed.security,
                    &parsed.body_key,
                    &parsed.body_iv,
                    parsed.option,
                );
                let (rk, riv) = vm::response_keys(&parsed.body_key, &parsed.body_iv);
                let mut enc = vm::ChunkEncoder::new(
                    parsed.security,
                    &rk,
                    &riv,
                    parsed.option,
                    random().unwrap(),
                );
                let mut resp = [0u8; 128];
                let rlen = vm::encode_response(&parsed, &mut resp).unwrap();
                let mut sent_header = false;
                let mut out = Vec::new();
                for _ in 0..packets.len() {
                    let data = loop {
                        match dec.progress(&tail).unwrap() {
                            vm::ChunkProgress::NeedMore { needed } => {
                                extend_buf(&mut server, &mut tail, needed).await.unwrap();
                            }
                            vm::ChunkProgress::Complete { consumed, data } => {
                                tail.drain(..consumed);
                                break data;
                            }
                        }
                    };
                    enc.encode(&data, &mut out).unwrap();
                    if !sent_header {
                        // Send response header + first chunk together, split across small writes.
                        let mut combined = Vec::with_capacity(rlen + out.len());
                        combined.extend_from_slice(&resp[..rlen]);
                        combined.extend_from_slice(&out);
                        for part in combined.chunks(17) {
                            server.write_all(part).await.unwrap();
                        }
                        sent_header = true;
                    } else {
                        server.write_all(&out).await.unwrap();
                    }
                }
            };
            let client_task = async {
                let mut buf = vec![0u8; 4096];
                let (tx, mut rx) = tokio::sync::mpsc::channel(1);
                tx.try_send(packets[2].clone()).unwrap();
                for (idx, pkt) in packets.iter().enumerate() {
                    if idx < 2 {
                        let sent = dgram.send_queued(pkt, Some(&mut rx)).await.unwrap();
                        let expected = if idx == 0 { pkt.len() } else { pkt.len() + packets[2].len() };
                        assert_eq!(sent, expected);
                        assert_eq!(rx.len(), 1 - idx);
                    }
                    let n = dgram.recv(&mut buf).await.unwrap();
                    assert_eq!(&buf[..n], pkt.as_slice());
                }
            };
            tokio::time::timeout(std::time::Duration::from_secs(5), async {
                tokio::join!(serve, client_task);
            })
            .await
            .unwrap();
        }
    }

    #[test]
    fn vmess_legacy_crypto_vectors_and_response() {
        // RFC 1321 MD5 test vectors
        assert_eq!(
            md5_digest(&[b""]),
            [0xd4,0x1d,0x8c,0xd9,0x8f,0x00,0xb2,0x04,0xe9,0x80,0x09,0x98,0xec,0xf8,0x42,0x7e]
        );
        assert_eq!(
            md5_digest(&[b"abc"]),
            [0x90,0x01,0x50,0x98,0x3c,0xd2,0x4f,0xb0,0xd6,0x96,0x3f,0x7d,0x28,0xe1,0x7f,0x72]
        );
        // FIPS 197 Appendix B AES-128 block test vector
        let key = [0x2b,0x7e,0x15,0x16,0x28,0xae,0xd2,0xa6,0xab,0xf7,0x15,0x88,0x09,0xcf,0x4f,0x3c];
        let pt = [0x32,0x43,0xf6,0xa8,0x88,0x5a,0x30,0x8d,0x31,0x31,0x98,0xa2,0xe0,0x37,0x07,0x34];
        let ct = [0x39,0x25,0x84,0x1d,0x02,0xdc,0x09,0xfb,0xdc,0x11,0x85,0x97,0x19,0x6a,0x0b,0x32];
        assert_eq!(aes128_encrypt_block(&aes128_expand_key(&key), &pt), ct);
        // Legacy request + response header roundtrip
        let uuid = vl::Uuid::parse("00000000-0000-4000-8000-000000000001").unwrap();
        let target = Endpoint::new("example.org", 443).unwrap();
        let (wire, meta) = vm_request_any(
            &serde_json::json!({"cipher": "auto", "alterId": 1}),
            &uuid,
            &target,
            1,
        )
        .unwrap();
        assert!(wire.len() > 16 + 42);
        let VmessMeta::Legacy { body_key, body_iv, response_auth, .. } = &meta else {
            panic!("expected legacy meta");
        };
        let rk = md5_digest(&[body_key]);
        let ri = md5_digest(&[body_iv]);
        let enc_resp = aes128_cfb_encrypt(&rk, &ri, &[*response_auth, 0, 0, 0]);
        assert!(matches!(
            meta.response_progress(&enc_resp),
            vm::ResponseProgress::Complete { consumed: 4 }
        ));
    }
}
