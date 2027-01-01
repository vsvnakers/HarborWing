//! Pure-Rust VLESS Reality (TLS 1.3 + X25519 SessionID AEAD + HMAC-SHA512 cert auth)
//! and XTLS-Vision (`xtls-rprx-vision`) padding + direct-copy record layer.
use crate::{bad, upstream::Pipe};
use base64::{
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD},
    Engine,
};
use ring::{
    aead::{self, Aad, LessSafeKey, Nonce, UnboundKey},
    digest,
    hkdf::{self, KeyType, Prk, Salt},
    hmac,
    rand::{SecureRandom, SystemRandom},
    signature::{self, UnparsedPublicKey},
};
use serde_json::Value;
use std::{
    io,
    pin::Pin,
    task::{Context, Poll},
    time::{SystemTime, UNIX_EPOCH},
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519Secret};

const TLS_RECORD_HDR: usize = 5;
const TLS_MAX_PLAINTEXT: usize = 16384;
const TLS_MAX_CIPHERTEXT: usize = TLS_MAX_PLAINTEXT + 256;

const CT_CHANGE_CIPHER_SPEC: u8 = 0x14;
const CT_ALERT: u8 = 0x15;
const CT_HANDSHAKE: u8 = 0x16;
const CT_APPLICATION_DATA: u8 = 0x17;

const HS_CLIENT_HELLO: u8 = 0x01;
const HS_SERVER_HELLO: u8 = 0x02;
const HS_NEW_SESSION_TICKET: u8 = 0x04;
const HS_ENCRYPTED_EXTENSIONS: u8 = 0x08;
const HS_CERTIFICATE: u8 = 0x0b;
const HS_CERTIFICATE_VERIFY: u8 = 0x0f;
const HS_FINISHED: u8 = 0x14;
const HS_KEY_UPDATE: u8 = 0x18;

const HELLO_RETRY_RANDOM: [u8; 32] = [
    0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
    0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
];

const CMD_PADDING_CONTINUE: u8 = 0x00;
const CMD_PADDING_END: u8 = 0x01;
const CMD_PADDING_DIRECT: u8 = 0x02;
const VISION_MAX_CHUNK: usize = 8192;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClientFingerprint {
    Chrome,
    Firefox,
    Safari,
    Edge,
    Randomized,
}

impl ClientFingerprint {
    pub fn from_str(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "firefox" => Self::Firefox,
            "safari" | "ios" => Self::Safari,
            "edge" => Self::Edge,
            "random" | "randomized" => Self::Randomized,
            _ => Self::Chrome,
        }
    }
}

#[derive(Clone, Debug)]
pub struct RealityOptions {
    pub public_key: [u8; 32],
    pub short_id: [u8; 8],
    pub server_name: String,
    pub alpn: Vec<Vec<u8>>,
    pub fingerprint: ClientFingerprint,
}

impl RealityOptions {
    pub fn from_node(n: &Value, default_sni: &str, alpn: Option<&[Vec<u8>]>) -> io::Result<Option<Self>> {
        let Some(opts) = n.get("reality-opts").and_then(|v| v.as_object()) else {
            return Ok(None);
        };
        let pbk_str = opts
            .get("public-key")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .ok_or_else(bad)?;
        let public_key = decode_public_key(pbk_str)?;
        let short_id = match opts.get("short-id").and_then(|v| v.as_str()) {
            Some(s) if !s.is_empty() => decode_short_id(s)?,
            _ => [0u8; 8],
        };
        let server_name = n["servername"]
            .as_str()
            .or(n["sni"].as_str())
            .filter(|s| !s.is_empty())
            .unwrap_or(default_sni)
            .to_string();
        if server_name.is_empty() {
            return Err(bad());
        }
        let fingerprint = n["client-fingerprint"]
            .as_str()
            .map(ClientFingerprint::from_str)
            .unwrap_or(ClientFingerprint::Chrome);
        Ok(Some(Self {
            public_key,
            short_id,
            server_name,
            alpn: alpn.map(|a| a.to_vec()).unwrap_or_default(),
            fingerprint,
        }))
    }
}

pub fn decode_public_key(s: &str) -> io::Result<[u8; 32]> {
    let trimmed = s.trim();
    let bytes = URL_SAFE_NO_PAD
        .decode(trimmed)
        .or_else(|_| URL_SAFE.decode(trimmed))
        .or_else(|_| STANDARD_NO_PAD.decode(trimmed))
        .or_else(|_| STANDARD.decode(trimmed))
        .map_err(|_| bad())?;
    if bytes.len() != 32 {
        return Err(bad());
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

pub fn decode_short_id(s: &str) -> io::Result<[u8; 8]> {
    let trimmed = s.trim();
    if trimmed.len() > 16 || !trimmed.len().is_multiple_of(2) {
        return Err(bad());
    }
    let mut out = [0u8; 8];
    for (i, pair) in trimmed.as_bytes().chunks_exact(2).enumerate() {
        let hi = hex_nibble(pair[0]).ok_or_else(bad)?;
        let lo = hex_nibble(pair[1]).ok_or_else(bad)?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn rand_bytes<const N: usize>() -> io::Result<[u8; N]> {
    let mut buf = [0u8; N];
    SystemRandom::new().fill(&mut buf).map_err(|_| bad())?;
    Ok(buf)
}

fn rand_u16() -> u16 {
    let b = rand_bytes::<2>().unwrap_or([0x5a, 0x3c]);
    u16::from_be_bytes(b)
}

struct LenKeyType(usize);
impl KeyType for LenKeyType {
    fn len(&self) -> usize {
        self.0
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Suite {
    Aes128GcmSha256,
    Aes256GcmSha384,
    ChaCha20Poly1305Sha256,
}

impl Suite {
    fn from_id(id: u16) -> io::Result<Self> {
        match id {
            0x1301 => Ok(Self::Aes128GcmSha256),
            0x1302 => Ok(Self::Aes256GcmSha384),
            0x1303 => Ok(Self::ChaCha20Poly1305Sha256),
            _ => Err(bad()),
        }
    }

    fn aead_alg(self) -> &'static aead::Algorithm {
        match self {
            Self::Aes128GcmSha256 => &aead::AES_128_GCM,
            Self::Aes256GcmSha384 => &aead::AES_256_GCM,
            Self::ChaCha20Poly1305Sha256 => &aead::CHACHA20_POLY1305,
        }
    }

    fn hkdf_alg(self) -> hkdf::Algorithm {
        match self {
            Self::Aes256GcmSha384 => hkdf::HKDF_SHA384,
            _ => hkdf::HKDF_SHA256,
        }
    }

    fn hmac_alg(self) -> hmac::Algorithm {
        match self {
            Self::Aes256GcmSha384 => hmac::HMAC_SHA384,
            _ => hmac::HMAC_SHA256,
        }
    }

    fn digest_alg(self) -> &'static digest::Algorithm {
        match self {
            Self::Aes256GcmSha384 => &digest::SHA384,
            _ => &digest::SHA256,
        }
    }

    fn hash_len(self) -> usize {
        match self {
            Self::Aes256GcmSha384 => 48,
            _ => 32,
        }
    }

    fn key_len(self) -> usize {
        match self {
            Self::Aes128GcmSha256 => 16,
            Self::Aes256GcmSha384 | Self::ChaCha20Poly1305Sha256 => 32,
        }
    }
}

fn hkdf_expand_label(
    suite: Suite,
    secret: &[u8],
    label: &[u8],
    context: &[u8],
    out_len: usize,
) -> io::Result<Vec<u8>> {
    let prk = Prk::new_less_safe(suite.hkdf_alg(), secret);
    let full_label_len = 6 + label.len();
    let mut info = Vec::with_capacity(2 + 1 + full_label_len + 1 + context.len());
    info.extend_from_slice(&(out_len as u16).to_be_bytes());
    info.push(full_label_len as u8);
    info.extend_from_slice(b"tls13 ");
    info.extend_from_slice(label);
    info.push(context.len() as u8);
    info.extend_from_slice(context);
    let info_slices = [info.as_slice()];
    let okm = prk
        .expand(&info_slices, LenKeyType(out_len))
        .map_err(|_| bad())?;
    let mut out = vec![0u8; out_len];
    okm.fill(&mut out).map_err(|_| bad())?;
    Ok(out)
}

fn hkdf_extract(suite: Suite, salt: &[u8], ikm: &[u8]) -> Vec<u8> {
    let prk = Salt::new(suite.hkdf_alg(), salt).extract(ikm);
    // Extract raw PRK bytes via HMAC(salt, ikm) which equals RFC 5869 HKDF-Extract.
    let _ = prk;
    let key = hmac::Key::new(suite.hmac_alg(), salt);
    hmac::sign(&key, ikm).as_ref().to_vec()
}

fn derive_secret(suite: Suite, secret: &[u8], label: &[u8], transcript_hash: &[u8]) -> io::Result<Vec<u8>> {
    hkdf_expand_label(suite, secret, label, transcript_hash, suite.hash_len())
}

fn derive_reality_auth_key(random_salt_20: &[u8], shared_secret: &[u8; 32]) -> io::Result<[u8; 32]> {
    let prk = Salt::new(hkdf::HKDF_SHA256, random_salt_20).extract(shared_secret);
    let okm = prk
        .expand(&[b"REALITY"], LenKeyType(32))
        .map_err(|_| bad())?;
    let mut key = [0u8; 32];
    okm.fill(&mut key).map_err(|_| bad())?;
    Ok(key)
}

struct TrafficCipher {
    key: LessSafeKey,
    iv: [u8; 12],
    seq: u64,
}

impl TrafficCipher {
    fn from_traffic_secret(suite: Suite, traffic_secret: &[u8]) -> io::Result<Self> {
        let key_bytes = hkdf_expand_label(suite, traffic_secret, b"key", b"", suite.key_len())?;
        let iv_bytes = hkdf_expand_label(suite, traffic_secret, b"iv", b"", 12)?;
        let unbound = UnboundKey::new(suite.aead_alg(), &key_bytes).map_err(|_| bad())?;
        let mut iv = [0u8; 12];
        iv.copy_from_slice(&iv_bytes);
        Ok(Self {
            key: LessSafeKey::new(unbound),
            iv,
            seq: 0,
        })
    }

    fn next_nonce(&mut self) -> io::Result<Nonce> {
        if self.seq == u64::MAX {
            return Err(bad());
        }
        let mut nonce = self.iv;
        let seq_be = self.seq.to_be_bytes();
        for i in 0..8 {
            nonce[4 + i] ^= seq_be[i];
        }
        self.seq += 1;
        Ok(Nonce::assume_unique_for_key(nonce))
    }

    fn encrypt_record(&mut self, content_type: u8, plaintext: &[u8], out: &mut Vec<u8>) -> io::Result<()> {
        let inner_len = plaintext.len() + 1;
        let ct_len = inner_len + 16;
        if ct_len > 65535 {
            return Err(bad());
        }
        let hdr = [
            CT_APPLICATION_DATA,
            0x03,
            0x03,
            (ct_len >> 8) as u8,
            ct_len as u8,
        ];
        out.extend_from_slice(&hdr);
        let start = out.len();
        out.extend_from_slice(plaintext);
        out.push(content_type);
        let nonce = self.next_nonce()?;
        let tag = self
            .key
            .seal_in_place_separate_tag(nonce, Aad::from(&hdr), &mut out[start..])
            .map_err(|_| bad())?;
        out.extend_from_slice(tag.as_ref());
        Ok(())
    }

    fn decrypt_record(&mut self, hdr: &[u8; 5], body: &mut [u8]) -> io::Result<(u8, usize)> {
        if body.len() < 17 {
            return Err(bad());
        }
        let nonce = self.next_nonce()?;
        let plain = self
            .key
            .open_in_place(nonce, Aad::from(hdr), body)
            .map_err(|_| bad())?;
        let mut end = plain.len();
        while end > 0 && plain[end - 1] == 0 {
            end -= 1;
        }
        if end == 0 {
            return Err(bad());
        }
        let inner_ct = plain[end - 1];
        Ok((inner_ct, end - 1))
    }
}

const GREASE_TABLE: [u16; 16] = [
    0x0a0a, 0x1a1a, 0x2a2a, 0x3a3a, 0x4a4a, 0x5a5a, 0x6a6a, 0x7a7a,
    0x8a8a, 0x9a9a, 0xaaaa, 0xbaba, 0xcaca, 0xdada, 0xeaea, 0xfafa,
];

fn pick_grease<const N: usize>() -> [u16; N] {
    let mut pool = GREASE_TABLE;
    let r = rand_bytes::<16>().unwrap_or([3; 16]);
    for i in (1..pool.len()).rev() {
        let j = (r[i] as usize) % (i + 1);
        pool.swap(i, j);
    }
    let mut out = [0x0a0a; N];
    out.copy_from_slice(&pool[..N]);
    out
}

fn push_ext(list: &mut Vec<(u16, Vec<u8>)>, etype: u16, payload: Vec<u8>) {
    list.push((etype, payload));
}

fn ext_sni(server_name: &str) -> Option<(u16, Vec<u8>)> {
    if server_name.parse::<std::net::IpAddr>().is_ok() {
        return None;
    }
    let sni = server_name.as_bytes();
    let entry_len = 1 + 2 + sni.len();
    let mut d = Vec::with_capacity(2 + entry_len);
    d.extend_from_slice(&(entry_len as u16).to_be_bytes());
    d.push(0x00);
    d.extend_from_slice(&(sni.len() as u16).to_be_bytes());
    d.extend_from_slice(sni);
    Some((0x0000, d))
}

fn ext_alpn(alpn: &[Vec<u8>]) -> io::Result<Option<(u16, Vec<u8>)>> {
    if alpn.is_empty() {
        return Ok(None);
    }
    let mut items = Vec::new();
    for p in alpn {
        if p.is_empty() || p.len() > 255 {
            return Err(bad());
        }
        items.push(p.len() as u8);
        items.extend_from_slice(p);
    }
    let mut d = Vec::with_capacity(2 + items.len());
    d.extend_from_slice(&(items.len() as u16).to_be_bytes());
    d.extend_from_slice(&items);
    Ok(Some((0x0010, d)))
}

fn build_client_hello(
    opts: &RealityOptions,
    client_pub: &[u8; 32],
    random: &[u8; 32],
    auth_key: &[u8; 32],
    timestamp: u32,
) -> io::Result<Vec<u8>> {
    let profile = match opts.fingerprint {
        ClientFingerprint::Randomized => match (rand_u16() % 3) as u8 {
            0 => ClientFingerprint::Chrome,
            1 => ClientFingerprint::Firefox,
            _ => ClientFingerprint::Safari,
        },
        other => other,
    };
    let shuffle_chrome = opts.fingerprint == ClientFingerprint::Randomized
        && matches!(profile, ClientFingerprint::Chrome | ClientFingerprint::Edge);

    let g = pick_grease::<5>();
    let ciphers: Vec<u16> = match profile {
        ClientFingerprint::Chrome | ClientFingerprint::Edge => vec![
            g[0], 0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013,
            0xc014, 0x009c, 0x009d, 0x002f, 0x0035,
        ],
        ClientFingerprint::Firefox => vec![
            0x1301, 0x1303, 0x1302, 0xc02b, 0xc02f, 0xcca9, 0xcca8, 0xc02c, 0xc030, 0xc00a, 0xc009,
            0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035,
        ],
        ClientFingerprint::Safari | ClientFingerprint::Randomized => vec![
            g[0], 0x1301, 0x1302, 0x1303, 0xc02c, 0xc02b, 0xcca9, 0xc030, 0xc02f, 0xcca8, 0xc00a,
            0xc009, 0xc014, 0xc013, 0x009d, 0x009c, 0x0035, 0x002f,
        ],
    };

    let mut body = Vec::with_capacity(560);
    // Legacy version TLS 1.2
    body.extend_from_slice(&[0x03, 0x03]);
    // Random (32B)
    body.extend_from_slice(random);
    // Legacy session ID (32B zero placeholder for AAD)
    body.push(32);
    let sid_body_offset = body.len();
    body.extend_from_slice(&[0u8; 32]);
    // Cipher suites
    body.extend_from_slice(&((ciphers.len() * 2) as u16).to_be_bytes());
    for cs in &ciphers {
        body.extend_from_slice(&cs.to_be_bytes());
    }
    // Legacy compression methods (null)
    body.extend_from_slice(&[0x01, 0x00]);

    // Build browser-authentic extension list
    let mut ext_list: Vec<(u16, Vec<u8>)> = Vec::with_capacity(20);
    let sig_algs_chrome: Vec<u8> = vec![
        0x00, 0x12, // len 18
        0x04, 0x03, // ecdsa_secp256r1_sha256
        0x08, 0x04, // rsa_pss_rsae_sha256
        0x04, 0x01, // rsa_pkcs1_sha256
        0x05, 0x03, // ecdsa_secp384r1_sha384
        0x08, 0x05, // rsa_pss_rsae_sha384
        0x05, 0x01, // rsa_pkcs1_sha384
        0x08, 0x06, // rsa_pss_rsae_sha512
        0x06, 0x01, // rsa_pkcs1_sha512
        0x08, 0x07, // ed25519 (for Reality temp cert)
    ];

    match profile {
        ClientFingerprint::Chrome | ClientFingerprint::Edge | ClientFingerprint::Randomized => {
            push_ext(&mut ext_list, g[1], Vec::new());
            let mut middle: Vec<(u16, Vec<u8>)> = Vec::with_capacity(16);
            if let Some(e) = ext_sni(&opts.server_name) {
                middle.push(e);
            }
            push_ext(&mut middle, 0x0017, Vec::new()); // extended_master_secret
            push_ext(&mut middle, 0xff01, vec![0x00]); // renegotiation_info
            // supported_groups: GREASE + x25519 + P-256 + P-384
            let mut sg = vec![0x00, 0x08];
            sg.extend_from_slice(&g[2].to_be_bytes());
            sg.extend_from_slice(&[0x00, 0x1d, 0x00, 0x17, 0x00, 0x18]);
            push_ext(&mut middle, 0x000a, sg);
            push_ext(&mut middle, 0x000b, vec![0x01, 0x00]); // ec_point_formats
            push_ext(&mut middle, 0x0023, Vec::new()); // session_ticket
            if let Some(e) = ext_alpn(&opts.alpn)? {
                middle.push(e);
            }
            push_ext(&mut middle, 0x0005, vec![0x01, 0x00, 0x00, 0x00, 0x00]); // status_request
            push_ext(&mut middle, 0x000d, sig_algs_chrome);
            push_ext(&mut middle, 0x0012, Vec::new()); // signed_certificate_timestamp
            // key_share: GREASE (same as supported_groups) + x25519
            let mut ks = Vec::with_capacity(43);
            ks.extend_from_slice(&41u16.to_be_bytes());
            ks.extend_from_slice(&g[2].to_be_bytes());
            ks.extend_from_slice(&[0x00, 0x01, 0x00]);
            ks.extend_from_slice(&[0x00, 0x1d, 0x00, 0x20]);
            ks.extend_from_slice(client_pub);
            push_ext(&mut middle, 0x0033, ks);
            push_ext(&mut middle, 0x002d, vec![0x01, 0x01]); // psk_key_exchange_modes
            // supported_versions: GREASE + TLS 1.3 + TLS 1.2
            let mut sv = vec![0x06];
            sv.extend_from_slice(&g[3].to_be_bytes());
            sv.extend_from_slice(&[0x03, 0x04, 0x03, 0x03]);
            push_ext(&mut middle, 0x002b, sv);
            push_ext(&mut middle, 0x001b, vec![0x02, 0x00, 0x02]); // compress_certificate (brotli)
            push_ext(&mut middle, 0x4469, vec![0x00, 0x03, 0x02, b'h', b'2']); // ALPS

            if shuffle_chrome && middle.len() > 2 {
                let r = rand_bytes::<32>().unwrap_or([5; 32]);
                for i in (1..middle.len()).rev() {
                    let j = (r[i & 31] as usize) % (i + 1);
                    middle.swap(i, j);
                }
            }
            ext_list.extend(middle);
            push_ext(&mut ext_list, g[4], vec![0x00]);
        }
        ClientFingerprint::Firefox => {
            if let Some(e) = ext_sni(&opts.server_name) {
                ext_list.push(e);
            }
            push_ext(&mut ext_list, 0x0017, Vec::new()); // extended_master_secret
            push_ext(&mut ext_list, 0xff01, vec![0x00]); // renegotiation_info
            push_ext(
                &mut ext_list,
                0x000a,
                vec![0x00, 0x08, 0x00, 0x1d, 0x00, 0x17, 0x00, 0x18, 0x00, 0x19],
            );
            push_ext(&mut ext_list, 0x000b, vec![0x01, 0x00]);
            if let Some(e) = ext_alpn(&opts.alpn)? {
                ext_list.push(e);
            }
            push_ext(&mut ext_list, 0x0005, vec![0x01, 0x00, 0x00, 0x00, 0x00]);
            push_ext(&mut ext_list, 0x0022, vec![0x00, 0x08, 0x04, 0x03, 0x05, 0x03, 0x06, 0x03, 0x08, 0x07]); // delegated_credentials
            let mut ks = Vec::with_capacity(38);
            ks.extend_from_slice(&36u16.to_be_bytes());
            ks.extend_from_slice(&[0x00, 0x1d, 0x00, 0x20]);
            ks.extend_from_slice(client_pub);
            push_ext(&mut ext_list, 0x0033, ks);
            push_ext(&mut ext_list, 0x002b, vec![0x04, 0x03, 0x04, 0x03, 0x03]);
            push_ext(&mut ext_list, 0x000d, sig_algs_chrome);
            push_ext(&mut ext_list, 0x002d, vec![0x01, 0x01]);
            push_ext(&mut ext_list, 0x001c, vec![0x40, 0x01]); // record_size_limit
        }
        ClientFingerprint::Safari => {
            push_ext(&mut ext_list, g[1], Vec::new());
            if let Some(e) = ext_sni(&opts.server_name) {
                ext_list.push(e);
            }
            push_ext(&mut ext_list, 0x0017, Vec::new());
            push_ext(&mut ext_list, 0xff01, vec![0x00]);
            let mut sg = vec![0x00, 0x0a];
            sg.extend_from_slice(&g[2].to_be_bytes());
            sg.extend_from_slice(&[0x00, 0x1d, 0x00, 0x17, 0x00, 0x18, 0x00, 0x19]);
            push_ext(&mut ext_list, 0x000a, sg);
            push_ext(&mut ext_list, 0x000b, vec![0x01, 0x00]);
            if let Some(e) = ext_alpn(&opts.alpn)? {
                ext_list.push(e);
            }
            push_ext(&mut ext_list, 0x0005, vec![0x01, 0x00, 0x00, 0x00, 0x00]);
            push_ext(&mut ext_list, 0x000d, sig_algs_chrome);
            push_ext(&mut ext_list, 0x0012, Vec::new());
            let mut ks = Vec::with_capacity(43);
            ks.extend_from_slice(&41u16.to_be_bytes());
            ks.extend_from_slice(&g[2].to_be_bytes());
            ks.extend_from_slice(&[0x00, 0x01, 0x00]);
            ks.extend_from_slice(&[0x00, 0x1d, 0x00, 0x20]);
            ks.extend_from_slice(client_pub);
            push_ext(&mut ext_list, 0x0033, ks);
            push_ext(&mut ext_list, 0x002d, vec![0x01, 0x01]);
            let mut sv = vec![0x06];
            sv.extend_from_slice(&g[3].to_be_bytes());
            sv.extend_from_slice(&[0x03, 0x04, 0x03, 0x03]);
            push_ext(&mut ext_list, 0x002b, sv);
            push_ext(&mut ext_list, 0x001b, vec![0x02, 0x00, 0x01]); // compress_certificate (zlib)
            push_ext(&mut ext_list, g[4], vec![0x00]);
        }
    }

    let mut exts = Vec::with_capacity(420);
    for (etype, edata) in &ext_list {
        exts.extend_from_slice(&etype.to_be_bytes());
        exts.extend_from_slice(&(edata.len() as u16).to_be_bytes());
        exts.extend_from_slice(edata);
    }

    // BoringSSL/Chrome TLS padding extension (0x0015): bring ClientHello to >= 512 bytes.
    let unpadded_hs_len = 4 + body.len() + 2 + exts.len();
    if unpadded_hs_len < 512 {
        let pad_data_len = (512 - unpadded_hs_len).saturating_sub(4);
        exts.extend_from_slice(&0x0015u16.to_be_bytes());
        exts.extend_from_slice(&(pad_data_len as u16).to_be_bytes());
        exts.resize(exts.len() + pad_data_len, 0);
    }

    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);

    // Wrap in Handshake header (type 0x01 + 24-bit length)
    let mut hs = Vec::with_capacity(4 + body.len());
    hs.push(HS_CLIENT_HELLO);
    let blen = body.len();
    hs.push(((blen >> 16) & 0xff) as u8);
    hs.push(((blen >> 8) & 0xff) as u8);
    hs.push((blen & 0xff) as u8);
    hs.extend_from_slice(&body);

    // Reality SessionID plaintext (16B): [ver(3B), 0, ts_be(4B), short_id(8B)]
    let mut sid_plain = [0u8; 16];
    sid_plain[0] = 1;
    sid_plain[1] = 8;
    sid_plain[2] = 2;
    sid_plain[3] = 0;
    sid_plain[4..8].copy_from_slice(&timestamp.to_be_bytes());
    sid_plain[8..16].copy_from_slice(&opts.short_id);

    let unbound = UnboundKey::new(&aead::AES_256_GCM, auth_key).map_err(|_| bad())?;
    let key = LessSafeKey::new(unbound);
    let nonce = Nonce::try_assume_unique_for_key(&random[20..32]).map_err(|_| bad())?;
    let mut sealed = sid_plain.to_vec();
    key.seal_in_place_append_tag(nonce, Aad::from(&hs), &mut sealed)
        .map_err(|_| bad())?;
    if sealed.len() != 32 {
        return Err(bad());
    }
    let sid_hs_offset = 4 + sid_body_offset;
    hs[sid_hs_offset..sid_hs_offset + 32].copy_from_slice(&sealed);
    Ok(hs)
}

fn parse_server_hello(body: &[u8]) -> io::Result<(Suite, [u8; 32])> {
    if body.len() < 38 {
        return Err(bad());
    }
    if body[2..34] == HELLO_RETRY_RANDOM {
        return Err(bad());
    }
    let sid_len = body[34] as usize;
    let mut pos = 35 + sid_len;
    if pos + 5 > body.len() {
        return Err(bad());
    }
    let suite_id = u16::from_be_bytes([body[pos], body[pos + 1]]);
    let suite = Suite::from_id(suite_id)?;
    pos += 3; // cipher_suite (2) + compression (1)
    let exts_len = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
    pos += 2;
    if pos + exts_len > body.len() {
        return Err(bad());
    }
    let end = pos + exts_len;
    let mut tls13 = false;
    let mut peer_pub: Option<[u8; 32]> = None;
    while pos + 4 <= end {
        let etype = u16::from_be_bytes([body[pos], body[pos + 1]]);
        let elen = u16::from_be_bytes([body[pos + 2], body[pos + 3]]) as usize;
        pos += 4;
        if pos + elen > end {
            return Err(bad());
        }
        let edata = &body[pos..pos + elen];
        match etype {
            0x002b if edata == [0x03, 0x04] => tls13 = true,
            0x0033 if edata.len() == 36 && edata[0..4] == [0x00, 0x1d, 0x00, 0x20] => {
                let mut k = [0u8; 32];
                k.copy_from_slice(&edata[4..36]);
                peer_pub = Some(k);
            }
            _ => {}
        }
        pos += elen;
    }
    if !tls13 {
        return Err(bad());
    }
    Ok((suite, peer_pub.ok_or_else(bad)?))
}

fn read_der_tlv(data: &[u8]) -> io::Result<(u8, &[u8], &[u8])> {
    if data.len() < 2 {
        return Err(bad());
    }
    let tag = data[0];
    let first = data[1];
    let (len, hdr_len) = if first & 0x80 == 0 {
        (first as usize, 2)
    } else {
        let n = (first & 0x7f) as usize;
        if n == 0 || n > 4 || data.len() < 2 + n {
            return Err(bad());
        }
        let mut l = 0usize;
        for &b in &data[2..2 + n] {
            l = (l << 8) | (b as usize);
        }
        (l, 2 + n)
    };
    if data.len() < hdr_len + len {
        return Err(bad());
    }
    Ok((tag, &data[hdr_len..hdr_len + len], &data[hdr_len + len..]))
}

/// Extract Ed25519 32B public key and 64B X.509 signature from a Reality temporary leaf certificate.
fn extract_reality_ed25519_cert(cert_der: &[u8]) -> io::Result<([u8; 32], [u8; 64])> {
    let (tag, cert_seq, rem) = read_der_tlv(cert_der)?;
    if tag != 0x30 || !rem.is_empty() {
        return Err(bad());
    }
    // 1. tbsCertificate
    let (tbs_tag, mut tbs, rest) = read_der_tlv(cert_seq)?;
    if tbs_tag != 0x30 {
        return Err(bad());
    }
    // 2. signatureAlgorithm
    let (alg_tag, _sig_alg, rest) = read_der_tlv(rest)?;
    if alg_tag != 0x30 {
        return Err(bad());
    }
    // 3. signatureValue (BIT STRING: 0x00 unused bits + 64B HMAC-SHA512 signature)
    let (sig_tag, sig_bits, _) = read_der_tlv(rest)?;
    if sig_tag != 0x03 || sig_bits.len() != 65 || sig_bits[0] != 0 {
        return Err(bad());
    }
    let mut cert_sig = [0u8; 64];
    cert_sig.copy_from_slice(&sig_bits[1..65]);

    // Walk tbsCertificate fields:
    // optional [0] version
    if tbs.first() == Some(&0xa0) {
        let (_, _, next) = read_der_tlv(tbs)?;
        tbs = next;
    }
    // serialNumber, signature, issuer, validity, subject (5 fields)
    for _ in 0..5 {
        let (_, _, next) = read_der_tlv(tbs)?;
        tbs = next;
    }
    // subjectPublicKeyInfo SEQUENCE { algorithm SEQUENCE { OID 1.3.101.112 }, BIT STRING }
    let (spki_tag, spki, _) = read_der_tlv(tbs)?;
    if spki_tag != 0x30 {
        return Err(bad());
    }
    let (pk_alg_tag, pk_alg, spki_rest) = read_der_tlv(spki)?;
    if pk_alg_tag != 0x30 {
        return Err(bad());
    }
    let (oid_tag, oid, _) = read_der_tlv(pk_alg)?;
    // OID 1.3.101.112 (id-Ed25519) = 0x2b, 0x65, 0x70
    if oid_tag != 0x06 || oid != [0x2b, 0x65, 0x70] {
        return Err(bad());
    }
    let (pk_tag, pk_bits, _) = read_der_tlv(spki_rest)?;
    if pk_tag != 0x03 || pk_bits.len() != 33 || pk_bits[0] != 0 {
        return Err(bad());
    }
    let mut pubkey = [0u8; 32];
    pubkey.copy_from_slice(&pk_bits[1..33]);
    Ok((pubkey, cert_sig))
}

async fn read_tls_record(io: &mut Pipe) -> io::Result<([u8; 5], Vec<u8>)> {
    let mut hdr = [0u8; 5];
    io.read_exact(&mut hdr).await?;
    let len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
    if len > TLS_MAX_CIPHERTEXT + 256 {
        return Err(bad());
    }
    let mut body = vec![0u8; len];
    io.read_exact(&mut body).await?;
    Ok((hdr, body))
}

fn pop_handshake_msg(buf: &mut Vec<u8>) -> Option<(u8, Vec<u8>)> {
    if buf.len() < 4 {
        return None;
    }
    let msg_len = ((buf[1] as usize) << 16) | ((buf[2] as usize) << 8) | (buf[3] as usize);
    if buf.len() < 4 + msg_len {
        return None;
    }
    let full: Vec<u8> = buf.drain(..4 + msg_len).collect();
    let msg_type = full[0];
    Some((msg_type, full))
}

pub struct RealityStream {
    inner: Pipe,
    suite: Suite,
    read_cipher: TrafficCipher,
    write_cipher: TrafficCipher,
    server_app_secret: Vec<u8>,
    client_app_secret: Vec<u8>,
    // Read state
    raw_buf: Vec<u8>,
    raw_pos: usize,
    plain_buf: Vec<u8>,
    plain_pos: usize,
    read_eof: bool,
    direct_read: bool,
    // Write state
    write_buf: Vec<u8>,
    write_pos: usize,
    direct_write: bool,
}

impl RealityStream {
    pub fn enable_direct_read(&mut self) {
        self.direct_read = true;
    }

    pub fn enable_direct_write(&mut self) {
        self.direct_write = true;
    }

    fn compact_raw(&mut self) {
        if self.raw_pos > 0 {
            if self.raw_pos >= self.raw_buf.len() {
                self.raw_buf.clear();
                self.raw_pos = 0;
            } else if self.raw_pos > 8192 {
                self.raw_buf.drain(..self.raw_pos);
                self.raw_pos = 0;
            }
        }
    }

    fn poll_flush_write_buf(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.write_pos < self.write_buf.len() {
            match Pin::new(&mut self.inner).poll_write(cx, &self.write_buf[self.write_pos..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "reality write zero",
                    )));
                }
                Poll::Ready(Ok(n)) => self.write_pos += n,
            }
        }
        if !self.write_buf.is_empty() {
            self.write_buf.clear();
            self.write_pos = 0;
        }
        Poll::Ready(Ok(()))
    }

    fn handle_post_handshake(&mut self, mut hs_bytes: &[u8]) -> io::Result<()> {
        while hs_bytes.len() >= 4 {
            let msg_type = hs_bytes[0];
            let msg_len =
                ((hs_bytes[1] as usize) << 16) | ((hs_bytes[2] as usize) << 8) | (hs_bytes[3] as usize);
            if hs_bytes.len() < 4 + msg_len {
                break;
            }
            let body = &hs_bytes[4..4 + msg_len];
            hs_bytes = &hs_bytes[4 + msg_len..];
            match msg_type {
                HS_NEW_SESSION_TICKET => {
                    // Ignore session tickets.
                }
                HS_KEY_UPDATE => {
                    // Update server read traffic secret per RFC 8446 §7.2.
                    self.server_app_secret = hkdf_expand_label(
                        self.suite,
                        &self.server_app_secret,
                        b"traffic upd",
                        b"",
                        self.suite.hash_len(),
                    )?;
                    self.read_cipher =
                        TrafficCipher::from_traffic_secret(self.suite, &self.server_app_secret)?;
                    if body.first() == Some(&1) {
                        // Peer requested update_requested: send KeyUpdate(update_not_requested)
                        self.write_cipher.encrypt_record(
                            CT_HANDSHAKE,
                            &[HS_KEY_UPDATE, 0, 0, 1, 0],
                            &mut self.write_buf,
                        )?;
                        self.client_app_secret = hkdf_expand_label(
                            self.suite,
                            &self.client_app_secret,
                            b"traffic upd",
                            b"",
                            self.suite.hash_len(),
                        )?;
                        self.write_cipher = TrafficCipher::from_traffic_secret(
                            self.suite,
                            &self.client_app_secret,
                        )?;
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }
}

impl AsyncRead for RealityStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            if this.plain_pos < this.plain_buf.len() {
                let rem = &this.plain_buf[this.plain_pos..];
                let n = rem.len().min(buf.remaining());
                buf.put_slice(&rem[..n]);
                this.plain_pos += n;
                if this.plain_pos >= this.plain_buf.len() {
                    this.plain_buf.clear();
                    this.plain_pos = 0;
                }
                return Poll::Ready(Ok(()));
            }
            if this.direct_read {
                if this.raw_pos < this.raw_buf.len() {
                    let rem = &this.raw_buf[this.raw_pos..];
                    let n = rem.len().min(buf.remaining());
                    buf.put_slice(&rem[..n]);
                    this.raw_pos += n;
                    if this.raw_pos >= this.raw_buf.len() {
                        this.raw_buf.clear();
                        this.raw_pos = 0;
                    }
                    return Poll::Ready(Ok(()));
                }
                return Pin::new(&mut this.inner).poll_read(cx, buf);
            }
            if this.read_eof {
                return Poll::Ready(Ok(()));
            }

            // Try to parse a full TLS record from raw_buf[raw_pos..]
            let avail = &this.raw_buf[this.raw_pos..];
            if avail.len() >= TLS_RECORD_HDR {
                let rec_len = u16::from_be_bytes([avail[3], avail[4]]) as usize;
                if rec_len > TLS_MAX_CIPHERTEXT + 256 {
                    return Poll::Ready(Err(bad()));
                }
                if avail.len() >= TLS_RECORD_HDR + rec_len {
                    let mut hdr = [0u8; 5];
                    hdr.copy_from_slice(&avail[..5]);
                    let mut rec_body = avail[5..5 + rec_len].to_vec();
                    this.raw_pos += 5 + rec_len;
                    this.compact_raw();

                    if hdr[0] == CT_CHANGE_CIPHER_SPEC {
                        continue;
                    }
                    if hdr[0] != CT_APPLICATION_DATA {
                        return Poll::Ready(Err(bad()));
                    }
                    let (inner_ct, plain_len) = this.read_cipher.decrypt_record(&hdr, &mut rec_body)?;
                    rec_body.truncate(plain_len);
                    match inner_ct {
                        CT_APPLICATION_DATA => {
                            if !rec_body.is_empty() {
                                this.plain_buf = rec_body;
                                this.plain_pos = 0;
                                continue;
                            }
                        }
                        CT_HANDSHAKE => {
                            this.handle_post_handshake(&rec_body)?;
                            if this.write_pos < this.write_buf.len() {
                                let _ = this.poll_flush_write_buf(cx)?;
                            }
                            continue;
                        }
                        CT_ALERT => {
                            if rec_body.len() >= 2 && rec_body[1] == 0 {
                                // close_notify
                                this.read_eof = true;
                                return Poll::Ready(Ok(()));
                            }
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::ConnectionReset,
                                "tls alert",
                            )));
                        }
                        _ => return Poll::Ready(Err(bad())),
                    }
                    continue;
                }
            }

            this.compact_raw();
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
                    unsafe {
                        this.raw_buf.set_len(this.raw_buf.len() + n);
                    }
                }
            }
        }
    }
}

impl AsyncWrite for RealityStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        match this.poll_flush_write_buf(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if this.direct_write {
            return Pin::new(&mut this.inner).poll_write(cx, buf);
        }
        let take = buf.len().min(TLS_MAX_PLAINTEXT);
        this.write_buf.clear();
        this.write_pos = 0;
        this.write_cipher
            .encrypt_record(CT_APPLICATION_DATA, &buf[..take], &mut this.write_buf)?;
        match this.poll_flush_write_buf(cx) {
            Poll::Pending | Poll::Ready(Ok(())) => Poll::Ready(Ok(take)),
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match this.poll_flush_write_buf(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match this.poll_flush_write_buf(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

pub async fn connect(mut stream: Pipe, opts: &RealityOptions) -> io::Result<RealityStream> {
    let client_priv = X25519Secret::from(rand_bytes::<32>()?);
    let client_pub = X25519PublicKey::from(&client_priv);
    let random = rand_bytes::<32>()?;
    let shared_for_auth = client_priv.diffie_hellman(&X25519PublicKey::from(opts.public_key));
    let auth_key = derive_reality_auth_key(&random[..20], shared_for_auth.as_bytes())?;
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| bad())?
        .as_secs() as u32;

    let ch_hs = build_client_hello(opts, client_pub.as_bytes(), &random, &auth_key, ts)?;

    // Send ClientHello record
    let mut rec = Vec::with_capacity(5 + ch_hs.len());
    rec.extend_from_slice(&[
        CT_HANDSHAKE,
        0x03,
        0x01,
        ((ch_hs.len() >> 8) & 0xff) as u8,
        (ch_hs.len() & 0xff) as u8,
    ]);
    rec.extend_from_slice(&ch_hs);
    stream.write_all(&rec).await?;
    stream.flush().await?;

    // Read ServerHello handshake message
    let mut plain_hs_buf = Vec::new();
    let (suite, server_pub, sh_hs) = loop {
        if let Some((mtype, full)) = pop_handshake_msg(&mut plain_hs_buf) {
            if mtype != HS_SERVER_HELLO {
                return Err(bad());
            }
            let (suite, spub) = parse_server_hello(&full[4..])?;
            break (suite, spub, full);
        }
        let (hdr, body) = read_tls_record(&mut stream).await?;
        if hdr[0] == CT_HANDSHAKE {
            plain_hs_buf.extend_from_slice(&body);
        } else {
            return Err(bad());
        }
    };

    // Transcript hash (CH || SH)
    let mut transcript = digest::Context::new(suite.digest_alg());
    transcript.update(&ch_hs);
    transcript.update(&sh_hs);
    let ch_sh_hash = transcript.clone().finish();

    // RFC 8446 Key Schedule
    let tls_shared = client_priv.diffie_hellman(&X25519PublicKey::from(server_pub));
    let zero_hash = vec![0u8; suite.hash_len()];
    let empty_hash = digest::digest(suite.digest_alg(), b"");
    let early_secret = hkdf_extract(suite, &zero_hash, &zero_hash);
    let derived = derive_secret(suite, &early_secret, b"derived", empty_hash.as_ref())?;
    let handshake_secret = hkdf_extract(suite, &derived, tls_shared.as_bytes());
    let client_hs_traffic =
        derive_secret(suite, &handshake_secret, b"c hs traffic", ch_sh_hash.as_ref())?;
    let server_hs_traffic =
        derive_secret(suite, &handshake_secret, b"s hs traffic", ch_sh_hash.as_ref())?;

    let mut server_hs_cipher = TrafficCipher::from_traffic_secret(suite, &server_hs_traffic)?;
    let mut client_hs_cipher = TrafficCipher::from_traffic_secret(suite, &client_hs_traffic)?;

    // Read encrypted server handshake flight: EncryptedExtensions, Certificate, CertificateVerify, Finished
    let mut enc_hs_buf = Vec::new();
    let mut got_ee = false;
    let mut peer_ed25519_pub: Option<[u8; 32]> = None;
    let mut verified_cv = false;
    let mut verified_fin = false;

    while !verified_fin {
        while let Some((mtype, full)) = pop_handshake_msg(&mut enc_hs_buf) {
            let body = &full[4..];
            match mtype {
                HS_ENCRYPTED_EXTENSIONS => {
                    got_ee = true;
                    transcript.update(&full);
                }
                HS_CERTIFICATE => {
                    if !got_ee || body.is_empty() {
                        return Err(bad());
                    }
                    let ctx_len = body[0] as usize;
                    let mut p = 1 + ctx_len;
                    if p + 3 > body.len() {
                        return Err(bad());
                    }
                    let list_len =
                        ((body[p] as usize) << 16) | ((body[p + 1] as usize) << 8) | (body[p + 2] as usize);
                    p += 3;
                    if p + list_len > body.len() || list_len < 5 {
                        return Err(bad());
                    }
                    let cert_len =
                        ((body[p] as usize) << 16) | ((body[p + 1] as usize) << 8) | (body[p + 2] as usize);
                    p += 3;
                    if p + cert_len > body.len() {
                        return Err(bad());
                    }
                    let leaf_der = &body[p..p + cert_len];
                    let (ed_pub, cert_sig) = extract_reality_ed25519_cert(leaf_der)?;
                    // Reality auth check: HMAC-SHA512(auth_key, ed25519_pubkey) == cert_sig
                    let mac_key = hmac::Key::new(hmac::HMAC_SHA512, &auth_key);
                    hmac::verify(&mac_key, &ed_pub, &cert_sig).map_err(|_| bad())?;
                    peer_ed25519_pub = Some(ed_pub);
                    transcript.update(&full);
                }
                HS_CERTIFICATE_VERIFY => {
                    let ed_pub = peer_ed25519_pub.ok_or_else(bad)?;
                    if body.len() < 4 {
                        return Err(bad());
                    }
                    let sig_alg = u16::from_be_bytes([body[0], body[1]]);
                    let sig_len = u16::from_be_bytes([body[2], body[3]]) as usize;
                    if sig_alg != 0x0807 || body.len() != 4 + sig_len {
                        return Err(bad());
                    }
                    let th = transcript.clone().finish();
                    let mut content = Vec::with_capacity(64 + 34 + th.as_ref().len());
                    content.extend_from_slice(&[0x20u8; 64]);
                    content.extend_from_slice(b"TLS 1.3, server CertificateVerify\0");
                    content.extend_from_slice(th.as_ref());
                    UnparsedPublicKey::new(&signature::ED25519, &ed_pub)
                        .verify(&content, &body[4..])
                        .map_err(|_| bad())?;
                    verified_cv = true;
                    transcript.update(&full);
                }
                HS_FINISHED => {
                    if !verified_cv {
                        return Err(bad());
                    }
                    let th = transcript.clone().finish();
                    let s_fin_key = hkdf_expand_label(
                        suite,
                        &server_hs_traffic,
                        b"finished",
                        b"",
                        suite.hash_len(),
                    )?;
                    let mac_key = hmac::Key::new(suite.hmac_alg(), &s_fin_key);
                    hmac::verify(&mac_key, th.as_ref(), body).map_err(|_| bad())?;
                    transcript.update(&full);
                    verified_fin = true;
                    break;
                }
                _ => return Err(bad()),
            }
        }
        if verified_fin {
            break;
        }
        let (hdr, mut body) = read_tls_record(&mut stream).await?;
        if hdr[0] == CT_CHANGE_CIPHER_SPEC {
            continue;
        }
        if hdr[0] != CT_APPLICATION_DATA {
            return Err(bad());
        }
        let (inner_ct, plain_len) = server_hs_cipher.decrypt_record(&hdr, &mut body)?;
        body.truncate(plain_len);
        if inner_ct != CT_HANDSHAKE {
            return Err(bad());
        }
        enc_hs_buf.extend_from_slice(&body);
    }

    // Derive application traffic secrets
    let after_sf_hash = transcript.finish();
    let derived2 = derive_secret(suite, &handshake_secret, b"derived", empty_hash.as_ref())?;
    let master_secret = hkdf_extract(suite, &derived2, &zero_hash);
    let client_app_secret =
        derive_secret(suite, &master_secret, b"c ap traffic", after_sf_hash.as_ref())?;
    let server_app_secret =
        derive_secret(suite, &master_secret, b"s ap traffic", after_sf_hash.as_ref())?;

    // Send ChangeCipherSpec + Client Finished
    let c_fin_key =
        hkdf_expand_label(suite, &client_hs_traffic, b"finished", b"", suite.hash_len())?;
    let c_verify_data = hmac::sign(
        &hmac::Key::new(suite.hmac_alg(), &c_fin_key),
        after_sf_hash.as_ref(),
    );
    let mut c_fin_msg = Vec::with_capacity(4 + c_verify_data.as_ref().len());
    c_fin_msg.push(HS_FINISHED);
    c_fin_msg.push(0);
    c_fin_msg.push(0);
    c_fin_msg.push(c_verify_data.as_ref().len() as u8);
    c_fin_msg.extend_from_slice(c_verify_data.as_ref());

    let mut out = Vec::with_capacity(6 + 5 + c_fin_msg.len() + 32);
    out.extend_from_slice(&[CT_CHANGE_CIPHER_SPEC, 0x03, 0x03, 0x00, 0x01, 0x01]);
    client_hs_cipher.encrypt_record(CT_HANDSHAKE, &c_fin_msg, &mut out)?;
    stream.write_all(&out).await?;
    stream.flush().await?;

    let read_cipher = TrafficCipher::from_traffic_secret(suite, &server_app_secret)?;
    let write_cipher = TrafficCipher::from_traffic_secret(suite, &client_app_secret)?;

    Ok(RealityStream {
        inner: stream,
        suite,
        read_cipher,
        write_cipher,
        server_app_secret,
        client_app_secret,
        raw_buf: Vec::with_capacity(32 * 1024),
        raw_pos: 0,
        plain_buf: Vec::new(),
        plain_pos: 0,
        read_eof: false,
        direct_read: false,
        write_buf: Vec::with_capacity(TLS_MAX_CIPHERTEXT),
        write_pos: 0,
        direct_write: false,
    })
}

// ---------------------------------------------------------------------------
// XTLS-Vision (`xtls-rprx-vision`) framing + direct-copy over RealityStream
// ---------------------------------------------------------------------------

/// Encode VLESS TCP request header with protobuf Addons `{ Flow: "xtls-rprx-vision" }`.
pub fn encode_vless_vision_request(
    uuid: &[u8; 16],
    host: &str,
    port: u16,
) -> io::Result<Vec<u8>> {
    const VISION_ADDON: &[u8] = b"\x0a\x10xtls-rprx-vision";
    let mut out = Vec::with_capacity(64 + host.len());
    out.push(0u8); // version
    out.extend_from_slice(uuid);
    out.push(VISION_ADDON.len() as u8);
    out.extend_from_slice(VISION_ADDON);
    out.push(1u8); // command TCP
    out.extend_from_slice(&port.to_be_bytes());
    match host.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(ip)) => {
            out.push(1u8);
            out.extend_from_slice(&ip.octets());
        }
        Ok(std::net::IpAddr::V6(ip)) => {
            out.push(3u8);
            out.extend_from_slice(&ip.octets());
        }
        Err(_) => {
            if host.len() > 255 {
                return Err(bad());
            }
            out.push(2u8);
            out.push(host.len() as u8);
            out.extend_from_slice(host.as_bytes());
        }
    }
    Ok(out)
}

#[derive(Debug, Clone, Copy)]
enum VisionReadState {
    VlessHdr { pos: usize },
    VlessAddon { rem: usize },
    FirstUuid { pos: usize },
    BlockHdr { pos: usize },
    Content { rem: usize, pad_rem: usize, cmd: u8 },
    Pad { rem: usize, cmd: u8 },
    Passthrough,
}

pub struct VisionStream {
    inner: RealityStream,
    uuid: [u8; 16],
    // Read state
    rstate: VisionReadState,
    rhdr: [u8; 2],
    ruuid: [u8; 16],
    rblock_hdr: [u8; 5],
    rpending: Vec<u8>,
    rpending_pos: usize,
    // Write state
    write_padding: bool,
    wrote_uuid: bool,
    is_inner_tls: bool,
    inner_tls13_server_hello: bool,
    packets_to_filter: u8,
    wbuf: Vec<u8>,
    wpos: usize,
    pending_direct_write: bool,
}

impl VisionStream {
    pub fn new(inner: RealityStream, uuid: [u8; 16], vless_header: Vec<u8>) -> Self {
        Self {
            inner,
            uuid,
            rstate: VisionReadState::VlessHdr { pos: 0 },
            rhdr: [0; 2],
            ruuid: [0; 16],
            rblock_hdr: [0; 5],
            rpending: Vec::new(),
            rpending_pos: 0,
            write_padding: true,
            wrote_uuid: false,
            is_inner_tls: false,
            inner_tls13_server_hello: false,
            packets_to_filter: 8,
            wbuf: vless_header,
            wpos: 0,
            pending_direct_write: false,
        }
    }

    fn inspect_server_inner_tls13(&mut self, data: &[u8]) {
        if self.inner_tls13_server_hello {
            return;
        }
        // TLS ServerHello record: 0x16, 0x03, 0x03, len(2), 0x02 ...
        // Look for supported_versions extension (0x00, 0x2b, 0x00, 0x02, 0x03, 0x04)
        if data.len() >= 48 && data[0] == 0x16 && data[1] == 0x03 && data[2] == 0x03 && data[5] == 0x02
            && data.windows(6).any(|w| w == [0x00, 0x2b, 0x00, 0x02, 0x03, 0x04])
        {
            self.inner_tls13_server_hello = true;
        }
    }

    fn poll_flush_wbuf(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.wpos < self.wbuf.len() {
            match Pin::new(&mut self.inner).poll_write(cx, &self.wbuf[self.wpos..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "vision write zero",
                    )));
                }
                Poll::Ready(Ok(n)) => self.wpos += n,
            }
        }
        if !self.wbuf.is_empty() {
            self.wbuf.clear();
            self.wpos = 0;
        }
        if self.pending_direct_write {
            match Pin::new(&mut self.inner).poll_flush(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {
                    self.inner.enable_direct_write();
                    self.pending_direct_write = false;
                }
            }
        }
        Poll::Ready(Ok(()))
    }

    fn append_padded_block(&mut self, cmd: u8, payload: &[u8]) {
        let pad_len: usize = if payload.len() < 900 && self.is_inner_tls {
            ((rand_u16() as usize) % 500) + 900 - payload.len()
        } else {
            ((rand_u16() as usize) % 256) + 16
        };
        let extra = if !self.wrote_uuid { 16 } else { 0 };
        self.wbuf.reserve(extra + 5 + payload.len() + pad_len);
        if !self.wrote_uuid {
            self.wbuf.extend_from_slice(&self.uuid);
            self.wrote_uuid = true;
        }
        self.wbuf.push(cmd);
        self.wbuf.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        self.wbuf.extend_from_slice(&(pad_len as u16).to_be_bytes());
        self.wbuf.extend_from_slice(payload);
        let start = self.wbuf.len();
        self.wbuf.resize(start + pad_len, 0);
        let _ = SystemRandom::new().fill(&mut self.wbuf[start..]);
    }
}

impl AsyncRead for VisionStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            if this.rpending_pos < this.rpending.len() {
                let rem = &this.rpending[this.rpending_pos..];
                let n = rem.len().min(buf.remaining());
                buf.put_slice(&rem[..n]);
                this.rpending_pos += n;
                if this.rpending_pos >= this.rpending.len() {
                    this.rpending.clear();
                    this.rpending_pos = 0;
                }
                return Poll::Ready(Ok(()));
            }

            match this.rstate {
                VisionReadState::VlessHdr { pos } => {
                    let mut rb = ReadBuf::new(&mut this.rhdr[pos..]);
                    match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(())) => {
                            let n = rb.filled().len();
                            if n == 0 {
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::UnexpectedEof,
                                    "vision vless hdr eof",
                                )));
                            }
                            let next = pos + n;
                            if next == 2 {
                                if this.rhdr[0] != 0 {
                                    return Poll::Ready(Err(bad()));
                                }
                                let addon = this.rhdr[1] as usize;
                                this.rstate = if addon == 0 {
                                    VisionReadState::FirstUuid { pos: 0 }
                                } else {
                                    VisionReadState::VlessAddon { rem: addon }
                                };
                            } else {
                                this.rstate = VisionReadState::VlessHdr { pos: next };
                            }
                        }
                    }
                }
                VisionReadState::VlessAddon { rem } => {
                    let mut scratch = [0u8; 255];
                    let want = rem.min(scratch.len());
                    let mut rb = ReadBuf::new(&mut scratch[..want]);
                    match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(())) => {
                            let n = rb.filled().len();
                            if n == 0 {
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::UnexpectedEof,
                                    "vision addon eof",
                                )));
                            }
                            this.rstate = if n >= rem {
                                VisionReadState::FirstUuid { pos: 0 }
                            } else {
                                VisionReadState::VlessAddon { rem: rem - n }
                            };
                        }
                    }
                }
                VisionReadState::FirstUuid { pos } => {
                    let mut rb = ReadBuf::new(&mut this.ruuid[pos..]);
                    match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(())) => {
                            let n = rb.filled().len();
                            if n == 0 {
                                if pos > 0 {
                                    this.rpending = this.ruuid[..pos].to_vec();
                                    this.rpending_pos = 0;
                                    this.rstate = VisionReadState::Passthrough;
                                    continue;
                                }
                                return Poll::Ready(Ok(()));
                            }
                            let next = pos + n;
                            if next == 16 {
                                if this.ruuid == this.uuid {
                                    this.rstate = VisionReadState::BlockHdr { pos: 0 };
                                } else {
                                    this.rpending = this.ruuid.to_vec();
                                    this.rpending_pos = 0;
                                    this.rstate = VisionReadState::Passthrough;
                                }
                            } else {
                                this.rstate = VisionReadState::FirstUuid { pos: next };
                            }
                        }
                    }
                }
                VisionReadState::BlockHdr { pos } => {
                    let mut rb = ReadBuf::new(&mut this.rblock_hdr[pos..]);
                    match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(())) => {
                            let n = rb.filled().len();
                            if n == 0 {
                                if pos == 0 {
                                    return Poll::Ready(Ok(()));
                                }
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::UnexpectedEof,
                                    "vision block hdr eof",
                                )));
                            }
                            let next = pos + n;
                            if next == 5 {
                                let cmd = this.rblock_hdr[0];
                                let clen = u16::from_be_bytes([this.rblock_hdr[1], this.rblock_hdr[2]])
                                    as usize;
                                let plen = u16::from_be_bytes([this.rblock_hdr[3], this.rblock_hdr[4]])
                                    as usize;
                                this.rstate = if clen > 0 {
                                    VisionReadState::Content {
                                        rem: clen,
                                        pad_rem: plen,
                                        cmd,
                                    }
                                } else {
                                    VisionReadState::Pad { rem: plen, cmd }
                                };
                            } else {
                                this.rstate = VisionReadState::BlockHdr { pos: next };
                            }
                        }
                    }
                }
                VisionReadState::Content { rem, pad_rem, cmd } => {
                    let before = buf.filled().len();
                    let want = rem.min(buf.remaining());
                    // A child ReadBuf does not propagate its initialized length
                    // to the parent. Initialize only the bounded content slice.
                    let mut sub = ReadBuf::new(buf.initialize_unfilled_to(want));
                    match Pin::new(&mut this.inner).poll_read(cx, &mut sub) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(())) => {
                            let n = sub.filled().len();
                            if n == 0 {
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::UnexpectedEof,
                                    "vision content eof",
                                )));
                            }
                            buf.advance(n);
                            this.inspect_server_inner_tls13(&buf.filled()[before..before + n]);
                            let left = rem - n;
                            this.rstate = if left == 0 {
                                VisionReadState::Pad { rem: pad_rem, cmd }
                            } else {
                                VisionReadState::Content {
                                    rem: left,
                                    pad_rem,
                                    cmd,
                                }
                            };
                            return Poll::Ready(Ok(()));
                        }
                    }
                }
                VisionReadState::Pad { rem, cmd } => {
                    if rem == 0 {
                        match cmd {
                            CMD_PADDING_CONTINUE => {
                                this.rstate = VisionReadState::BlockHdr { pos: 0 };
                            }
                            CMD_PADDING_END => {
                                this.rstate = VisionReadState::Passthrough;
                            }
                            CMD_PADDING_DIRECT => {
                                this.inner.enable_direct_read();
                                this.rstate = VisionReadState::Passthrough;
                            }
                            _ => return Poll::Ready(Err(bad())),
                        }
                        continue;
                    }
                    let mut scratch = [0u8; 1024];
                    let want = rem.min(scratch.len());
                    let mut rb = ReadBuf::new(&mut scratch[..want]);
                    match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(())) => {
                            let n = rb.filled().len();
                            if n == 0 {
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::UnexpectedEof,
                                    "vision pad eof",
                                )));
                            }
                            this.rstate = VisionReadState::Pad {
                                rem: rem - n,
                                cmd,
                            };
                        }
                    }
                }
                VisionReadState::Passthrough => {
                    return Pin::new(&mut this.inner).poll_read(cx, buf);
                }
            }
        }
    }
}

impl AsyncWrite for VisionStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        match this.poll_flush_wbuf(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if !this.write_padding {
            return Pin::new(&mut this.inner).poll_write(cx, buf);
        }

        let take = buf.len().min(VISION_MAX_CHUNK);
        let chunk = &buf[..take];

        if !this.wrote_uuid {
            // Check if first inner payload is a TLS ClientHello
            if chunk.len() >= 6
                && chunk[0] == 0x16
                && chunk[1] == 0x03
                && chunk[2] <= 0x03
                && chunk[5] == 0x01
            {
                this.is_inner_tls = true;
            }
        }

        let cmd = if !this.is_inner_tls {
            this.write_padding = false;
            CMD_PADDING_END
        } else if this.inner_tls13_server_hello
            && chunk.len() >= 3
            && chunk[0] == 0x17
            && chunk[1] == 0x03
            && chunk[2] == 0x03
        {
            this.write_padding = false;
            this.pending_direct_write = true;
            CMD_PADDING_DIRECT
        } else if this.packets_to_filter == 0 {
            this.write_padding = false;
            CMD_PADDING_END
        } else {
            this.packets_to_filter -= 1;
            CMD_PADDING_CONTINUE
        };

        this.append_padded_block(cmd, chunk);
        match this.poll_flush_wbuf(cx) {
            Poll::Pending | Poll::Ready(Ok(())) => Poll::Ready(Ok(take)),
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match this.poll_flush_wbuf(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match this.poll_flush_wbuf(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_key_and_short_id_decoding() {
        let raw = [0x42u8; 32];
        let b64 = URL_SAFE_NO_PAD.encode(raw);
        assert_eq!(decode_public_key(&b64).unwrap(), raw);
        assert!(decode_public_key("too-short").is_err());

        assert_eq!(
            decode_short_id("0123456789abcdef").unwrap(),
            [0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef]
        );
        assert_eq!(
            decode_short_id("abcd").unwrap(),
            [0xab, 0xcd, 0, 0, 0, 0, 0, 0]
        );
        assert!(decode_short_id("abc").is_err());
        assert!(decode_short_id("0123456789abcdef00").is_err());
    }

    #[test]
    fn reality_client_hello_seals_and_opens_session_id() {
        let server_priv = X25519Secret::from([7u8; 32]);
        let server_pub = X25519PublicKey::from(&server_priv);
        let client_priv = X25519Secret::from([9u8; 32]);
        let client_pub = X25519PublicKey::from(&client_priv);
        let random = [0x11u8; 32];
        for fp in [
            ClientFingerprint::Chrome,
            ClientFingerprint::Firefox,
            ClientFingerprint::Safari,
            ClientFingerprint::Edge,
            ClientFingerprint::Randomized,
        ] {
            let opts = RealityOptions {
                public_key: *server_pub.as_bytes(),
                short_id: [1, 2, 3, 4, 5, 6, 7, 8],
                server_name: "example.com".into(),
                alpn: vec![b"h2".to_vec(), b"http/1.1".to_vec()],
                fingerprint: fp,
            };
            let shared = client_priv.diffie_hellman(&server_pub);
            let auth_key = derive_reality_auth_key(&random[..20], shared.as_bytes()).unwrap();
            let ts = 1_700_000_000u32;
            let ch =
                build_client_hello(&opts, client_pub.as_bytes(), &random, &auth_key, ts).unwrap();
            assert!(ch.len() >= 512, "browser ClientHello should be padded >= 512B");

            // Simulate server side: extract encrypted session_id at offset 4 + 2 + 32 + 1 = 39
            let mut aad = ch.clone();
            let mut ct = ch[39..71].to_vec();
            aad[39..71].fill(0);

            let srv_shared = server_priv.diffie_hellman(&client_pub);
            let srv_key = derive_reality_auth_key(&random[..20], srv_shared.as_bytes()).unwrap();
            let key = LessSafeKey::new(UnboundKey::new(&aead::AES_256_GCM, &srv_key).unwrap());
            let nonce = Nonce::try_assume_unique_for_key(&random[20..32]).unwrap();
            let plain = key.open_in_place(nonce, Aad::from(&aad), &mut ct).unwrap();
            assert_eq!(&plain[..4], &[1, 8, 2, 0]);
            assert_eq!(&plain[4..8], &ts.to_be_bytes());
            assert_eq!(&plain[8..16], &[1, 2, 3, 4, 5, 6, 7, 8]);
        }
    }

    #[test]
    fn vision_content_reads_into_uninitialized_capacity() {
        let suite = Suite::Aes128GcmSha256;
        let uuid = [7; 16];
        let mut plain_buf = vec![0, 0];
        plain_buf.extend_from_slice(&uuid);
        plain_buf.extend_from_slice(&[CMD_PADDING_END, 0, 3, 0, 1, 1, 2, 3, 0, 4]);
        let inner = RealityStream {
            inner: Box::new(tokio::io::empty()),
            suite,
            read_cipher: TrafficCipher::from_traffic_secret(suite, &[1; 32]).unwrap(),
            write_cipher: TrafficCipher::from_traffic_secret(suite, &[2; 32]).unwrap(),
            server_app_secret: vec![1; 32],
            client_app_secret: vec![2; 32],
            raw_buf: Vec::new(),
            raw_pos: 0,
            plain_buf,
            plain_pos: 0,
            read_eof: true,
            direct_read: false,
            write_buf: Vec::new(),
            write_pos: 0,
            direct_write: false,
        };
        let mut vision = VisionStream::new(inner, uuid, Vec::new());
        let mut cx = Context::from_waker(std::task::Waker::noop());
        let mut storage = [std::mem::MaybeUninit::uninit(); 8];
        let mut buf = ReadBuf::uninit(&mut storage);
        buf.put_slice(&[9]);
        for expected in [&[9, 1, 2, 3][..], &[9, 1, 2, 3, 4]] {
            let result = Pin::new(&mut vision).poll_read(&mut cx, &mut buf);
            assert!(matches!(result, Poll::Ready(Ok(()))));
            assert_eq!(buf.filled(), expected);
        }
    }

    #[test]
    fn vless_vision_request_encodes_flow_addon() {
        let uuid = [0xaa; 16];
        let req = encode_vless_vision_request(&uuid, "example.com", 443).unwrap();
        assert_eq!(req[0], 0);
        assert_eq!(&req[1..17], &uuid);
        assert_eq!(req[17], 18);
        assert_eq!(&req[18..36], b"\x0a\x10xtls-rprx-vision");
        assert_eq!(req[36], 1); // TCP
        assert_eq!(&req[37..39], &443u16.to_be_bytes());
        assert_eq!(req[39], 2); // Domain
        assert_eq!(req[40], 11);
        assert_eq!(&req[41..52], b"example.com");
    }
}
