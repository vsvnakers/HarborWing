//! RFC 6455 async WebSocket client stream for VMess, VLESS, and Trojan transports.
use crate::{bad, upstream::Pipe};
use base64::{engine::general_purpose::STANDARD, Engine};
use bytes::BufMut;
use ring::rand::{SecureRandom, SystemRandom};
use serde_json::Value;
use sha1::{Digest, Sha1};
use std::{
    collections::VecDeque,
    future::Future,
    time::Duration,
    io,
    pin::Pin,
    task::{Context, Poll},
};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader, ReadBuf};

const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const MAX_FRAME_LEN: usize = 4 * 1024 * 1024;
const PING_IDLE: Duration = Duration::from_secs(25);
const MAX_WRITE_CHUNK: usize = 65520;
// A 64 KiB VMess batch includes per-record lengths, tags and padding.
// Leave room for that overhead instead of sending a second tiny WS frame.
const VMESS_WRITE_CHUNK: usize = 66000;

#[derive(Clone, Debug)]
pub struct WsOptions {
    pub path: String,
    pub host: String,
    pub headers: Vec<(String, String)>,
    write_chunk: usize,
}

impl WsOptions {
    pub fn from_node(n: &Value, default_host: &str) -> io::Result<Self> {
        let opts = &n["ws-opts"];
        let raw_path = opts["path"].as_str().unwrap_or("/");
        let (path, _ed_from_query) = parse_path_ed(raw_path)?;
        let mut host = default_host.to_string();
        let mut headers = Vec::new();
        if let Some(map) = opts["headers"].as_object() {
            for (k, v) in map {
                let val = v.as_str().ok_or_else(bad)?;
                if k.contains(['\r', '\n', ':']) || val.contains(['\r', '\n']) {
                    return Err(bad());
                }
                if k.eq_ignore_ascii_case("host") {
                    if !val.is_empty() {
                        host = val.to_string();
                    }
                } else if !k.eq_ignore_ascii_case("upgrade")
                    && !k.eq_ignore_ascii_case("connection")
                    && !k.eq_ignore_ascii_case("sec-websocket-key")
                    && !k.eq_ignore_ascii_case("sec-websocket-version")
                {
                    headers.push((k.clone(), val.to_string()));
                }
            }
        }
        Ok(Self {
            path,
            host,
            headers,
            write_chunk: if n["type"] == "vmess" {
                VMESS_WRITE_CHUNK
            } else {
                MAX_WRITE_CHUNK
            },
        })
    }
}

fn parse_path_ed(raw: &str) -> io::Result<(String, usize)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(("/".to_string(), 0));
    }
    if trimmed.contains(['\r', '\n', ' ']) {
        return Err(bad());
    }
    let normalized = if trimmed.starts_with('/') {
        trimmed.to_string()
    } else {
        format!("/{trimmed}")
    };
    if let Some((base, query)) = normalized.split_once('?') {
        let mut kept = Vec::new();
        let mut ed = 0usize;
        for part in query.split('&') {
            if let Some(val) = part.strip_prefix("ed=") {
                if let Ok(n) = val.parse::<usize>() {
                    ed = n;
                    continue;
                }
            }
            if !part.is_empty() {
                kept.push(part);
            }
        }
        let cleaned = if kept.is_empty() {
            base.to_string()
        } else {
            format!("{base}?{}", kept.join("&"))
        };
        Ok((cleaned, ed))
    } else {
        Ok((normalized, 0))
    }
}

fn accept_key(key: &str) -> String {
    let mut sha = Sha1::new();
    sha.update(key.as_bytes());
    sha.update(WS_GUID.as_bytes());
    STANDARD.encode(sha.finalize())
}

fn mask_bytes(data: &mut [u8], mask: [u8; 4]) {
    let mask32 = u32::from_ne_bytes(mask);
    let mask64 = ((mask32 as u64) << 32) | (mask32 as u64);
    let mut i = 0;
    while i + 8 <= data.len() {
        let v = u64::from_ne_bytes(data[i..i + 8].try_into().unwrap());
        data[i..i + 8].copy_from_slice(&(v ^ mask64).to_ne_bytes());
        i += 8;
    }
    while i < data.len() {
        data[i] ^= mask[i & 3];
        i += 1;
    }
}

// RFC 6455 requires a fresh unpredictable mask on every client frame.
// Batch OS randomness to amortize small writes, including control frames.
struct Masks {
    bytes: [u8; 256],
    pos: usize,
}

impl Masks {
    fn next(&mut self) -> io::Result<[u8; 4]> {
        if self.pos == self.bytes.len() {
            SystemRandom::new().fill(&mut self.bytes).map_err(|_| bad())?;
            self.pos = 0;
        }
        self.pos += 4;
        Ok(self.bytes[self.pos - 4..self.pos].try_into().unwrap())
    }
}

fn encode_frame(opcode: u8, payload: &[u8], mask: [u8; 4], out: &mut Vec<u8>) {
    out.clear();
    out.reserve(14 + payload.len());
    out.push(0x80 | (opcode & 0x0f));
    let len = payload.len();
    if len < 126 {
        out.push(0x80 | (len as u8));
    } else if len <= u16::MAX as usize {
        out.push(0x80 | 126);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        out.push(0x80 | 127);
        out.extend_from_slice(&(len as u64).to_be_bytes());
    }
    out.extend_from_slice(&mask);
    let start = out.len();
    out.extend_from_slice(payload);
    mask_bytes(&mut out[start..], mask);
}

/// HTTPUpgrade transport: performs an HTTP/1.1 `Upgrade: websocket` handshake
/// and then streams raw bytes directly with zero WebSocket frame masking overhead.
pub async fn connect_httpupgrade(pipe: Pipe, opts: &WsOptions) -> io::Result<Pipe> {
    let mut req = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n",
        opts.path, opts.host
    );
    for (k, v) in &opts.headers {
        req.push_str(k);
        req.push_str(": ");
        req.push_str(v);
        req.push_str("\r\n");
    }
    req.push_str("\r\n");

    let mut reader = BufReader::new(pipe);
    reader.write_all(req.as_bytes()).await?;
    reader.flush().await?;

    let mut raw = Vec::with_capacity(512);
    loop {
        let buf = reader.fill_buf().await?;
        if buf.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "httpupgrade handshake eof",
            ));
        }
        let mut consumed = 0;
        for &b in buf.iter().take(16384 - raw.len()) {
            raw.push(b);
            consumed += 1;
            if raw.ends_with(b"\r\n\r\n") {
                break;
            }
        }
        reader.consume(consumed);
        if raw.ends_with(b"\r\n\r\n") {
            break;
        }
        if raw.len() >= 16384 {
            return Err(bad());
        }
    }

    let mut headers = [httparse::EMPTY_HEADER; 64];
    let mut resp = httparse::Response::new(&mut headers);
    if !resp.parse(&raw).map_err(|_| bad())?.is_complete() || resp.code != Some(101) {
        return Err(bad());
    }
    let leftover = reader.buffer().to_vec();
    let inner = reader.into_inner();
    if leftover.is_empty() {
        Ok(inner)
    } else {
        Ok(Box::new(PrefixedPipe {
            inner,
            prefix: leftover,
            pos: 0,
        }))
    }
}

struct PrefixedPipe {
    inner: Pipe,
    prefix: Vec<u8>,
    pos: usize,
}

impl AsyncRead for PrefixedPipe {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.pos < this.prefix.len() {
            let rem = &this.prefix[this.pos..];
            let n = rem.len().min(buf.remaining());
            buf.put_slice(&rem[..n]);
            this.pos += n;
            if this.pos >= this.prefix.len() {
                this.prefix.clear();
                this.pos = 0;
            }
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for PrefixedPipe {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

pub async fn connect(pipe: Pipe, opts: &WsOptions) -> io::Result<Pipe> {
    let mut nonce = [0u8; 16];
    SystemRandom::new().fill(&mut nonce).map_err(|_| bad())?;
    let key = STANDARD.encode(nonce);
    let expected = accept_key(&key);

    let mut req = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {}\r\nSec-WebSocket-Version: 13\r\n",
        opts.path, opts.host, key
    );
    for (k, v) in &opts.headers {
        req.push_str(k);
        req.push_str(": ");
        req.push_str(v);
        req.push_str("\r\n");
    }
    req.push_str("\r\n");

    let mut reader = BufReader::new(pipe);
    reader.write_all(req.as_bytes()).await?;
    reader.flush().await?;

    let mut raw = Vec::with_capacity(512);
    loop {
        let buf = reader.fill_buf().await?;
        if buf.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "ws handshake eof",
            ));
        }
        let mut consumed = 0;
        for &b in buf.iter().take(16384 - raw.len()) {
            raw.push(b);
            consumed += 1;
            if raw.ends_with(b"\r\n\r\n") {
                break;
            }
        }
        reader.consume(consumed);
        if raw.ends_with(b"\r\n\r\n") {
            break;
        }
        if raw.len() >= 16384 {
            return Err(bad());
        }
    }

    let mut headers = [httparse::EMPTY_HEADER; 64];
    let mut resp = httparse::Response::new(&mut headers);
    if !resp.parse(&raw).map_err(|_| bad())?.is_complete() || resp.code != Some(101) {
        return Err(bad());
    }
    let mut got_accept = false;
    let mut got_upgrade = false;
    for h in resp.headers.iter() {
        if h.name.eq_ignore_ascii_case("sec-websocket-accept") {
            if std::str::from_utf8(h.value).ok().map(str::trim) == Some(expected.as_str()) {
                got_accept = true;
            }
        } else if h.name.eq_ignore_ascii_case("upgrade") {
            if std::str::from_utf8(h.value)
                .ok()
                .is_some_and(|v| v.trim().eq_ignore_ascii_case("websocket"))
            {
                got_upgrade = true;
            }
        }
    }
    if !got_accept || !got_upgrade {
        return Err(bad());
    }

    let leftover = reader.buffer().to_vec();
    let inner = reader.into_inner();
    let mut stream = WsStream::new(inner, leftover);
    stream.write_chunk = opts.write_chunk;
    Ok(Box::new(stream))
}

struct WsStream {
    inner: Pipe,
    read_raw: Vec<u8>,
    read_pos: usize,
    read_ready: std::ops::Range<usize>,
    read_eof: bool,
    write_buf: Vec<u8>,
    write_chunk: usize,
    write_pos: usize,
    pending_ctrl: VecDeque<Vec<u8>>,
    closing_sent: bool,
    masks: Masks,
    ping: Pin<Box<tokio::time::Sleep>>,
    last_write: tokio::time::Instant,
    flush_control: bool,
}

impl WsStream {
    fn new(inner: Pipe, leftover: Vec<u8>) -> Self {
        Self {
            inner,
            read_raw: leftover,
            read_pos: 0,
            read_ready: 0..0,
            read_eof: false,
            write_buf: Vec::new(),
            write_chunk: MAX_WRITE_CHUNK,
            write_pos: 0,
            pending_ctrl: VecDeque::new(),
            closing_sent: false,
            masks: Masks { bytes: [0; 256], pos: 256 },
            ping: Box::pin(tokio::time::sleep(PING_IDLE)),
            last_write: tokio::time::Instant::now(),
            flush_control: false,
        }
    }

    fn compact_raw(&mut self) {
        if self.read_pos > 0 {
            if self.read_pos >= self.read_raw.len() {
                self.read_raw.clear();
            } else if self.read_pos > 4096 {
                self.read_raw.drain(..self.read_pos);
            } else {
                return;
            }
            self.read_pos = 0;
        }
    }

    fn try_parse_frames(&mut self, data_only: bool) -> io::Result<()> {
        loop {
            let slice = &self.read_raw[self.read_pos..];
            if slice.len() < 2 {
                break;
            }
            let opcode = slice[0] & 0x0f;
            // After returning bytes to ReadBuf we must not fail or block. Leave
            // control frames and invalid opcodes for the next fresh read.
            if data_only && opcode > 2 {
                return Ok(());
            }
            let masked = (slice[1] & 0x80) != 0;
            let len7 = (slice[1] & 0x7f) as usize;
            let mut offset = 2;
            let payload_len = if len7 < 126 {
                len7
            } else if len7 == 126 {
                if slice.len() < 4 {
                    break;
                }
                offset = 4;
                u16::from_be_bytes([slice[2], slice[3]]) as usize
            } else {
                if slice.len() < 10 {
                    break;
                }
                offset = 10;
                let n = u64::from_be_bytes(slice[2..10].try_into().unwrap());
                if n > MAX_FRAME_LEN as u64 {
                    if data_only {
                        return Ok(());
                    }
                    return Err(bad());
                }
                n as usize
            };
            if payload_len > MAX_FRAME_LEN || (opcode >= 8 && (payload_len > 125 || slice[0] & 0x80 == 0)) {
                return Err(bad());
            }
            let mask_key = if masked {
                if slice.len() < offset + 4 {
                    break;
                }
                let k = [
                    slice[offset],
                    slice[offset + 1],
                    slice[offset + 2],
                    slice[offset + 3],
                ];
                offset += 4;
                Some(k)
            } else {
                None
            };
            if slice.len() < offset + payload_len {
                break;
            }
            let start = self.read_pos + offset;
            let end = start + payload_len;
            self.read_pos = end;
            match opcode {
                0x0 | 0x1 | 0x2 => {
                    if start != end {
                        if let Some(mask) = mask_key {
                            mask_bytes(&mut self.read_raw[start..end], mask);
                        }
                        // Keep a range in the input buffer until consumed. Never
                        // compact it or poll the socket while the range is live.
                        self.read_ready = start..end;
                        return Ok(());
                    }
                }
                0x8 => {
                    self.read_eof = true;
                    if !self.closing_sent {
                        let mut close = Vec::new();
                        let m = self.masks.next()?;
                        encode_frame(0x8, &[], m, &mut close);
                        self.pending_ctrl.push_back(close);
                        self.closing_sent = true;
                    }
                    break;
                }
                0x9 => {
                    let take = payload_len.min(125);
                    let mut ping_data = self.read_raw[start..start + take].to_vec();
                    if let Some(mask) = mask_key {
                        mask_bytes(&mut ping_data, mask);
                    }
                    let mut pong = Vec::new();
                    let m = self.masks.next()?;
                    encode_frame(0xA, &ping_data, m, &mut pong);
                    // Under write backpressure only the last unsent Pong is
                    // needed (RFC 6455 §5.5.3). Never replace a partial frame.
                    if self.pending_ctrl.back().is_some_and(|frame| frame[0] == 0x8a) {
                        self.pending_ctrl.pop_back();
                    }
                    self.pending_ctrl.push_back(pong);
                }
                0xA => {}
                _ => return Err(bad()),
            }
        }
        self.compact_raw();
        Ok(())
    }

    fn poll_flush_writes(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        loop {
            if self.write_pos < self.write_buf.len() {
                match Pin::new(&mut self.inner).poll_write(cx, &self.write_buf[self.write_pos..]) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Ready(Ok(0)) => {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "ws write zero",
                        )));
                    }
                    Poll::Ready(Ok(n)) => {
                        self.last_write = tokio::time::Instant::now();
                        self.write_pos += n;
                        if self.write_pos >= self.write_buf.len() {
                            self.write_buf.clear();
                            self.write_pos = 0;
                        }
                        continue;
                    }
                }
            }
            if let Some(ctrl) = self.pending_ctrl.pop_front() {
                self.flush_control = true;
                self.write_buf = ctrl;
                self.write_pos = 0;
                continue;
            }
            if self.flush_control {
                std::task::ready!(Pin::new(&mut self.inner).poll_flush(cx))?;
                self.flush_control = false;
            }
            return Poll::Ready(Ok(()));
        }
    }

    // The relay always keeps a read pending. Share its waker and serialize all
    // frames through one writer, including partial writes under backpressure.
    fn heartbeat(&mut self, cx: &mut Context<'_>) -> io::Result<()> {
        if self.closing_sent || self.read_eof || self.ping.as_mut().poll(cx).is_pending() {
            return Ok(());
        }
        let now = tokio::time::Instant::now();
        let mut next = self.last_write + PING_IDLE;
        if now >= next {
            if self.write_buf.is_empty() && self.pending_ctrl.is_empty() && !self.flush_control {
                let mut frame = Vec::new();
                encode_frame(9, &[], self.masks.next()?, &mut frame);
                self.pending_ctrl.push_back(frame);
            }
            next = now + PING_IDLE;
        }
        self.ping.as_mut().reset(next);
        let _ = self.ping.as_mut().poll(cx);
        Ok(())
    }
}

impl AsyncRead for WsStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        this.heartbeat(cx)?;
        loop {
            if this.read_ready.is_empty() && !this.read_eof {
                this.try_parse_frames(false)?;
            }
            if this.flush_control || !this.pending_ctrl.is_empty() || this.write_pos < this.write_buf.len() {
                if let Poll::Ready(Err(e)) = this.poll_flush_writes(cx) {
                    if !this.read_eof {
                        return Poll::Ready(Err(e));
                    }
                }
            }
            if !this.read_ready.is_empty() {
                // VMess can decode several records per read. Drain only complete
                // frames already in memory, without another socket read or queue.
                while !this.read_ready.is_empty() {
                    let n = buf.remaining().min(this.read_ready.len());
                    let start = this.read_ready.start;
                    buf.put_slice(&this.read_raw[start..start + n]);
                    this.read_ready.start += n;
                    if buf.remaining() == 0 || this.read_pos == this.read_raw.len() {
                        break;
                    }
                    this.try_parse_frames(true)?;
                }
                return Poll::Ready(Ok(()));
            }
            if this.read_eof {
                return Poll::Ready(Ok(()));
            }
            let block = if crate::LOW_MEMORY { 8192 } else { 65536 };
            if this.read_raw.capacity() == this.read_raw.len() {
                this.read_raw.reserve(block);
            }
            let n = std::task::ready!(tokio_util::io::poll_read_buf(
                Pin::new(&mut this.inner), cx, &mut (&mut this.read_raw).limit(block),
            ))?;
            if n == 0 {
                if this.read_raw.len() != this.read_pos {
                    return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                }
                this.read_eof = true;
                return Poll::Ready(Ok(()));
            }
        }
    }
}

impl AsyncWrite for WsStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        match this.poll_flush_writes(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let n = buf.len().min(this.write_chunk);
        let m = this.masks.next()?;
        encode_frame(0x2, &buf[..n], m, &mut this.write_buf);
        this.write_pos = 0;
        match this.poll_flush_writes(cx) {
            Poll::Pending | Poll::Ready(Ok(())) => Poll::Ready(Ok(n)),
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match this.poll_flush_writes(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match this.poll_flush_writes(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        if !this.closing_sent {
            let mut close = Vec::new();
            let m = this.masks.next()?;
            encode_frame(0x8, &[], m, &mut close);
            this.write_buf = close;
            this.write_pos = 0;
            this.closing_sent = true;
            match this.poll_flush_writes(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {}
            }
        }
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn ws_frames_survive_partial_reads_and_reject_truncation() {
        let (io, mut peer) = tokio::io::duplex(37);
        let mut ws = WsStream::new(Box::new(io), vec![]);
        let data: Vec<u8> = (0..70000).map(|i| (i % 251) as u8).collect();
        let mut wire = Vec::new();
        encode_frame(2, &data, [1, 2, 3, 4], &mut wire);
        wire.extend_from_slice(&[0x82, 1, 42, 0x82, 2, 5]);
        let send = async {
            peer.write_all(&wire).await.unwrap();
            peer.shutdown().await.unwrap();
        };
        let receive = async {
            for chunk in data.chunks(117) {
                let mut output = vec![0; chunk.len()];
                ws.read_exact(&mut output).await.unwrap();
                assert_eq!(output, chunk);
            }
            assert_eq!(ws.read_u8().await.unwrap(), 42);
            assert_eq!(ws.read_u8().await.unwrap_err().kind(), io::ErrorKind::UnexpectedEof);
        };
        tokio::join!(send, receive);
    }

    #[tokio::test]
    async fn ws_batches_only_buffered_data_and_preserves_control_and_errors() {
        let (io, mut peer) = tokio::io::duplex(64);
        let mut wire = vec![0x82, 1, 1, 0x82, 0];
        let mut masked = Vec::new();
        encode_frame(2, &[2, 3], [4, 3, 2, 1], &mut masked);
        wire.extend_from_slice(&masked);
        wire.extend_from_slice(&[0x89, 0, 0x82, 1, 4, 0x82, 127]);
        wire.extend_from_slice(&(MAX_FRAME_LEN as u64 + 1).to_be_bytes());
        let mut ws = WsStream::new(Box::new(io), wire);
        let mut out = [0; 32];
        assert_eq!(ws.read(&mut out).await.unwrap(), 3);
        assert_eq!(&out[..3], &[1, 2, 3]);
        assert_eq!(ws.read(&mut out).await.unwrap(), 1);
        assert_eq!(out[0], 4);
        assert_eq!(peer.read_u16().await.unwrap(), 0x8a80);
        assert!(ws.read(&mut out).await.is_err());
    }

    #[tokio::test]
    async fn ws_returns_prefix_before_incomplete_frame() {
        let (io, mut peer) = tokio::io::duplex(64);
        let mut ws = WsStream::new(Box::new(io), vec![0x82, 1, 1, 0x82, 2, 2]);
        let mut out = [0; 8];
        let n = tokio::time::timeout(Duration::from_secs(1), ws.read(&mut out))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&out[..n], &[1]);
        peer.write_all(&[3]).await.unwrap();
        assert_eq!(ws.read(&mut out).await.unwrap(), 2);
        assert_eq!(&out[..2], &[2, 3]);
    }

    #[tokio::test]
    async fn ws_control_queue_keeps_last_unsent_pong() {
        let (io, _peer) = tokio::io::duplex(16);
        let mut ws = WsStream::new(Box::new(io), vec![]);
        for n in 0..=255 {
            ws.read_raw.extend_from_slice(&[0x89, 1, n]);
        }
        ws.try_parse_frames(false).unwrap();
        assert_eq!(ws.pending_ctrl.len(), 1);
        let pong = &ws.pending_ctrl[0];
        assert_eq!(&pong[..2], &[0x8a, 0x81]);
        assert_eq!(pong[6] ^ pong[2], 255);
        ws.read_raw.extend_from_slice(&[0x09, 0]);
        assert!(ws.try_parse_frames(false).is_err());
    }

    #[test]
    fn accept_key_rfc_vector() {
        assert_eq!(
            accept_key("dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
    }

    #[test]
    fn path_early_data_parsing() {
        assert_eq!(parse_path_ed("/ws?ed=2048").unwrap(), ("/ws".into(), 2048));
        assert_eq!(
            parse_path_ed("/ws?a=1&ed=1024&b=2").unwrap(),
            ("/ws?a=1&b=2".into(), 1024)
        );
        assert_eq!(parse_path_ed("no-slash").unwrap(), ("/no-slash".into(), 0));
        assert_eq!(parse_path_ed("").unwrap(), ("/".into(), 0));
        assert!(parse_path_ed("/bad space").is_err());
    }

    #[tokio::test]
    async fn idle_ping_is_masked_and_pong_is_transparent() {
        let (io, mut peer) = tokio::io::duplex(32);
        let mut ws = WsStream::new(Box::new(io), vec![]);
        ws.last_write -= PING_IDLE;
        ws.ping.as_mut().reset(tokio::time::Instant::now() + Duration::from_millis(10));
        let server = async {
            let mut frame = [0; 6];
            peer.read_exact(&mut frame).await.unwrap();
            assert_eq!(&frame[..2], &[0x89, 0x80]);
            peer.write_all(&[0x8a, 0, 0x82, 1, 42]).await.unwrap();
        };
        tokio::time::timeout(Duration::from_secs(2), async {
            let (_, result) = tokio::join!(server, ws.read_u8());
            assert_eq!(result.unwrap(), 42);
        }).await.unwrap();
    }

    #[tokio::test]
    async fn ws_roundtrip_and_ping_pong() {
        let (client_io, mut server_io) = tokio::io::duplex(128 * 1024);
        let server = tokio::spawn(async move {
            let mut req = Vec::new();
            let mut b = [0u8; 1];
            while !req.ends_with(b"\r\n\r\n") {
                server_io.read_exact(&mut b).await.unwrap();
                req.push(b[0]);
            }
            let text = String::from_utf8(req).unwrap();
            let key = text
                .lines()
                .find_map(|l| l.strip_prefix("Sec-WebSocket-Key: "))
                .unwrap()
                .trim();
            let accept = accept_key(key);
            let resp = format!(
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
            );
            server_io.write_all(resp.as_bytes()).await.unwrap();
            // Send a Ping frame right after handshake
            server_io
                .write_all(&[0x89, 0x04, b'p', b'i', b'n', b'g'])
                .await
                .unwrap();
            // Read masked client binary frame (payload 70000 split into chunks) + pong
            let mut got = Vec::new();
            let mut saw_pong = false;
            while got.len() < 70000 || !saw_pong {
                let mut h = [0u8; 2];
                server_io.read_exact(&mut h).await.unwrap();
                let op = h[0] & 0x0f;
                assert_ne!(h[1] & 0x80, 0);
                let mut len = (h[1] & 0x7f) as usize;
                if len == 126 {
                    let mut ext = [0u8; 2];
                    server_io.read_exact(&mut ext).await.unwrap();
                    len = u16::from_be_bytes(ext) as usize;
                } else if len == 127 {
                    len = server_io.read_u64().await.unwrap() as usize;
                    assert_eq!(len, VMESS_WRITE_CHUNK);
                }
                let mut mask = [0u8; 4];
                server_io.read_exact(&mut mask).await.unwrap();
                let mut data = vec![0u8; len];
                server_io.read_exact(&mut data).await.unwrap();
                mask_bytes(&mut data, mask);
                if op == 0xA {
                    assert_eq!(data, b"ping");
                    saw_pong = true;
                } else if op == 0x2 {
                    if got.is_empty() {
                        assert_eq!(len, VMESS_WRITE_CHUNK);
                    }
                    got.extend_from_slice(&data);
                }
            }
            // Echo back as unmasked 16-bit and 64-bit frames
            let mut reply = vec![0x82, 126];
            reply.extend_from_slice(&(30000u16).to_be_bytes());
            reply.extend_from_slice(&got[..30000]);
            server_io.write_all(&reply).await.unwrap();
            let mut reply2 = vec![0x82, 126];
            reply2.extend_from_slice(&(40000u16).to_be_bytes());
            reply2.extend_from_slice(&got[30000..]);
            server_io.write_all(&reply2).await.unwrap();
            server_io.write_all(&[0x88, 0x00]).await.unwrap();
        });

        let opts = WsOptions {
            path: "/tunnel".into(),
            host: "ws.example.org".into(),
            headers: vec![("X-Test".into(), "1".into())],
            write_chunk: VMESS_WRITE_CHUNK,
        };
        let mut ws = connect(Box::new(client_io), &opts).await.unwrap();
        let payload: Vec<u8> = (0..70000).map(|i| (i % 251) as u8).collect();
        ws.write_all(&payload).await.unwrap();
        ws.flush().await.unwrap();
        let mut back = Vec::new();
        ws.read_to_end(&mut back).await.unwrap();
        assert_eq!(back, payload);
        server.await.unwrap();
    }
}
