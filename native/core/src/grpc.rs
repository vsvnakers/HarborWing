//! V2Ray/Xray/Mihomo Gun gRPC bidirectional stream transport over HTTP/2.
//! Wire format per message: `[0x00][4B big-endian grpc_len][0x0a][varint payload_len][payload]`.
use crate::{bad, upstream::Pipe};
use bytes::{BufMut, Bytes, BytesMut};
use serde_json::Value;
use std::{
    collections::{HashMap, VecDeque},
    future::Future,
    io,
    pin::Pin,
    sync::{Arc, Mutex as StdMutex},
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
};

const MAX_GRPC_MSG: usize = 4 * 1024 * 1024;
const MAX_GRPC_WRITE: usize = 64 * 1024;

/// Per-node HTTP/2 connection pool for gRPC transport: multiplexes streams over one
/// long-lived TLS + HTTP/2 connection instead of doing a fresh handshake per request.
type Client = Arc<h2::client::SendRequest<Bytes>>;
type Gate = Arc<tokio::sync::Mutex<Option<std::time::Instant>>>;

#[derive(Default)]
struct Nodes {
    clients: HashMap<usize, (Client, std::time::Instant)>,
    gates: HashMap<usize, Gate>,
}

#[derive(Default)]
pub struct GrpcPool {
    slots: Arc<StdMutex<Nodes>>,
    pub dials: std::sync::atomic::AtomicU64,
    pub reused: std::sync::atomic::AtomicU64,
}

impl GrpcPool {
    #[cfg(test)]
    pub fn cached(&self, index: usize) -> bool {
        self.slots.lock().unwrap().clients.contains_key(&index)
    }

    pub fn clear(&self) {
        *self.slots.lock().unwrap() = Nodes::default();
    }

    pub fn evict_before(&self, index: usize, started: std::time::Instant) {
        let mut state = self.slots.lock().unwrap();
        if state
            .clients
            .get(&index)
            .is_some_and(|(_, born)| *born <= started)
        {
            state.clients.remove(&index);
        }
    }

    fn remove_current(slots: &StdMutex<Nodes>, index: usize, old: &Client) {
        let mut state = slots.lock().unwrap();
        if state
            .clients
            .get(&index)
            .is_some_and(|(cur, _)| Arc::ptr_eq(cur, old))
        {
            state.clients.remove(&index);
        }
    }

    // Only the cold path waits on this node's gate. Cancellation releases it,
    // and clearing the network replaces the gate identity before publication.
    pub async fn open<F, Fut>(&self, idx: usize, opts: &GrpcOptions, dial: F) -> io::Result<Pipe>
    where
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = io::Result<Pipe>>,
    {
        use std::sync::atomic::Ordering::Relaxed;
        if let Some(stream) = self.try_open_cached(idx, opts).await {
            return Ok(stream);
        }
        let gate = self
            .slots
            .lock()
            .unwrap()
            .gates
            .entry(idx)
            .or_default()
            .clone();
        let mut retry = gate.lock().await;
        if !self.current(idx, &gate) {
            return Err(io::ErrorKind::Interrupted.into());
        }
        if let Some(stream) = self.try_open_cached(idx, opts).await {
            return Ok(stream);
        }
        if retry.is_some_and(|until| until > std::time::Instant::now()) {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        self.dials.fetch_add(1, Relaxed);
        let result = async {
            let pipe = dial().await?;
            self.publish(idx, pipe, opts, &gate).await
        }
        .await;
        *retry = result
            .is_err()
            .then(|| std::time::Instant::now() + Duration::from_millis(350));
        result
    }

    fn current(&self, idx: usize, gate: &Gate) -> bool {
        self.slots
            .lock()
            .unwrap()
            .gates
            .get(&idx)
            .is_some_and(|g| Arc::ptr_eq(g, gate))
    }

    #[cfg(test)]
    pub async fn store_and_open(
        &self,
        idx: usize,
        pipe: Pipe,
        opts: &GrpcOptions,
    ) -> io::Result<Pipe> {
        self.open(idx, opts, || async { Ok(pipe) }).await
    }

    pub async fn try_open_cached(&self, node_idx: usize, opts: &GrpcOptions) -> Option<Pipe> {
        let cached = self.slots.lock().unwrap().clients.get(&node_idx)?.0.clone();
        if let Ok(mut ready) = (*cached).clone().ready().await {
            if let Ok(stream) = open_stream_on(&mut ready, opts, None) {
                self.reused
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                return Some(stream);
            }
        }
        Self::remove_current(&self.slots, node_idx, &cached);
        None
    }

    async fn publish(
        &self,
        node_idx: usize,
        pipe: Pipe,
        opts: &GrpcOptions,
        gate: &Gate,
    ) -> io::Result<Pipe> {
        let mut builder = h2::client::Builder::new();
        builder
            .initial_window_size(2 * 1024 * 1024)
            .initial_connection_window_size(8 * 1024 * 1024)
            .max_frame_size(32 * 1024);
        let (client, mut conn) = builder
            .handshake::<_, Bytes>(pipe)
            .await
            .map_err(|_| bad())?;
        let client = Arc::new(client);
        let old = Arc::downgrade(&client);
        let slots = Arc::downgrade(&self.slots);
        {
            let mut state = self.slots.lock().unwrap();
            if !state
                .gates
                .get(&node_idx)
                .is_some_and(|g| Arc::ptr_eq(g, gate))
            {
                return Err(io::ErrorKind::Interrupted.into());
            }
            state
                .clients
                .insert(node_idx, (client.clone(), std::time::Instant::now()));
        }
        let ping_pong = conn.ping_pong();
        tokio::spawn(async move {
            let keepalive = async {
                if let Some(mut pp) = ping_pong {
                    let mut interval = tokio::time::interval(Duration::from_secs(20));
                    interval.tick().await;
                    loop {
                        interval.tick().await;
                        match tokio::time::timeout(
                            Duration::from_secs(5),
                            pp.ping(h2::Ping::opaque()),
                        )
                        .await
                        {
                            Ok(Ok(_)) => {}
                            _ => return,
                        }
                    }
                } else {
                    std::future::pending::<()>().await;
                }
            };
            tokio::select! {
                _ = conn => {}
                _ = keepalive => {}
            }
            if let (Some(slots), Some(old)) = (slots.upgrade(), old.upgrade()) {
                Self::remove_current(&slots, node_idx, &old);
            }
        });
        let result = async {
            let mut ready = (*client).clone().ready().await.map_err(|_| bad())?;
            open_stream_on(&mut ready, opts, None)
        }.await;
        if result.is_err() {
            Self::remove_current(&self.slots, node_idx, &client);
        }
        result
    }
}

#[derive(Clone, Debug)]
pub struct GrpcOptions {
    pub service_name: String,
    pub authority: String,
}

impl GrpcOptions {
    pub fn from_node(n: &Value, default_host: &str) -> io::Result<Self> {
        let raw_service = n["grpc-opts"]["grpc-service-name"]
            .as_str()
            .or(n["grpc-service-name"].as_str())
            .unwrap_or("GunService")
            .trim_matches('/');
        if raw_service.is_empty() || raw_service.contains([' ', '\r', '\n']) {
            return Err(bad());
        }
        let authority = n["sni"]
            .as_str()
            .or(n["servername"].as_str())
            .filter(|s| !s.is_empty())
            .unwrap_or(default_host)
            .to_string();
        Ok(Self {
            service_name: raw_service.to_string(),
            authority,
        })
    }
}

fn encode_varint(mut n: usize, out: &mut BytesMut) {
    loop {
        let mut b = (n & 0x7f) as u8;
        n >>= 7;
        if n != 0 {
            b |= 0x80;
        }
        out.put_u8(b);
        if n == 0 {
            break;
        }
    }
}

fn decode_varint(data: &[u8]) -> Option<(usize, usize)> {
    let mut val = 0usize;
    let mut shift = 0u32;
    for (i, &b) in data.iter().take(10).enumerate() {
        val |= ((b & 0x7f) as usize) << shift;
        if (b & 0x80) == 0 {
            return Some((val, i + 1));
        }
        shift += 7;
        if shift >= 63 {
            return None;
        }
    }
    None
}

fn gun_size(n: usize) -> usize {
    // Five-byte gRPC header, tag 1 and a varint length. n <= MAX_GRPC_WRITE.
    n + 6 + if n < 128 { 1 } else if n < 16384 { 2 } else { 3 }
}

fn encode_gun_frame(payload: &[u8]) -> Bytes {
    let size = gun_size(payload.len());
    let mut frame = BytesMut::with_capacity(size);
    frame.put_u8(0x00);
    frame.put_u32((size - 5) as u32);
    frame.put_u8(0x0a);
    encode_varint(payload.len(), &mut frame);
    frame.extend_from_slice(payload);
    frame.freeze()
}

fn open_stream_on(
    client: &mut h2::client::SendRequest<Bytes>,
    opts: &GrpcOptions,
    driver: Option<AbortOnDrop>,
) -> io::Result<Pipe> {
    let uri = format!("https://{}/{}/Tun", opts.authority, opts.service_name);
    let req = http::Request::builder()
        .method(http::Method::POST)
        .uri(uri)
        .header("content-type", "application/grpc")
        .header("te", "trailers")
        .header("user-agent", "grpc-go/1.64.0")
        .body(())
        .map_err(|_| bad())?;
    let (resp_fut, send_stream) = client.send_request(req, false).map_err(|_| bad())?;
    Ok(Box::new(GrpcStream {
        send: send_stream,
        resp_fut: Some(resp_fut),
        recv: None,
        raw: Vec::new(),
        raw_pos: 0,
        ready: VecDeque::new(),
        eof: false,
        shutdown_sent: false,
        _driver: driver,
    }))
}

pub async fn connect(pipe: Pipe, opts: &GrpcOptions) -> io::Result<Pipe> {
    let mut builder = h2::client::Builder::new();
    builder
        .initial_window_size(2 * 1024 * 1024)
        .initial_connection_window_size(8 * 1024 * 1024)
        .max_frame_size(32 * 1024);
    let (mut client, conn) = builder
        .handshake::<_, Bytes>(pipe)
        .await
        .map_err(|_| bad())?;
    let driver = tokio::spawn(async move {
        let _ = conn.await;
    });
    open_stream_on(&mut client, opts, Some(AbortOnDrop(driver)))
}

struct AbortOnDrop(tokio::task::JoinHandle<()>);
impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

struct GrpcStream {
    send: h2::SendStream<Bytes>,
    resp_fut: Option<h2::client::ResponseFuture>,
    recv: Option<h2::RecvStream>,
    raw: Vec<u8>,
    raw_pos: usize,
    ready: VecDeque<u8>,
    eof: bool,
    shutdown_sent: bool,
    _driver: Option<AbortOnDrop>,
}

impl GrpcStream {
    fn compact_raw(&mut self) {
        if self.raw_pos > 0 {
            if self.raw_pos >= self.raw.len() {
                self.raw.clear();
            } else if self.raw_pos > 4096 {
                self.raw.drain(..self.raw_pos);
            } else {
                return;
            }
            self.raw_pos = 0;
        }
    }

    fn decode_frames(&mut self) -> io::Result<()> {
        loop {
            let slice = &self.raw[self.raw_pos..];
            if slice.len() < 5 {
                break;
            }
            if slice[0] != 0 {
                return Err(bad());
            }
            let msg_len = u32::from_be_bytes([slice[1], slice[2], slice[3], slice[4]]) as usize;
            if msg_len > MAX_GRPC_MSG {
                return Err(bad());
            }
            if slice.len() < 5 + msg_len {
                break;
            }
            let msg = &slice[5..5 + msg_len];
            // Parse protobuf message (Hunk { bytes data = 1; })
            let mut mp = 0;
            while mp < msg.len() {
                let (tag, tn) = decode_varint(&msg[mp..]).ok_or_else(bad)?;
                mp += tn;
                let wire = tag & 7;
                let field = tag >> 3;
                match wire {
                    2 => {
                        let (len, ln) = decode_varint(&msg[mp..]).ok_or_else(bad)?;
                        mp += ln;
                        if len > msg.len() - mp {
                            return Err(bad());
                        }
                        if field == 1 {
                            self.ready.extend(&msg[mp..mp + len]);
                        }
                        mp += len;
                    }
                    0 => {
                        let (_, vn) = decode_varint(&msg[mp..]).ok_or_else(bad)?;
                        mp += vn;
                    }
                    1 => {
                        if mp + 8 > msg.len() {
                            return Err(bad());
                        }
                        mp += 8;
                    }
                    5 => {
                        if mp + 4 > msg.len() {
                            return Err(bad());
                        }
                        mp += 4;
                    }
                    _ => return Err(bad()),
                }
            }
            self.raw_pos += 5 + msg_len;
        }
        self.compact_raw();
        Ok(())
    }
}

impl AsyncRead for GrpcStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            if !this.ready.is_empty() {
                let cap = buf.remaining().min(this.ready.len());
                let (a, b) = this.ready.as_slices();
                let take_a = cap.min(a.len());
                buf.put_slice(&a[..take_a]);
                let rem = cap - take_a;
                if rem > 0 {
                    buf.put_slice(&b[..rem]);
                }
                this.ready.drain(..cap);
                return Poll::Ready(Ok(()));
            }
            if this.eof {
                return Poll::Ready(Ok(()));
            }
            this.decode_frames()?;
            if !this.ready.is_empty() {
                continue;
            }
            if let Some(fut) = this.resp_fut.as_mut() {
                match Pin::new(fut).poll(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(_)) => return Poll::Ready(Err(bad())),
                    Poll::Ready(Ok(resp)) => {
                        this.resp_fut = None;
                        if resp.status() != http::StatusCode::OK {
                            return Poll::Ready(Err(bad()));
                        }
                        this.recv = Some(resp.into_body());
                    }
                }
            }
            let Some(recv) = this.recv.as_mut() else {
                this.eof = true;
                return Poll::Ready(Ok(()));
            };
            match recv.poll_data(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => {
                    if this.raw.len() != this.raw_pos {
                        return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                    }
                    this.eof = true;
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Some(Err(_))) => return Poll::Ready(Err(bad())),
                Poll::Ready(Some(Ok(chunk))) => {
                    let len = chunk.len();
                    recv.flow_control().release_capacity(len).map_err(|_| bad())?;
                    // Common case: one complete Gun message in one DATA frame.
                    // Fragmented/coalesced messages and unknown fields use the parser.
                    if this.raw.is_empty() && len >= 7 && chunk[0] == 0 && chunk[5] == 0x0a
                        && len - 5 <= MAX_GRPC_MSG
                        && u32::from_be_bytes(chunk[1..5].try_into().unwrap()) as usize == len - 5
                    {
                        if let Some((size, n)) = decode_varint(&chunk[6..]) {
                            if size > 0 && size == len - 6 - n && size <= buf.remaining() {
                                buf.put_slice(&chunk[6 + n..]);
                                return Poll::Ready(Ok(()));
                            }
                        }
                    }
                    this.raw.extend_from_slice(&chunk);
                }
            }
        }
    }
}

impl AsyncWrite for GrpcStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let n = buf.len().min(MAX_GRPC_WRITE);
        let needed = gun_size(n);
        this.send.reserve_capacity(needed);
        // A wake-up can still leave a partial HTTP/2 window. Encode only
        // after capacity is available, never on every Pending poll.
        let available = if this.send.capacity() > 0 {
            this.send.capacity()
        } else {
            match this.send.poll_capacity(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "grpc send closed",
                    )));
                }
                Poll::Ready(Some(Err(_))) => return Poll::Ready(Err(bad())),
                Poll::Ready(Some(Ok(avail))) => avail,
            }
        };
        // When only 1..7 bytes are granted the smallest complete Gun frame
        // spans DATA frames. h2 retains at most seven extra bytes in that case.
        let accepted = if available >= needed { n } else { available.saturating_sub(9).max(1).min(n) };
        this.send.send_data(encode_gun_frame(&buf[..accepted]), false).map_err(|_| bad())?;
        Poll::Ready(Ok(accepted))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.shutdown_sent {
            this.shutdown_sent = true;
            let _ = this.send.send_data(Bytes::new(), true);
        }
        Poll::Ready(Ok(()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn opts() -> GrpcOptions {
        GrpcOptions {
            service_name: "Test".into(),
            authority: "service.test".into(),
        }
    }

    #[test]
    fn gun_sizes_cover_varint_boundaries() {
        for n in [0, 1, 127, 128, 16383, 16384, MAX_GRPC_WRITE] {
            let frame = encode_gun_frame(&vec![4; n]);
            assert_eq!(frame.len(), gun_size(n));
            assert_eq!(decode_varint(&frame[6..]).unwrap().0, n);
        }
    }

    #[tokio::test]
    async fn small_h2_windows_and_truncated_gun_frame() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (client, server) = tokio::io::duplex(256);
        let task = tokio::spawn(async move {
            let mut h2 = h2::server::Builder::new()
                .initial_window_size(31)
                .handshake::<_, Bytes>(server).await.unwrap();
            let (req, mut reply) = h2.accept().await.unwrap().unwrap();
            let mut body = req.into_body();
            let mut tx = reply.send_response(http::Response::new(()), false).unwrap();
            let exchange = async {
                while let Some(chunk) = body.data().await {
                    let chunk = chunk.unwrap();
                    body.flow_control().release_capacity(chunk.len()).unwrap();
                    tx.send_data(chunk, false).unwrap();
                }
                tx.send_data(Bytes::from_static(&[0, 0, 0, 0, 8, 10]), true).unwrap();
            };
            tokio::select! {
                _ = exchange => { let _ = h2.accept().await; }
                _ = h2.accept() => panic!("lost stream"),
            }
        });
        tokio::time::timeout(Duration::from_secs(5), async {
            let mut pipe = connect(Box::new(client), &opts()).await.unwrap();
            let data = vec![123; 8192];
            pipe.write_all(&data).await.unwrap();
            pipe.shutdown().await.unwrap();
            let mut reply = vec![0; data.len()];
            pipe.read_exact(&mut reply).await.unwrap();
            assert_eq!(reply, data);
            assert_eq!(pipe.read_u8().await.unwrap_err().kind(), io::ErrorKind::UnexpectedEof);
        }).await.unwrap();
        task.abort();
    }

    #[tokio::test]
    async fn cold_burst_shares_one_dial_and_all_streams_work() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let pool = Arc::new(GrpcPool::default());
        let mut workers = tokio::task::JoinSet::new();
        for i in 0..64u8 {
            let pool = pool.clone();
            workers.spawn(async move {
                let mut stream = pool
                    .open(0, &opts(), || async {
                        tokio::task::yield_now().await;
                        let (client, server) = tokio::io::duplex(65536);
                        tokio::spawn(async move {
                            let mut h2 = h2::server::handshake(server).await.unwrap();
                            while let Some(Ok((req, mut respond))) = h2.accept().await {
                                tokio::spawn(async move {
                                    let mut body = req.into_body();
                                    let data = body.data().await.unwrap().unwrap();
                                    body.flow_control().release_capacity(data.len()).unwrap();
                                    let mut tx = respond
                                        .send_response(http::Response::new(()), false)
                                        .unwrap();
                                    tx.send_data(data, true).unwrap();
                                });
                            }
                        });
                        Ok(Box::new(client) as Pipe)
                    })
                    .await
                    .unwrap();
                stream.write_all(&[i]).await.unwrap();
                stream.shutdown().await.unwrap();
                assert_eq!(stream.read_u8().await.unwrap(), i);
            });
        }
        tokio::time::timeout(Duration::from_secs(3), async {
            while let Some(result) = workers.join_next().await {
                result.unwrap();
            }
        })
        .await
        .unwrap();
        assert_eq!(pool.dials.load(std::sync::atomic::Ordering::Relaxed), 1);
        assert_eq!(pool.reused.load(std::sync::atomic::Ordering::Relaxed), 63);
    }

    #[tokio::test]
    async fn cancelled_dial_and_network_change_do_not_poison_pool() {
        let pool = GrpcPool::default();
        let opts = opts();
        let timed = tokio::time::timeout(
            Duration::from_millis(5),
            pool.open(0, &opts, std::future::pending),
        )
        .await;
        assert!(timed.is_err());
        let (client, _peer) = tokio::io::duplex(65536);
        let stale = pool
            .open(0, &opts, || async {
                pool.clear();
                Ok(Box::new(client) as Pipe)
            })
            .await;
        assert!(matches!(stale, Err(e) if e.kind() == io::ErrorKind::Interrupted));
        assert!(!pool.cached(0));
        let before = std::time::Instant::now();
        let (client, _server) = tokio::io::duplex(65536);
        let _pipe = pool
            .store_and_open(0, Box::new(client), &opts)
            .await
            .unwrap();
        pool.evict_before(0, before);
        assert!(pool.cached(0));
        assert!(pool.open(1, &opts, || async { Err(bad()) }).await.is_err());
        let deferred = pool
            .open(1, &opts, || async { panic!("duplicated failed dial") })
            .await;
        assert!(matches!(deferred, Err(e) if e.kind() == io::ErrorKind::WouldBlock));
    }

    #[test]
    fn gun_frame_roundtrip() {
        let payload = b"hello-grpc-tunnel";
        let frame = encode_gun_frame(payload);
        assert_eq!(frame[0], 0);
        let len = u32::from_be_bytes([frame[1], frame[2], frame[3], frame[4]]) as usize;
        assert_eq!(frame.len(), 5 + len);
        assert_eq!(frame[5], 0x0a);
        let (plen, n) = decode_varint(&frame[6..]).unwrap();
        assert_eq!(plen, payload.len());
        assert_eq!(&frame[6 + n..], payload);
    }

    #[tokio::test]
    async fn grpc_pool_reuses_single_h2_connection() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let server = tokio::spawn(async move {
            let mut h2_srv = h2::server::handshake(server_io).await.unwrap();
            let mut streams = 0usize;
            while let Some(Ok((req, mut respond))) = h2_srv.accept().await {
                streams += 1;
                tokio::spawn(async move {
                    let mut body = req.into_body();
                    let mut send = respond
                        .send_response(http::Response::new(()), false)
                        .unwrap();
                    while let Some(Ok(chunk)) = body.data().await {
                        let _ = body.flow_control().release_capacity(chunk.len());
                        send.send_data(chunk, false).unwrap();
                    }
                    let _ = send.send_data(Bytes::new(), true);
                });
                if streams == 2 {
                    break;
                }
            }
            let _ = h2_srv.accept().await;
            streams
        });

        let pool = GrpcPool::default();
        let opts = GrpcOptions {
            service_name: "GunService".into(),
            authority: "example.test".into(),
        };
        let mut s1 = pool
            .store_and_open(0, Box::new(client_io), &opts)
            .await
            .unwrap();
        let mut s2 = pool.try_open_cached(0, &opts).await.expect("cached H2");

        s1.write_all(b"stream-one").await.unwrap();
        s2.write_all(b"stream-two").await.unwrap();
        let mut b1 = [0u8; 10];
        let mut b2 = [0u8; 10];
        s1.read_exact(&mut b1).await.unwrap();
        s2.read_exact(&mut b2).await.unwrap();
        assert_eq!(&b1, b"stream-one");
        assert_eq!(&b2, b"stream-two");
        s1.shutdown().await.unwrap();
        s2.shutdown().await.unwrap();
        drop(s1);
        drop(s2);
        drop(pool);
        assert_eq!(server.await.unwrap(), 2);
    }
}
