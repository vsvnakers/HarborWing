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

#[derive(Default)]
pub struct GrpcPool {
    slots: Arc<StdMutex<HashMap<usize, Client>>>,
}

impl GrpcPool {
    #[cfg(test)]
    pub fn cached(&self, index: usize) -> bool {
        self.slots.lock().unwrap().contains_key(&index)
    }

    pub fn clear(&self) {
        self.slots.lock().unwrap().clear();
    }

    pub fn evict(&self, index: usize) {
        self.slots.lock().unwrap().remove(&index);
    }

    fn remove_current(slots: &StdMutex<HashMap<usize, Client>>, index: usize, old: &Client) {
        let mut map = slots.lock().unwrap();
        if map.get(&index).is_some_and(|cur| Arc::ptr_eq(cur, old)) {
            map.remove(&index);
        }
    }

    pub async fn try_open_cached(&self, node_idx: usize, opts: &GrpcOptions) -> Option<Pipe> {
        let cached = self.slots.lock().unwrap().get(&node_idx)?.clone();
        if let Ok(mut ready) = (*cached).clone().ready().await {
            if let Ok(stream) = open_stream_on(&mut ready, opts, None) {
                return Some(stream);
            }
        }
        Self::remove_current(&self.slots, node_idx, &cached);
        None
    }

    pub async fn store_and_open(
        &self,
        node_idx: usize,
        pipe: Pipe,
        opts: &GrpcOptions,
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
        self.slots.lock().unwrap().insert(node_idx, client.clone());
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

fn encode_gun_frame(payload: &[u8]) -> Bytes {
    let mut proto = BytesMut::with_capacity(16 + payload.len());
    proto.put_u8(0x0a); // field 1, length-delimited
    encode_varint(payload.len(), &mut proto);
    let msg_len = proto.len() + payload.len();
    let mut frame = BytesMut::with_capacity(5 + msg_len);
    frame.put_u8(0x00); // uncompressed gRPC frame
    frame.put_u32(msg_len as u32);
    frame.extend_from_slice(&proto);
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
                        if mp + len > msg.len() {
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
                    this.eof = true;
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Some(Err(_))) => return Poll::Ready(Err(bad())),
                Poll::Ready(Some(Ok(chunk))) => {
                    let len = chunk.len();
                    this.raw.extend_from_slice(&chunk);
                    let _ = recv.flow_control().release_capacity(len);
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
        let frame = encode_gun_frame(&buf[..n]);
        this.send.reserve_capacity(frame.len());
        match this.send.poll_capacity(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(None) => {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "grpc send closed",
                )));
            }
            Poll::Ready(Some(Err(_))) => return Poll::Ready(Err(bad())),
            Poll::Ready(Some(Ok(avail))) => {
                if avail >= frame.len() {
                    this.send.send_data(frame, false).map_err(|_| bad())?;
                    return Poll::Ready(Ok(n));
                }
                // Send smaller slice that fits available HTTP/2 window
                let max_payload = avail.saturating_sub(16).max(1).min(n);
                let small = encode_gun_frame(&buf[..max_payload]);
                this.send.send_data(small, false).map_err(|_| bad())?;
                Poll::Ready(Ok(max_payload))
            }
        }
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
