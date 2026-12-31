//! RFC 1928 UDP ASSOCIATE with LRU flow eviction, burst buffering, and zero-alloc idle timers.
use crate::{
    bad, protocol,
    route::{Config, Exit},
    ConnMeta, Endpoint, Stats, Traffic,
};
use std::{
    collections::HashMap,
    io,
    net::SocketAddr,
    sync::{atomic::Ordering::Relaxed, Arc},
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpStream, UdpSocket},
    sync::mpsc,
    task::JoinSet,
};

const MAX_FLOWS_PER_ASSOC: usize = 256;
const FLOW_QUEUE_CAP: usize = 64;
const FLOW_IDLE_SECS: u64 = 60;

struct FlowEntry {
    tx: mpsc::Sender<Vec<u8>>,
    last_used: Instant,
}

struct Session {
    local: Arc<UdpSocket>,
    client: SocketAddr,
    header: Vec<u8>,
    stats: Arc<Stats>,
    id: u64,
    traffic: Arc<Traffic>,
}

impl Drop for Session {
    fn drop(&mut self) {
        self.stats.remove(self.id);
    }
}

impl Session {
    async fn relay(
        self,
        c: Arc<Config>,
        d: Endpoint,
        exit: Exit,
        rule: &'static str,
        first: Vec<u8>,
        mut rx: mpsc::Receiver<Vec<u8>>,
    ) -> io::Result<()> {
        let (socket, used, mut plan) = self.stats.dial_datagram(&c, &d, exit, rule).await?;
        if let Exit::Node(idx) = used {
            self.stats.update_chain(self.id, format!("N{idx}"));
        }
        // The opener is already owned by this task. Send it before allocating
        // the receive buffer or polling an encrypted response stream.
        if rx.is_closed() {
            return Ok(());
        }
        socket.send(&first).await?;
        self.stats.total.up.fetch_add(first.len() as u64, Relaxed);
        self.traffic.up.fetch_add(first.len() as u64, Relaxed);
        drop(first);
        // Reserve the SOCKS prefix once and receive into the final packet.
        let prefix = self.header.len();
        let mut buf = vec![0u8; prefix + 65536];
        buf[..prefix].copy_from_slice(&self.header);
        let idle = tokio::time::sleep(Duration::from_secs(FLOW_IDLE_SECS));
        tokio::pin!(idle);
        loop {
            let size = {
                let received = socket.recv(&mut buf[prefix..]);
                tokio::pin!(received);
                loop {
                    tokio::select! {
                        packet = rx.recv() => {
                            let Some(packet) = packet else { return Ok(()) };
                            let sent = socket.send_queued(&packet, Some(&mut rx)).await?;
                            self.stats.total.up.fetch_add(sent as u64, Relaxed);
                            self.traffic.up.fetch_add(sent as u64, Relaxed);
                            idle.as_mut().reset(tokio::time::Instant::now() + Duration::from_secs(FLOW_IDLE_SECS));
                        }
                        size = &mut received => {
                            idle.as_mut().reset(tokio::time::Instant::now() + Duration::from_secs(FLOW_IDLE_SECS));
                            break size?;
                        }
                        _ = &mut idle => return Ok(()),
                    }
                }
            };
            plan.delivered(&c, &d);
            if prefix + size <= 65507 {
                self.local.send_to(&buf[..prefix + size], self.client).await?;
                self.stats.total.down.fetch_add(size as u64, Relaxed);
                self.traffic.down.fetch_add(size as u64, Relaxed);
            }
        }
    }
}

async fn parse(data: &[u8]) -> io::Result<(Endpoint, usize)> {
    if data.len() < 10 || !data.starts_with(&[0, 0, 0]) {
        return Err(bad());
    }
    let mut body = &data[3..];
    let host = protocol::address(&mut body).await?;
    let port = body.read_u16().await?;
    Ok((Endpoint::new(&host, port)?, data.len() - body.len()))
}

pub async fn associate(
    mut control: BufReader<TcpStream>,
    peer: SocketAddr,
    requested: u16,
    c: Arc<Config>,
    stats: Arc<Stats>,
) -> io::Result<()> {
    let local = Arc::new(UdpSocket::bind("127.0.0.1:0").await?);
    let local_port = local.local_addr()?.port();
    let [hi, lo] = local_port.to_be_bytes();
    control
        .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, hi, lo])
        .await?;
    control.flush().await?;
    let mut pinned = requested;
    // Cache only the exact wire address. Fake-IP restoration and routing stay live.
    let mut last_address: Option<(Vec<u8>, Endpoint)> = None;
    let mut flows: HashMap<(Endpoint, Exit), FlowEntry> = HashMap::new();
    let mut tasks = JoinSet::new();
    let mut bytes = vec![0u8; 65536];
    loop {
        tokio::select! {
            _ = control.read_u8() => break,
            Some(_) = tasks.join_next() => {
                flows.retain(|_, f| !f.tx.is_closed());
            }
            packet = local.recv_from(&mut bytes) => {
                let (len, addr) = packet?;
                if addr.ip() != peer.ip() || (pinned != 0 && addr.port() != pinned) {
                    continue;
                }
                let (original, offset) = match &last_address {
                    Some((header, ep)) if bytes[..len].starts_with(header) => (ep.clone(), header.len()),
                    _ => {
                        let Ok((ep, n)) = parse(&bytes[..len]).await else { continue };
                        last_address = Some((bytes[..n].to_vec(), ep.clone()));
                        (ep, n)
                    }
                };
                if pinned == 0 {
                    pinned = addr.port();
                }
                let mut d = original.clone();
                if c.dns.restore(&mut d).is_err() {
                    continue;
                }
                let ((exit, rule, rule_index), proc_name) = c.route_packet_async(&d, true, addr, None).await;
                if exit == Exit::Reject {
                    stats.rejected.fetch_add(1, Relaxed);
                    continue;
                }
                if d.port == local_port && d.host == "127.0.0.1" {
                    continue;
                }
                let key = (original, exit);
                let now = Instant::now();
                let entry = if let Some(entry) = flows.get_mut(&key).filter(|f| !f.tx.is_closed()) {
                    entry
                } else {
                    flows.retain(|_, f| !f.tx.is_closed());
                    if flows.len() >= MAX_FLOWS_PER_ASSOC {
                        // Evict the least-recently-used flow instead of stalling new UDP sessions.
                        if let Some(oldest_key) = flows
                            .iter()
                            .min_by_key(|(_, f)| f.last_used)
                            .map(|(k, _)| k.clone())
                        {
                            flows.remove(&oldest_key);
                        }
                    }
                    let (tx, rx) = mpsc::channel(FLOW_QUEUE_CAP);
                    let id = stats.seq.fetch_add(1, Relaxed);
                    let traffic = Arc::new(Traffic::default());
                    let chain = exit.chain();
                    let meta = ConnMeta {
                        host: d.host.clone(),
                        dst_port: d.port,
                        src_ip: addr.ip().to_string(),
                        src_port: addr.port(),
                        network: "udp",
                        rule,
                        rule_index,
                        requested: exit,
                        chain,
                        process: match proc_name {
                            Some(owner) => owner,
                            None => c.owners.lookup(addr, None, false).await,
                        },
                    };
                    if !stats.insert(id, meta, traffic.clone()) {
                        continue;
                    }
                    let session = Session {
                        local: local.clone(),
                        client: addr,
                        header: bytes[..offset].to_vec(),
                        stats: stats.clone(),
                        id,
                        traffic,
                    };
                    let first = bytes[offset..len].to_vec();
                    tasks.spawn(session.relay(c.clone(), d, exit, rule, first, rx));
                    flows.insert(key, FlowEntry { tx, last_used: now });
                    continue;
                };
                entry.last_used = now;
                match entry.tx.try_reserve() {
                    Ok(slot) => slot.send(bytes[offset..len].to_vec()),
                    Err(_) => { stats.udp_drops.fetch_add(1, Relaxed); }
                };
            }
        }
    }
    tasks.shutdown().await;
    Ok(())
}
