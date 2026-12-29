//! System lookups shared by outbound transports. Explicit DNS upstreams never
//! consult this cache. Ports and listener-loop checks belong to each caller.
use crate::bad;
use std::{
    collections::HashMap,
    io,
    net::{IpAddr, SocketAddr},
    sync::{Arc, LazyLock, Mutex},
    time::{Duration, Instant},
};
use tokio::sync::OnceCell;

const CAPACITY: usize = 1024;
// getaddrinfo does not supply record TTLs. Wire DNS has its own TTL-aware cache.
const MAX_AGE: Duration = Duration::from_secs(30);

type Addresses = (Result<Vec<IpAddr>, io::ErrorKind>, Instant);
type Entry = Arc<OnceCell<Addresses>>;
static CACHE: LazyLock<Mutex<HashMap<(String, u32), Entry>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

pub fn cache_len() -> usize {
    CACHE.lock().unwrap().len()
}

// UDP connect asks the kernel to select a source address without transmitting.
pub fn sources() -> [Option<IpAddr>; 2] {
    [
        ("0.0.0.0:0", "192.0.2.1:443"),
        ("[::]:0", "[2001:db8::1]:443"),
    ]
    .map(|(local, remote)| {
        let socket = std::net::UdpSocket::bind(local).ok()?;
        socket.connect(remote).ok()?;
        Some(socket.local_addr().ok()?.ip())
    })
}

pub fn invalidate() {
    CACHE.lock().unwrap().clear();
}

fn entry(host: &str, interface: u32) -> Entry {
    let key = (host.to_ascii_lowercase(), interface);
    let mut map = CACHE.lock().unwrap();
    if let Some(cell) = map.get(&key) {
        if cell.get().is_none_or(|(_, until)| *until > Instant::now()) {
            return cell.clone();
        }
        map.remove(&key);
    }
    if map.len() >= CAPACITY {
        // Keep concurrent lookups coalesced and evict only one completed entry.
        let oldest = map
            .iter()
            .filter_map(|(key, cell)| cell.get().map(|(_, until)| (key, until)))
            .min_by_key(|(_, until)| *until)
            .map(|(key, _)| key.clone());
        if let Some(key) = oldest {
            map.remove(&key);
        } else {
            map.retain(|_, cell| Arc::strong_count(cell) > 1);
            if map.len() >= CAPACITY {
                return Arc::default();
            }
        }
    }
    map.entry(key).or_default().clone()
}

pub async fn lookup(host: &str, interface: u32) -> io::Result<(Vec<IpAddr>, u32, bool)> {
    let cell = entry(host, interface);
    let mut cached = true;
    let (addresses, expires) = cell
        .get_or_init(|| async {
            cached = false;
            let failed = |kind| (Err(kind), Instant::now() + Duration::from_secs(1));
            let resolved = match tokio::time::timeout(
                Duration::from_secs(3),
                tokio::net::lookup_host((host, 0)),
            )
            .await
            {
                Ok(Ok(items)) => items,
                Ok(Err(error)) => return failed(error.kind()),
                Err(_) => return failed(io::ErrorKind::TimedOut),
            };
            let mut ips = Vec::new();
            for address in resolved {
                if !ips.contains(&address.ip()) {
                    ips.push(address.ip());
                }
                if ips.len() == 16 {
                    break;
                }
            }
            if ips.is_empty() {
                return failed(io::ErrorKind::NotFound);
            }
            (Ok(ips), Instant::now() + MAX_AGE)
        })
        .await;
    let ttl = expires
        .saturating_duration_since(Instant::now())
        .as_secs()
        .max(1);
    Ok((addresses.clone()?, ttl as u32, cached))
}

fn allowed(addr: SocketAddr, local: u16) -> bool {
    let ip = addr.ip().to_canonical();
    addr.port() != local || !(ip.is_loopback() || ip.is_unspecified())
}

pub fn literal(host: &str, port: u16, local: u16) -> Option<io::Result<SocketAddr>> {
    let addr = SocketAddr::new(host.parse().ok()?, port);
    Some(allowed(addr, local).then_some(addr).ok_or_else(bad))
}

pub async fn candidates(
    host: &str,
    port: u16,
    local: u16,
    interface: u32,
) -> io::Result<Vec<SocketAddr>> {
    let (ips, _, _) = lookup(host, interface).await?;
    let mut ordered = Vec::with_capacity(4);
    let mut v4 = ips.iter().filter(|ip| ip.is_ipv4());
    let mut v6 = ips.iter().filter(|ip| ip.is_ipv6());
    while ordered.len() < 4 {
        let pair = [v4.next(), v6.next()];
        if pair == [None, None] {
            break;
        }
        for ip in pair.into_iter().flatten() {
            let addr = SocketAddr::new(*ip, port);
            if allowed(addr, local) && ordered.len() < 4 {
                ordered.push(addr);
            }
        }
    }
    if ordered.is_empty() {
        return Err(bad());
    }
    Ok(ordered)
}

pub async fn first(host: &str, port: u16, local: u16, interface: u32) -> io::Result<SocketAddr> {
    if let Some(addr) = literal(host, port, local) {
        return addr;
    }
    Ok(candidates(host, port, local, interface).await?[0])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn coalesce_across_ports_but_not_interfaces() {
        let (a, b) = tokio::join!(lookup("localhost", 9001), lookup("LOCALHOST", 9001));
        assert_ne!(a.unwrap().2, b.unwrap().2);
        assert!(!lookup("localhost", 9002).await.unwrap().2);
        assert_eq!(first("localhost", 443, 80, 9001).await.unwrap().port(), 443);
        assert!(first("localhost", 443, 443, 9001).await.is_err());
        assert!(first("::ffff:127.0.0.1", 443, 443, 9001).await.is_err());
    }
}
