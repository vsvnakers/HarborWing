//! System lookups shared by outbound transports. Explicit DNS upstreams never
//! consult this cache. Ports and listener-loop checks belong to each caller.
use crate::bad;
use futures_util::stream::{FuturesUnordered, StreamExt};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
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
// Quality belongs to a DNS generation. A network change retires all its scores.
#[derive(Default)]
struct Records {
    values: OnceCell<Addresses>,
    scores: Mutex<HashMap<(SocketAddr, bool), AddressScore>>,
}
struct AddressScore {
    rtt: u64,
    failures: u8,
    until: Instant,
}
type Entry = Arc<Records>;
pub static RECOVERED: AtomicU64 = AtomicU64::new(0);
pub static REFRESHED: AtomicU64 = AtomicU64::new(0);
pub static V4_WINS: AtomicU64 = AtomicU64::new(0);
pub static V6_WINS: AtomicU64 = AtomicU64::new(0);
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
        if cell
            .values
            .get()
            .is_none_or(|(_, until)| *until > Instant::now())
        {
            return cell.clone();
        }
        map.remove(&key);
    }
    if map.len() >= CAPACITY {
        // Keep concurrent lookups coalesced and evict only one completed entry.
        let oldest = map
            .iter()
            .filter_map(|(key, cell)| cell.values.get().map(|(_, until)| (key, until)))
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
    resolve(host, &entry(host, interface)).await
}

async fn resolve(host: &str, cell: &Entry) -> io::Result<(Vec<IpAddr>, u32, bool)> {
    let mut cached = true;
    let (addresses, expires) = cell
        .values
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

fn ordered(
    ips: &[IpAddr],
    port: u16,
    local: u16,
    cell: &Entry,
    quic: bool,
) -> io::Result<Vec<SocketAddr>> {
    let mut addresses = Vec::with_capacity(ips.len());
    let mut v4 = ips.iter().filter(|ip| ip.is_ipv4());
    let mut v6 = ips.iter().filter(|ip| ip.is_ipv6());
    loop {
        let pair = [v4.next(), v6.next()];
        if pair == [None, None] {
            break;
        }
        for ip in pair.into_iter().flatten() {
            let addr = SocketAddr::new(*ip, port);
            if allowed(addr, local) {
                addresses.push(addr);
            }
        }
    }
    if addresses.is_empty() {
        return Err(bad());
    }
    let now = Instant::now();
    let scores = cell.scores.lock().unwrap();
    addresses.sort_by_key(|a| match scores.get(&(*a, quic)) {
        Some(s) if s.failures > 0 && now < s.until => (2, s.failures as u64),
        Some(s) if s.failures == 0 => (0, s.rtt),
        _ => (1, 0),
    });
    Ok(addresses)
}

fn record(cell: &Entry, addr: SocketAddr, quic: bool, ok: bool, elapsed: Duration) {
    let mut scores = cell.scores.lock().unwrap();
    let key = (addr, quic);
    if scores.len() >= 64 && !scores.contains_key(&key) {
        return;
    }
    let now = Instant::now();
    let score = scores.entry(key).or_insert(AddressScore {
        rtt: 0,
        failures: 0,
        until: now,
    });
    if ok {
        let ms = elapsed.as_millis().max(1) as u64;
        score.rtt = if score.rtt == 0 {
            ms
        } else {
            (3 * score.rtt + ms) / 4
        };
        score.failures = 0;
    } else if score.until <= now {
        score.failures = (score.failures + 1).min(4);
        score.until = now + Duration::from_secs(1 << score.failures);
    }
}

// Only replace the generation we used. Concurrent losers join its successor.
fn refresh(host: &str, interface: u32, old: &Entry) -> Option<Entry> {
    let key = (host.to_ascii_lowercase(), interface);
    let mut map = CACHE.lock().unwrap();
    let slot = map.get_mut(&key)?;
    if Arc::ptr_eq(slot, old) {
        let (_, expires) = old.values.get()?;
        if *expires > Instant::now() + MAX_AGE - Duration::from_secs(5) {
            return None;
        }
        *slot = Arc::default();
        REFRESHED.fetch_add(1, Relaxed);
    }
    Some(slot.clone())
}

// Borrowed futures let us cancel every loser on return, including on outer budget expiry.
// Only connection establishment races; no application payload is replayed.
pub async fn race<T, F, Fut>(
    host: &str,
    port: u16,
    local: u16,
    interface: u32,
    quic: bool,
    dial: F,
) -> io::Result<T>
where
    F: Fn(SocketAddr) -> Fut,
    Fut: std::future::Future<Output = io::Result<T>>,
{
    if let Some(addr) = literal(host, port, local) {
        return dial(addr?).await;
    }
    let mut cell = entry(host, interface);
    let mut last = bad();
    for round in 0..2 {
        let (ips, _, cached) = resolve(host, &cell).await?;
        let list = ordered(&ips, port, local, &cell, quic)?;
        let mut running = FuturesUnordered::new();
        let mut next = 0;
        let mut stagger = tokio::time::Instant::now();
        while next < list.len() || !running.is_empty() {
            if next < list.len()
                && (running.is_empty()
                    || (running.len() < 2 && stagger <= tokio::time::Instant::now()))
            {
                let index = next;
                let addr = list[index];
                next += 1;
                let job = dial(addr);
                let more = next < list.len();
                running.push(async move {
                    let start = Instant::now();
                    let result = if more {
                        tokio::time::timeout(Duration::from_millis(1800), job)
                            .await
                            .unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into()))
                    } else {
                        job.await
                    };
                    (index, start.elapsed(), result)
                });
                stagger = tokio::time::Instant::now() + Duration::from_millis(150);
            }
            tokio::select! {
                biased;
                Some((i, elapsed, result)) = running.next() => {
                    let addr = list[i];
                    match result {
                        Ok(value) => {
                            record(&cell, addr, quic, true, elapsed);
                            if i > 0 || round > 0 { RECOVERED.fetch_add(1, Relaxed); }
                            (if addr.is_ipv4() { &V4_WINS } else { &V6_WINS }).fetch_add(1, Relaxed);
                            return Ok(value);
                        }
                        Err(err) => {
                            use io::ErrorKind::*;
                            if matches!(err.kind(), PermissionDenied | InvalidInput | InvalidData | Interrupted | OutOfMemory | WouldBlock) { return Err(err); }
                            record(&cell, addr, quic, false, elapsed);
                            last = err;
                            stagger = tokio::time::Instant::now();
                        }
                    }
                }
                _ = tokio::time::sleep_until(stagger), if next < list.len() && running.len() < 2 => {}
            }
        }
        if round != 0 || !cached {
            break;
        }
        let Some(fresh) = refresh(host, interface, &cell) else {
            break;
        };
        cell = fresh;
    }
    Err(last)
}

pub async fn first(host: &str, port: u16, local: u16, interface: u32) -> io::Result<SocketAddr> {
    if let Some(addr) = literal(host, port, local) {
        return addr;
    }
    let cell = entry(host, interface);
    let (ips, _, _) = resolve(host, &cell).await?;
    Ok(ordered(&ips, port, local, &cell, false)?[0])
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

    fn seed(host: &str, ips: &[&str], age: u64) -> Entry {
        let cell = entry(host, 9876);
        let values = ips.iter().map(|ip| ip.parse().unwrap()).collect();
        cell.values
            .set((
                Ok(values),
                Instant::now() + MAX_AGE - Duration::from_secs(age),
            ))
            .unwrap();
        cell
    }

    #[tokio::test]
    async fn fifth_address_is_reachable_and_stays_preferred() {
        let host = "five.example";
        seed(
            host,
            &[
                "192.0.2.1",
                "192.0.2.2",
                "192.0.2.3",
                "192.0.2.4",
                "192.0.2.5",
            ],
            0,
        );
        let tries = AtomicU64::new(0);
        for expected in [5, 6] {
            let ip = race(host, 443, 0, 9876, false, |a| {
                tries.fetch_add(1, Relaxed);
                async move {
                    if a.ip().to_string() == "192.0.2.5" {
                        Ok(a.ip())
                    } else {
                        Err(io::ErrorKind::ConnectionRefused.into())
                    }
                }
            })
            .await
            .unwrap();
            assert_eq!(ip.to_string(), "192.0.2.5");
            assert_eq!(tries.load(Relaxed), expected);
        }
    }

    #[tokio::test]
    async fn stalled_first_address_cancels_on_sibling_success() {
        let host = "dual.example";
        seed(host, &["192.0.2.1", "2001:db8::1", "192.0.2.2"], 0);
        let slots = tokio::sync::Semaphore::new(2);
        let result = tokio::time::timeout(
            Duration::from_secs(1),
            race(host, 443, 0, 9876, true, |addr| {
                let permit = slots.try_acquire().unwrap();
                async move {
                    let _hold = permit;
                    if addr.is_ipv4() {
                        std::future::pending::<()>().await;
                    }
                    Ok(addr)
                }
            }),
        )
        .await
        .unwrap()
        .unwrap();
        assert!(result.is_ipv6());
        assert_eq!(slots.available_permits(), 2);
    }

    #[test]
    fn stale_dns_refresh_coalesces_and_is_rate_limited() {
        let host = "stale.example";
        let old = seed(host, &["192.0.2.1"], 8);
        let replacement = refresh(host, 9876, &old).unwrap();
        assert!(!Arc::ptr_eq(&old, &replacement));
        assert!(Arc::ptr_eq(
            &replacement,
            &refresh(host, 9876, &old).unwrap()
        ));
        seed(host, &["192.0.2.2"], 0);
        assert!(refresh(host, 9876, &replacement).is_none());
    }
}
