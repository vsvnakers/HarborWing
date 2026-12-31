//! Per-core, bounded socket attribution. Routing rules await an answer. Monitoring
//! can only update the specific flow which requested a lookup, never its route.
use std::{
    net::SocketAddr,
    sync::{Arc, OnceLock},
};

#[derive(Clone, Debug, Default)]
pub(crate) struct Owner(Arc<OnceLock<String>>);

impl Owner {
    #[cfg(test)]
    pub fn known(name: &str) -> Self {
        Self(Arc::new(OnceLock::from(name.to_string())))
    }

    pub fn name(&self) -> Option<&String> {
        self.0.get()
    }
}

#[derive(Default)]
pub(crate) struct Resolver {
    #[cfg(any(windows, target_os = "macos"))]
    worker: OnceLock<tokio::sync::mpsc::Sender<Job>>,
}

#[cfg(any(windows, target_os = "macos"))]
#[derive(Clone, Copy)]
struct Query {
    src: SocketAddr,
    // TCP requires the exact remote endpoint. UDP sockets may be unconnected.
    peer: Option<SocketAddr>,
}

#[cfg(any(windows, target_os = "macos"))]
struct Job {
    query: Query,
    owner: std::sync::Weak<OnceLock<String>>,
    done: Option<tokio::sync::oneshot::Sender<()>>,
    issued: std::time::Instant,
}

#[cfg(any(windows, target_os = "macos"))]
async fn worker(mut rx: tokio::sync::mpsc::Receiver<Job>) {
    while let Some(first) = rx.recv().await {
        let mut jobs = vec![first];
        // On Windows an owner lookup snapshots a whole socket table. Coalesce
        // monitoring bursts, but dispatch a routing query as soon as it arrives.
        #[cfg(windows)]
        if jobs[0].done.is_none() {
            let deadline = tokio::time::Instant::now() + std::time::Duration::from_millis(2);
            while jobs.len() < 128 {
                let Ok(Some(job)) = tokio::time::timeout_at(deadline, rx.recv()).await else {
                    break;
                };
                let required = job.done.is_some();
                jobs.push(job);
                if required {
                    break;
                }
            }
        }
        #[cfg(not(windows))]
        tokio::task::yield_now().await;
        while jobs.len() < 128 {
            let Ok(job) = rx.try_recv() else { break };
            jobs.push(job);
        }
        let _ = tokio::task::spawn_blocking(move || {
            jobs.retain(|j| {
                j.owner.strong_count() != 0
                    && (j.done.is_some()
                        || j.issued.elapsed() < std::time::Duration::from_millis(100))
            });
            if jobs.is_empty() {
                return;
            }
            let queries: Vec<_> = jobs.iter().map(|j| j.query).collect();
            for (job, name) in jobs.into_iter().zip(imp::batch(&queries)) {
                if let (Some(slot), Some(value)) = (job.owner.upgrade(), name) {
                    let _ = slot.set(value);
                }
                if let Some(done) = job.done {
                    let _ = done.send(());
                }
            }
        })
        .await;
    }
}

impl Resolver {
    #[cfg(any(windows, target_os = "macos"))]
    pub async fn lookup(&self, src: SocketAddr, peer: Option<SocketAddr>, required: bool) -> Owner {
        let tx = self.worker.get_or_init(|| {
            let (tx, rx) = tokio::sync::mpsc::channel(512);
            tokio::spawn(worker(rx));
            tx
        });
        let owner = Owner::default();
        let mut job = Job {
            query: Query { src, peer },
            owner: Arc::downgrade(&owner.0),
            issued: std::time::Instant::now(),
            done: None,
        };
        if required {
            let (done, wait) = tokio::sync::oneshot::channel();
            job.done = Some(done);
            if tx.send(job).await.is_ok() {
                let _ = wait.await;
            }
        } else {
            let _ = tx.try_send(job);
        }
        owner
    }

    #[cfg(not(any(windows, target_os = "macos")))]
    pub async fn lookup(&self, _: SocketAddr, _: Option<SocketAddr>, _: bool) -> Owner {
        Owner::default()
    }
}

#[cfg(windows)]
mod imp {
    use super::Query;
    use std::{
        collections::HashMap,
        net::{IpAddr, Ipv4Addr, SocketAddr},
    };
    use windows_sys::Win32::{
        Foundation::{CloseHandle, ERROR_INSUFFICIENT_BUFFER, NO_ERROR},
        NetworkManagement::IpHelper::{
            GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCPROW_OWNER_PID,
            MIB_UDP6ROW_OWNER_PID, MIB_UDPROW_OWNER_PID, TCP_TABLE_OWNER_PID_ALL,
            UDP_TABLE_OWNER_PID,
        },
        Networking::WinSock::{AF_INET, AF_INET6},
        System::Threading::{
            OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION,
        },
    };

    pub fn check_access() -> std::io::Result<()> {
        // Probe required table sizes only. No process records leave the core.
        let mut size = 0;
        let tcp = unsafe {
            GetExtendedTcpTable(
                std::ptr::null_mut(),
                &mut size,
                0,
                AF_INET as u32,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            )
        };
        size = 0;
        let udp = unsafe {
            GetExtendedUdpTable(
                std::ptr::null_mut(),
                &mut size,
                0,
                AF_INET as u32,
                UDP_TABLE_OWNER_PID,
                0,
            )
        };
        for status in [tcp, udp] {
            if status != ERROR_INSUFFICIENT_BUFFER && status != NO_ERROR {
                return Err(std::io::Error::from_raw_os_error(status as i32));
            }
        }
        Ok(())
    }

    fn executable(pid: u32) -> Option<String> {
        unsafe {
            let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if handle.is_null() {
                return None;
            }
            let mut buf = [0u16; 1024];
            let mut size = buf.len() as u32;
            let ok = QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &mut size);
            CloseHandle(handle);
            if ok == 0 || size == 0 {
                return None;
            }
            let full = String::from_utf16_lossy(&buf[..size as usize]);
            let base = full.rsplit(['\\', '/']).next()?.to_lowercase();
            (!base.is_empty()).then_some(base)
        }
    }

    type Table = HashMap<(SocketAddr, Option<SocketAddr>), u32>;

    fn snapshot(v4: bool, udp: bool) -> Table {
        let family = if v4 { AF_INET } else { AF_INET6 } as u32;
        let fetch = |ptr, size| unsafe {
            if udp {
                GetExtendedUdpTable(ptr, size, 0, family, UDP_TABLE_OWNER_PID, 0)
            } else {
                GetExtendedTcpTable(ptr, size, 0, family, TCP_TABLE_OWNER_PID_ALL, 0)
            }
        };
        let mut table = Table::new();
        let mut size = 0;
        if !matches!(
            fetch(std::ptr::null_mut(), &mut size),
            ERROR_INSUFFICIENT_BUFFER | NO_ERROR
        ) || size > 64 * 1024 * 1024
        {
            return table;
        }
        size += 4096;
        let mut data = vec![0u32; (size as usize).div_ceil(4)];
        if fetch(data.as_mut_ptr().cast(), &mut size) != NO_ERROR {
            return table;
        }
        let mut add = |src, peer, pid| {
            let entry = table.entry((src, peer)).or_insert(pid);
            if *entry != pid {
                *entry = 0;
            }
        };
        let v4_addr = |ip: u32, port| {
            SocketAddr::new(
                IpAddr::V4(Ipv4Addr::from(ip.to_ne_bytes())),
                u16::from_be(port as u16),
            )
        };
        let v6_addr =
            |ip: [u8; 16], port| SocketAddr::new(IpAddr::from(ip), u16::from_be(port as u16));
        // All four OWNER_PID row layouts have 32-bit alignment and a DWORD count.
        macro_rules! rows {
            ($kind:ty, $row:ident, $body:block) => {{
                let available = (size as usize).min(data.len() * 4).saturating_sub(4);
                let count = (data[0] as usize).min(available / std::mem::size_of::<$kind>());
                for i in 0..count {
                    let $row = unsafe { &*data[1..].as_ptr().cast::<$kind>().add(i) };
                    $body
                }
            }};
        }
        match (v4, udp) {
            (true, false) => rows!(MIB_TCPROW_OWNER_PID, r, {
                if r.dwState != 11 && r.dwOwningPid != 0 {
                    add(
                        v4_addr(r.dwLocalAddr, r.dwLocalPort),
                        Some(v4_addr(r.dwRemoteAddr, r.dwRemotePort)),
                        r.dwOwningPid,
                    );
                }
            }),
            (false, false) => rows!(MIB_TCP6ROW_OWNER_PID, r, {
                if r.dwState != 11 && r.dwOwningPid != 0 {
                    add(
                        v6_addr(r.ucLocalAddr, r.dwLocalPort),
                        Some(v6_addr(r.ucRemoteAddr, r.dwRemotePort)),
                        r.dwOwningPid,
                    );
                }
            }),
            (true, true) => rows!(MIB_UDPROW_OWNER_PID, r, {
                add(v4_addr(r.dwLocalAddr, r.dwLocalPort), None, r.dwOwningPid);
            }),
            (false, true) => rows!(MIB_UDP6ROW_OWNER_PID, r, {
                add(v6_addr(r.ucLocalAddr, r.dwLocalPort), None, r.dwOwningPid);
            }),
        }
        table
    }

    pub(super) fn batch(queries: &[Query]) -> Vec<Option<String>> {
        let mut tables = HashMap::new();
        let mut names = HashMap::new();
        queries
            .iter()
            .map(|q| {
                let v4 = q.src.is_ipv4();
                let udp = q.peer.is_none();
                let table = tables.entry((v4, udp)).or_insert_with(|| snapshot(v4, udp));
                let plain = |a: SocketAddr| SocketAddr::new(a.ip(), a.port());
                let mut pid = table.get(&(plain(q.src), q.peer.map(plain))).copied();
                if udp {
                    let any = if v4 {
                        IpAddr::from([0; 4])
                    } else {
                        IpAddr::from([0; 16])
                    };
                    if let Some(&wildcard) = table.get(&(SocketAddr::new(any, q.src.port()), None))
                    {
                        if pid.is_some_and(|n| n != wildcard) {
                            return None;
                        }
                        pid = Some(wildcard);
                    }
                }
                let pid = pid.filter(|&n| n != 0)?;
                names.entry(pid).or_insert_with(|| executable(pid)).clone()
            })
            .collect()
    }
}

#[cfg(target_os = "macos")]
#[path = "process_macos.rs"]
mod imp;

#[cfg(any(windows, target_os = "macos"))]
pub use imp::check_access;

#[cfg(not(any(windows, target_os = "macos")))]
pub fn check_access() -> std::io::Result<()> {
    Err(std::io::ErrorKind::Unsupported.into())
}

#[cfg(all(test, any(windows, target_os = "macos")))]
mod tests {
    use super::*;

    #[tokio::test]
    async fn batched_owners_match_exact_peers_and_never_share_result_slots() {
        if check_access().is_err() {
            return;
        }
        let resolver = Resolver::default();
        let srv = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let peer = srv.local_addr().unwrap();
        let mut sockets = Vec::new();
        for _ in 0..32 {
            let client = tokio::net::TcpStream::connect(peer).await.unwrap();
            let (accepted, _) = srv.accept().await.unwrap();
            sockets.push((client, accepted));
        }
        let mut observations = Vec::new();
        for (client, _) in &sockets {
            observations.push(
                resolver
                    .lookup(client.local_addr().unwrap(), Some(peer), false)
                    .await,
            );
        }
        // A mandatory lookup is queued after the monitor requests and drains the batch.
        let mut other = peer;
        other.set_ip("127.0.0.2".parse().unwrap());
        let missing = resolver
            .lookup(sockets[0].0.local_addr().unwrap(), Some(other), true)
            .await;
        assert!(missing.name().is_none());
        let expected = std::env::current_exe()
            .unwrap()
            .file_name()
            .unwrap()
            .to_string_lossy()
            .to_lowercase();
        assert!(observations
            .iter()
            .all(|owner| owner.name() == Some(&expected)));
    }

    #[tokio::test]
    async fn resolves_own_tcp_and_udp_process_name() {
        let resolver = Resolver::default();
        if let Err(err) = check_access() {
            assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
            assert!(resolver
                .lookup("127.0.0.1:0".parse().unwrap(), None, true)
                .await
                .name()
                .is_none());
            eprintln!("Process table access denied, live owner lookup unavailable");
            return;
        }
        let srv = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = srv.local_addr().unwrap().port();
        let cli = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .unwrap();
        let (_accepted, _) = srv.accept().await.unwrap();
        let src = cli.local_addr().unwrap();
        let name = resolver
            .lookup(src, Some(srv.local_addr().unwrap()), true)
            .await
            .name()
            .cloned()
            .expect("tcp owner process");
        assert!(
            !cfg!(windows) || name.ends_with(".exe"),
            "unexpected process name: {name}"
        );

        let udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let uaddr = udp.local_addr().unwrap();
        let uname = resolver
            .lookup(uaddr, None, true)
            .await
            .name()
            .cloned()
            .expect("udp owner process");
        assert_eq!(uname, name);
        assert_eq!(
            uname,
            std::env::current_exe()
                .unwrap()
                .file_name()
                .unwrap()
                .to_string_lossy()
                .to_lowercase()
        );
    }
}
