use super::Query;
use std::{
    collections::HashMap,
    io,
    net::IpAddr,
    sync::atomic::{AtomicI32, Ordering::Relaxed},
};

#[repr(C)]
struct Row {
    ip: [u8; 16],
    peer: [u8; 16],
    port: u16,
    remote: u16,
    size: u8,
    udp: u8,
    pid: i32,
}

extern "C" {
    fn hw_mac_owners(rows: *mut Row, count: i32, recent: i32);
    fn proc_pidpath(pid: i32, path: *mut u8, capacity: u32) -> i32;
}

pub fn check_access() -> io::Result<()> {
    let socket = std::net::UdpSocket::bind("127.0.0.1:0")?;
    let query = Query {
        src: socket.local_addr()?,
        peer: None,
    };
    batch(&[query])
        .pop()
        .flatten()
        .map(|_| ())
        .ok_or_else(|| io::ErrorKind::PermissionDenied.into())
}

fn bytes(ip: IpAddr) -> [u8; 16] {
    match ip.to_canonical() {
        IpAddr::V4(ip) => {
            let mut out = [0; 16];
            out[..4].copy_from_slice(&ip.octets());
            out
        }
        IpAddr::V6(ip) => ip.octets(),
    }
}

fn executable(pid: i32) -> Option<String> {
    let mut path = [0u8; 4096];
    if unsafe { proc_pidpath(pid, path.as_mut_ptr(), path.len() as u32) } <= 0 {
        return None;
    }
    let path = std::ffi::CStr::from_bytes_until_nul(&path)
        .ok()?
        .to_str()
        .ok()?;
    Some(
        std::path::Path::new(path)
            .file_name()?
            .to_str()?
            .to_lowercase(),
    )
}

pub(super) fn batch(queries: &[Query]) -> Vec<Option<String>> {
    // Cache only traversal order between batches. Never cache a socket owner.
    static RECENT: AtomicI32 = AtomicI32::new(0);
    let mut rows: Vec<_> = queries
        .iter()
        .map(|q| Row {
            ip: bytes(q.src.ip()),
            peer: q.peer.map(|a| bytes(a.ip())).unwrap_or_default(),
            port: q.src.port(),
            remote: q.peer.map(|a| a.port()).unwrap_or_default(),
            size: if q.src.ip().to_canonical().is_ipv4() {
                4
            } else {
                16
            },
            udp: q.peer.is_none() as u8,
            pid: 0,
        })
        .collect();
    unsafe { hw_mac_owners(rows.as_mut_ptr(), rows.len() as i32, RECENT.load(Relaxed)) };
    let mut names = HashMap::new();
    rows.into_iter()
        .map(|row| {
            if row.pid <= 0 {
                return None;
            }
            RECENT.store(row.pid, Relaxed);
            names
                .entry(row.pid)
                .or_insert_with(|| executable(row.pid))
                .clone()
        })
        .collect()
}
