use std::{
    io,
    net::SocketAddr,
    sync::atomic::{AtomicI32, Ordering::Relaxed},
};

extern "C" {
    fn hw_mac_owner(
        ip: *const u8,
        size: i32,
        port: i32,
        remote: i32,
        udp: i32,
        recent: i32,
        path: *mut u8,
        cap: i32,
    ) -> i32;
}

pub fn check_access() -> io::Result<()> {
    let socket = std::net::UdpSocket::bind("127.0.0.1:0")?;
    find(socket.local_addr()?, None, true)
        .map(|_| ())
        .ok_or_else(|| io::ErrorKind::PermissionDenied.into())
}

pub fn find(src: SocketAddr, remote: Option<u16>, udp: bool) -> Option<String> {
    static RECENT: AtomicI32 = AtomicI32::new(0);
    let bytes = match src.ip().to_canonical() {
        std::net::IpAddr::V4(ip) => ip.octets().to_vec(),
        std::net::IpAddr::V6(ip) => ip.octets().to_vec(),
    };
    let mut path = [0u8; 4096];
    // Only cache traversal order. Revalidate socket ownership on every lookup.
    let pid = unsafe {
        hw_mac_owner(
            bytes.as_ptr(),
            bytes.len() as i32,
            src.port().into(),
            remote.unwrap_or(0).into(),
            udp.into(),
            RECENT.load(Relaxed),
            path.as_mut_ptr(),
            path.len() as i32,
        )
    };
    if pid == 0 {
        return None;
    }
    RECENT.store(pid, Relaxed);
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
