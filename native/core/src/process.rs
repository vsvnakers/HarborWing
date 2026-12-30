//! Fast local owning-process lookup for `PROCESS-NAME` routing rules.
//! Only invoked when at least one `PROCESS-NAME` rule is configured.
use std::net::SocketAddr;

#[cfg(windows)]
mod imp {
    use std::{
        collections::HashMap,
        net::{IpAddr, SocketAddr},
        sync::{Mutex, OnceLock},
        time::{Duration, Instant},
    };
    use windows_sys::Win32::{
        Foundation::{CloseHandle, ERROR_INSUFFICIENT_BUFFER, NO_ERROR},
        NetworkManagement::IpHelper::{
            GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCP6ROW_OWNER_PID,
            MIB_TCP6TABLE_OWNER_PID, MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID,
            MIB_UDP6ROW_OWNER_PID, MIB_UDP6TABLE_OWNER_PID, MIB_UDPROW_OWNER_PID,
            MIB_UDPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_ALL, UDP_TABLE_OWNER_PID,
        },
        Networking::WinSock::{AF_INET, AF_INET6},
        System::Threading::{OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION},
    };

    pub fn check_access() -> std::io::Result<()> {
        // Probe required table sizes only. No process records leave the core.
        let mut size = 0;
        let tcp = unsafe {
            GetExtendedTcpTable(std::ptr::null_mut(), &mut size, 0, AF_INET as u32, TCP_TABLE_OWNER_PID_ALL, 0)
        };
        size = 0;
        let udp = unsafe {
            GetExtendedUdpTable(std::ptr::null_mut(), &mut size, 0, AF_INET as u32, UDP_TABLE_OWNER_PID, 0)
        };
        for status in [tcp, udp] {
            if status != ERROR_INSUFFICIENT_BUFFER && status != NO_ERROR {
                return Err(std::io::Error::from_raw_os_error(status as i32));
            }
        }
        Ok(())
    }

    const PID_CACHE_TTL: Duration = Duration::from_secs(5);
    const MAX_PID_CACHE: usize = 512;

    fn pid_cache() -> &'static Mutex<HashMap<u32, (String, Instant)>> {
        static CACHE: OnceLock<Mutex<HashMap<u32, (String, Instant)>>> = OnceLock::new();
        CACHE.get_or_init(|| Mutex::new(HashMap::new()))
    }

    fn pid_to_name(pid: u32) -> Option<String> {
        if pid == 0 {
            return None;
        }
        let now = Instant::now();
        {
            let cache = pid_cache().lock().unwrap();
            if let Some((name, ts)) = cache.get(&pid) {
                if now.duration_since(*ts) < PID_CACHE_TTL {
                    return Some(name.clone());
                }
            }
        }
        let name = unsafe {
            let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if handle.is_null() {
                return None;
            }
            let mut buf = [0u16; 512];
            let mut size = buf.len() as u32;
            let ok = QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &mut size);
            CloseHandle(handle);
            if ok == 0 || size == 0 {
                return None;
            }
            let full = String::from_utf16_lossy(&buf[..size as usize]);
            let base = full
                .rsplit(['\\', '/'])
                .next()
                .unwrap_or(&full)
                .to_ascii_lowercase();
            if base.is_empty() {
                return None;
            }
            base
        };
        let mut cache = pid_cache().lock().unwrap();
        if cache.len() >= MAX_PID_CACHE {
            cache.retain(|_, (_, ts)| now.duration_since(*ts) < PID_CACHE_TTL);
            if cache.len() >= MAX_PID_CACHE {
                cache.clear();
            }
        }
        cache.insert(pid, (name.clone(), now));
        Some(name)
    }

    fn lookup_tcp_v4(src_ip: [u8; 4], src_port: u16, dst_port: Option<u16>) -> Option<u32> {
        let target_ip = u32::from_ne_bytes(src_ip);
        let target_port = src_port.to_be() as u32;
        let target_rport = dst_port.map(|p| p.to_be() as u32);
        let mut size: u32 = 0;
        let st = unsafe {
            GetExtendedTcpTable(
                std::ptr::null_mut(),
                &mut size,
                0,
                AF_INET as u32,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            )
        };
        if st != ERROR_INSUFFICIENT_BUFFER && st != NO_ERROR {
            return None;
        }
        let mut buf = vec![0u8; (size as usize).saturating_add(4096)];
        let mut actual = buf.len() as u32;
        let st = unsafe {
            GetExtendedTcpTable(
                buf.as_mut_ptr().cast(),
                &mut actual,
                0,
                AF_INET as u32,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            )
        };
        if st != NO_ERROR || actual < std::mem::size_of::<MIB_TCPTABLE_OWNER_PID>() as u32 {
            return None;
        }
        let table = unsafe { &*(buf.as_ptr() as *const MIB_TCPTABLE_OWNER_PID) };
        let count = table.dwNumEntries as usize;
        let rows_ptr = table.table.as_ptr();
        let max_rows = (actual as usize).saturating_sub(4) / std::mem::size_of::<MIB_TCPROW_OWNER_PID>();
        let n = count.min(max_rows);
        for i in 0..n {
            let row = unsafe { &*rows_ptr.add(i) };
            if (row.dwLocalPort & 0xffff) == target_port
                && (row.dwLocalAddr == target_ip || row.dwLocalAddr == 0)
                && target_rport.map_or(true, |rp| (row.dwRemotePort & 0xffff) == rp)
            {
                return Some(row.dwOwningPid);
            }
        }
        None
    }

    fn lookup_tcp_v6(src_ip: [u8; 16], src_port: u16, dst_port: Option<u16>) -> Option<u32> {
        let target_port = src_port.to_be() as u32;
        let target_rport = dst_port.map(|p| p.to_be() as u32);
        let mut size: u32 = 0;
        let st = unsafe {
            GetExtendedTcpTable(
                std::ptr::null_mut(),
                &mut size,
                0,
                AF_INET6 as u32,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            )
        };
        if st != ERROR_INSUFFICIENT_BUFFER && st != NO_ERROR {
            return None;
        }
        let mut buf = vec![0u8; (size as usize).saturating_add(4096)];
        let mut actual = buf.len() as u32;
        let st = unsafe {
            GetExtendedTcpTable(
                buf.as_mut_ptr().cast(),
                &mut actual,
                0,
                AF_INET6 as u32,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            )
        };
        if st != NO_ERROR || actual < std::mem::size_of::<MIB_TCP6TABLE_OWNER_PID>() as u32 {
            return None;
        }
        let table = unsafe { &*(buf.as_ptr() as *const MIB_TCP6TABLE_OWNER_PID) };
        let count = table.dwNumEntries as usize;
        let rows_ptr = table.table.as_ptr();
        let max_rows = (actual as usize).saturating_sub(4) / std::mem::size_of::<MIB_TCP6ROW_OWNER_PID>();
        let n = count.min(max_rows);
        for i in 0..n {
            let row = unsafe { &*rows_ptr.add(i) };
            if (row.dwLocalPort & 0xffff) == target_port
                && (row.ucLocalAddr == src_ip || row.ucLocalAddr == [0u8; 16])
                && target_rport.map_or(true, |rp| (row.dwRemotePort & 0xffff) == rp)
            {
                return Some(row.dwOwningPid);
            }
        }
        None
    }

    fn lookup_udp_v4(src_ip: [u8; 4], src_port: u16) -> Option<u32> {
        let target_ip = u32::from_ne_bytes(src_ip);
        let target_port = src_port.to_be() as u32;
        let mut size: u32 = 0;
        let st = unsafe {
            GetExtendedUdpTable(
                std::ptr::null_mut(),
                &mut size,
                0,
                AF_INET as u32,
                UDP_TABLE_OWNER_PID,
                0,
            )
        };
        if st != ERROR_INSUFFICIENT_BUFFER && st != NO_ERROR {
            return None;
        }
        let mut buf = vec![0u8; (size as usize).saturating_add(4096)];
        let mut actual = buf.len() as u32;
        let st = unsafe {
            GetExtendedUdpTable(
                buf.as_mut_ptr().cast(),
                &mut actual,
                0,
                AF_INET as u32,
                UDP_TABLE_OWNER_PID,
                0,
            )
        };
        if st != NO_ERROR || actual < std::mem::size_of::<MIB_UDPTABLE_OWNER_PID>() as u32 {
            return None;
        }
        let table = unsafe { &*(buf.as_ptr() as *const MIB_UDPTABLE_OWNER_PID) };
        let count = table.dwNumEntries as usize;
        let rows_ptr = table.table.as_ptr();
        let max_rows = (actual as usize).saturating_sub(4) / std::mem::size_of::<MIB_UDPROW_OWNER_PID>();
        let n = count.min(max_rows);
        let mut fallback: Option<u32> = None;
        for i in 0..n {
            let row = unsafe { &*rows_ptr.add(i) };
            if (row.dwLocalPort & 0xffff) == target_port {
                if row.dwLocalAddr == target_ip {
                    return Some(row.dwOwningPid);
                }
                if row.dwLocalAddr == 0 {
                    fallback = Some(row.dwOwningPid);
                }
            }
        }
        fallback
    }

    fn lookup_udp_v6(src_ip: [u8; 16], src_port: u16) -> Option<u32> {
        let target_port = src_port.to_be() as u32;
        let mut size: u32 = 0;
        let st = unsafe {
            GetExtendedUdpTable(
                std::ptr::null_mut(),
                &mut size,
                0,
                AF_INET6 as u32,
                UDP_TABLE_OWNER_PID,
                0,
            )
        };
        if st != ERROR_INSUFFICIENT_BUFFER && st != NO_ERROR {
            return None;
        }
        let mut buf = vec![0u8; (size as usize).saturating_add(4096)];
        let mut actual = buf.len() as u32;
        let st = unsafe {
            GetExtendedUdpTable(
                buf.as_mut_ptr().cast(),
                &mut actual,
                0,
                AF_INET6 as u32,
                UDP_TABLE_OWNER_PID,
                0,
            )
        };
        if st != NO_ERROR || actual < std::mem::size_of::<MIB_UDP6TABLE_OWNER_PID>() as u32 {
            return None;
        }
        let table = unsafe { &*(buf.as_ptr() as *const MIB_UDP6TABLE_OWNER_PID) };
        let count = table.dwNumEntries as usize;
        let rows_ptr = table.table.as_ptr();
        let max_rows = (actual as usize).saturating_sub(4) / std::mem::size_of::<MIB_UDP6ROW_OWNER_PID>();
        let n = count.min(max_rows);
        let mut fallback: Option<u32> = None;
        for i in 0..n {
            let row = unsafe { &*rows_ptr.add(i) };
            if (row.dwLocalPort & 0xffff) == target_port {
                if row.ucLocalAddr == src_ip {
                    return Some(row.dwOwningPid);
                }
                if row.ucLocalAddr == [0u8; 16] {
                    fallback = Some(row.dwOwningPid);
                }
            }
        }
        fallback
    }

    pub fn find(src: SocketAddr, dst_port: Option<u16>, is_udp: bool) -> Option<String> {
        let pid = match (src.ip(), is_udp) {
            (IpAddr::V4(v4), false) => lookup_tcp_v4(v4.octets(), src.port(), dst_port),
            (IpAddr::V6(v6), false) => lookup_tcp_v6(v6.octets(), src.port(), dst_port),
            (IpAddr::V4(v4), true) => lookup_udp_v4(v4.octets(), src.port()),
            (IpAddr::V6(v6), true) => lookup_udp_v6(v6.octets(), src.port()),
        }?;
        pid_to_name(pid)
    }
}

#[cfg(not(any(windows, target_os = "macos")))]
mod imp {
    use std::net::SocketAddr;
    pub fn find(_src: SocketAddr, _dst_port: Option<u16>, _is_udp: bool) -> Option<String> {
        None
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

/// Resolve the lowercase executable basename (e.g., `"python.exe"`) owning a local socket.
pub fn find_process_name(src: SocketAddr, dst_port: Option<u16>, is_udp: bool) -> Option<String> {
    imp::find(src, dst_port, is_udp)
}

#[cfg(all(test, any(windows, target_os = "macos")))]
mod tests {
    use super::*;

    #[tokio::test]
    async fn resolves_own_tcp_and_udp_process_name() {
        if let Err(err) = check_access() {
            assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
            assert!(find_process_name("127.0.0.1:0".parse().unwrap(), Some(0), false).is_none());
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
        let name = find_process_name(src, Some(port), false).expect("tcp owner process");
        assert!(!cfg!(windows) || name.ends_with(".exe"), "unexpected process name: {name}");

        let udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let uaddr = udp.local_addr().unwrap();
        let uname = find_process_name(uaddr, None, true).expect("udp owner process");
        assert_eq!(uname, name);
        assert_eq!(uname, std::env::current_exe().unwrap().file_name().unwrap().to_string_lossy().to_lowercase());
    }
}
