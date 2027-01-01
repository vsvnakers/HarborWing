//! Run with cargo run --release --example tun_pressure -- tcp 256 24.
//! Exercises the packet provider, smoltcp and local echo sockets only.
use harborwing_core::{Core, PacketPort};
use serde_json::json;
use std::io;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpSocket, UdpSocket};

const SOURCE: u16 = 12000;
const DEST: [u8; 4] = [198, 18, 0, 7];

fn checksum(bytes: &[u8], mut sum: u32) -> [u8; 2] {
    for pair in bytes.chunks(2) {
        sum += u16::from_be_bytes([pair[0], pair.get(1).copied().unwrap_or(0)]) as u32;
    }
    while sum > 65535 {
        sum = (sum >> 16) + (sum & 65535);
    }
    (!(sum as u16)).to_be_bytes()
}

fn frame(id: usize, port: u16, tcp: Option<(u32, u32)>, data: &[u8]) -> Vec<u8> {
    let h = if tcp.is_some() { 40 } else { 28 };
    let len = (h + data.len()) as u16;
    let mut p = vec![0; len as usize];
    p[0] = 0x45;
    p[2..4].copy_from_slice(&len.to_be_bytes());
    p[8] = 64;
    p[9] = if tcp.is_some() { 6 } else { 17 };
    p[12..16].copy_from_slice(&[172, 19, 0, 2]);
    p[16..20].copy_from_slice(&DEST);
    let ip = checksum(&p[..20], 0);
    p[10..12].copy_from_slice(&ip);
    p[20..22].copy_from_slice(&(SOURCE + id as u16).to_be_bytes());
    p[22..24].copy_from_slice(&port.to_be_bytes());
    p[h..].copy_from_slice(data);
    if let Some((seq, ack)) = tcp {
        p[24..28].copy_from_slice(&seq.to_be_bytes());
        p[28..32].copy_from_slice(&ack.to_be_bytes());
        p[32] = 0x50;
        p[33] = if seq == 0 {
            2
        } else if data.is_empty() {
            16
        } else {
            24
        };
        p[34..36].copy_from_slice(&65535u16.to_be_bytes());
        let pseudo = !u16::from_be_bytes(checksum(&p[12..20], 0)) as u32;
        let crc = checksum(&p[20..], pseudo + 6 + (len - 20) as u32);
        p[36..38].copy_from_slice(&crc);
    } else {
        p[24..26].copy_from_slice(&(len - 20).to_be_bytes());
    }
    p
}

async fn servers(download_mib: usize) -> (u16, u16) {
    let listener = TcpSocket::new_v4().unwrap();
    listener.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let tcp = listener.listen(2048).unwrap();
    let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let ports = (
        tcp.local_addr().unwrap().port(),
        udp.local_addr().unwrap().port(),
    );
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = tcp.accept().await {
            socket.set_nodelay(true).unwrap();
            // Release the test fixture's loopback ports between independent runs.
            socket2::SockRef::from(&socket)
                .set_linger(Some(Duration::ZERO))
                .unwrap();
            tokio::spawn(async move {
                let mut buf = [0; 2048];
                while let Ok(n) = socket.read(&mut buf).await {
                    if download_mib > 0 && n > 0 {
                        let block = pattern();
                        for _ in 0..download_mib * 16 {
                            socket.write_all(&block).await.unwrap();
                        }
                        // Leave the writer open until the receiver has verified the last byte.
                        let _ = socket.read(&mut buf).await;
                        break;
                    }
                    if n == 0 || socket.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    tokio::spawn(async move {
        let mut buf = [0; 2048];
        while let Ok((n, peer)) = udp.recv_from(&mut buf).await {
            udp.send_to(&buf[..n], peer).await.unwrap();
        }
    });
    ports
}

fn send(port: &PacketPort, bytes: &[u8]) {
    let start = Instant::now();
    while let Err(e) = port.send(bytes) {
        assert_eq!(e.kind(), io::ErrorKind::WouldBlock);
        assert!(start.elapsed() < Duration::from_secs(5));
        std::thread::yield_now();
    }
}

fn burst(
    port: &PacketPort,
    requests: &[Vec<u8>],
    mut handle: impl FnMut(usize, &[u8]) -> bool,
) -> (Vec<u64>, f64, u64) {
    let mut times = vec![0; requests.len()];
    let mut got = 0;
    let start = Instant::now();
    let mut elapsed = Duration::ZERO;
    let launch_ns = std::thread::scope(|s| {
        let sender = s.spawn(|| {
            let ready = start.elapsed().as_nanos() as u64;
            for p in requests {
                send(port, p);
            }
            ready
        });
        while got < requests.len() {
            let Some(p) = port.receive(Duration::from_millis(300)).unwrap() else {
                break;
            };
            let i = (u16::from_be_bytes([p[22], p[23]]) - SOURCE) as usize;
            if handle(i, &p) && times[i] == 0 {
                elapsed = start.elapsed();
                got += 1;
                times[i] = elapsed.as_nanos() as u64;
            }
            if start.elapsed() > Duration::from_secs(4) {
                break;
            }
        }
        sender.join().unwrap()
    });
    times.retain(|t| *t != 0);
    (times, elapsed.as_secs_f64(), launch_ns)
}

fn pattern() -> Vec<u8> {
    (0..65536u32).map(|i| (i ^ (i >> 8)) as u8).collect()
}

// Drive the newest connection while the others stay open. Validate payload,
// cumulative ACKs and sequence numbers across a continuous multi-window transfer.
fn download(port: &PacketPort, tcp_port: u16, mut ack: u32, n: usize, mib: usize) {
    let id = n - 1;
    let mut expected = pattern();
    expected.extend_from_within(..);
    let mut bytes = 0;
    let mut duplicates = 0;
    let mut samples = Vec::new();
    let mut last = Instant::now();
    let start = last;
    let mut packets = 0;
    send(port, &frame(id, tcp_port, Some((1, ack)), &[1]));
    while bytes < mib << 20 {
        assert!(
            start.elapsed() < Duration::from_secs(180),
            "stream timed out"
        );
        let p = port
            .receive(Duration::from_secs(3))
            .unwrap()
            .unwrap_or_else(|| panic!("stream stalled at {bytes} bytes"));
        let i = (u16::from_be_bytes([p[22], p[23]]) - SOURCE) as usize;
        if i != id {
            continue;
        }
        let data = &p[20 + (p[32] >> 4) as usize * 4..];
        if data.is_empty() {
            continue;
        }
        let seq = u32::from_be_bytes(p[24..28].try_into().unwrap());
        if seq == ack {
            let offset = bytes % 65536;
            assert_eq!(data, &expected[offset..offset + data.len()]);
            bytes += data.len();
            packets += 1;
            ack = ack.wrapping_add(data.len() as u32);
            if bytes >= (samples.len() + 1) << 18 {
                let now = Instant::now();
                samples.push((now - last).as_secs_f64() * 1000.);
                last = now;
            }
        } else {
            duplicates += 1;
        }
        send(port, &frame(id, tcp_port, Some((2, ack)), &[]));
    }
    assert_eq!(bytes, mib << 20);
    samples.sort_by(f64::total_cmp);
    let pct = |p: usize| samples[(samples.len() * p).div_ceil(100) - 1];
    println!(
        "{}",
        json!({"mode":"stream","n":n,"mib":mib,"seconds":(last-start).as_secs_f64(),
        "mib_s":mib as f64/(last-start).as_secs_f64(),"packets":packets,"repeated":duplicates,
        "p50_ms":pct(50),"p95_ms":pct(95),"p99_ms":pct(99)})
    );
}

fn main() {
    let args: Vec<_> = std::env::args().collect();
    let mode = args[1].as_str();
    let n: usize = args[2].parse().unwrap();
    let rounds: usize = args[3].parse().unwrap();
    let stream = mode == "stream";
    assert!((1..=1024).contains(&n) && (1..=if stream { 2048 } else { 200 }).contains(&rounds));
    assert!(matches!(
        mode,
        "tcp" | "udp" | "dns" | "mixed" | "bulk" | "stream"
    ));
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let (tcp_port, udp_port) = rt.block_on(servers(if stream { rounds } else { 0 }));
    let (core,port) = Core::with_packets(&json!({
        "proxies":[], "rules":["MATCH,DIRECT"],"tun":{"enable":true,"auto-route":false},
        "dns":{"enable":true,"enhanced-mode":"fake-ip","leases":[["127.0.0.1",u32::from_be_bytes(DEST)]]}
    })).unwrap();
    let tcp = matches!(mode, "tcp" | "bulk" | "stream");
    let dns = matches!(mode, "dns" | "mixed");
    let mut ack = vec![0u32; n];
    let mut established = 0;
    let background = if tcp {
        n
    } else if mode == "mixed" {
        n.min(512)
    } else {
        0
    };
    if background > 0 {
        let syn: Vec<_> = (0..background)
            .map(|i| frame(i, tcp_port, Some((0, 0)), &[]))
            .collect();
        burst(&port, &syn, |i, p| {
            if p[33] & 0x12 == 0x12 {
                ack[i] = u32::from_be_bytes(p[24..28].try_into().unwrap()).wrapping_add(1);
                established += 1;
            }
            true
        });
        for (i, &a) in ack.iter().enumerate().filter(|(_, a)| **a != 0) {
            let control = frame(i, tcp_port, Some((1, a)), &[]);
            while let Err(e) = port.send(&control) {
                assert_eq!(e.kind(), io::ErrorKind::WouldBlock);
                let _ = port.receive(Duration::from_millis(1)).unwrap();
            }
        }
        let start = Instant::now();
        while core.metrics()["activeTcp"] != established && start.elapsed() < Duration::from_secs(2)
        {
            let _ = port.receive(Duration::from_millis(5)).unwrap();
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let active = core.metrics()["activeTcp"].as_u64().unwrap() as usize;
    if stream {
        assert_eq!((established, active), (n, n));
        download(&port, tcp_port, ack[n - 1], n, rounds);
        return;
    }
    let mut seq = 1;
    let mut all = Vec::new();
    let mut from_send = Vec::new();
    let mut rates = Vec::new();
    let mut missing = 0;
    let mut warmup_missing = 0;
    let mut drops = 0;
    let mut retries = 0;
    let size = if mode == "bulk" { 1200 } else { 64 };
    for trial in 0..=rounds {
        if established != background || active != background {
            break;
        }
        let qtype = [1, 28, 64, 65][trial % 4];
        let mut data = if dns {
            b"\0\0\x01\0\0\x01\0\0\0\0\0\0\x04host\x04test\0\0\x01\0\x01".to_vec()
        } else {
            vec![0x5a; size]
        };
        if dns {
            data[24] = qtype;
        }
        let requests: Vec<_> = (0..n)
            .filter(|&i| !tcp || ack[i] != 0)
            .map(|i| {
                let id = (trial * n + i) as u16;
                data[..2].copy_from_slice(&id.to_be_bytes());
                frame(
                    i,
                    if tcp {
                        tcp_port
                    } else if dns {
                        53
                    } else {
                        udp_port
                    },
                    tcp.then_some((seq, ack[i])),
                    &data,
                )
            })
            .collect();
        if tcp && requests.len() != n {
            break;
        }
        let mut filled = vec![0usize; n];
        let (times, secs, launch_ns) = burst(&port, &requests, |i, p| {
            if tcp {
                let offset = 20 + (p[32] >> 4) as usize * 4;
                if offset == p.len() {
                    return false;
                }
                let sequence = u32::from_be_bytes(p[24..28].try_into().unwrap());
                if sequence != ack[i] {
                    return false;
                }
                let len = p.len() - offset;
                assert_eq!(
                    &p[offset..],
                    &requests[i][40 + filled[i]..40 + filled[i] + len]
                );
                ack[i] = ack[i].wrapping_add(len as u32);
                filled[i] += len;
                filled[i] == size
            } else {
                if p[9] != 17 || p[28..30] != requests[i][28..30] {
                    return false;
                }
                if dns {
                    assert_eq!(p[31] & 15, 0);
                    assert_eq!(p[35], u8::from(qtype == 1));
                    if qtype == 1 {
                        assert_eq!(&p[p.len() - 4..p.len() - 2], &[198, 18]);
                    }
                } else {
                    assert_eq!(&p[28..], &requests[i][28..]);
                }
                true
            }
        });
        seq += size as u32;
        if trial == 0 {
            warmup_missing = n - times.len();
            drops = core.metrics()["udpDrops"].as_u64().unwrap();
            retries = port.dropped();
        } else {
            missing += n - times.len();
            if times.len() == n {
                rates.push(n as f64 / secs);
            }
            // Keep the original end-to-end numbers. Also isolate the client
            // thread startup cost before the first packet was submitted.
            from_send.extend(times.iter().map(|t| t.saturating_sub(launch_ns)));
            all.extend(times);
        }
        if (tcp && filled.iter().any(|&x| x != size)) || warmup_missing > 0 && trial >= 3 {
            break;
        }
    }
    all.sort_unstable();
    from_send.sort_unstable();
    rates.sort_by(f64::total_cmp);
    let burst_mad_pct = rates.get(rates.len() / 2).map(|median| {
        let mut deviations: Vec<_> = rates.iter().map(|v| (v - median).abs()).collect();
        deviations.sort_by(f64::total_cmp);
        100. * deviations[deviations.len() / 2] / median
    });
    let send_p99 = from_send.get((from_send.len() * 99).div_ceil(100).saturating_sub(1));
    let pct = |p: usize| {
        all.get((all.len() * p).div_ceil(100).saturating_sub(1))
            .map(|v| *v as f64 / 1000.)
    };
    println!(
        "{}",
        json!({"mode":mode,"n":n,"established":established,"active":active,"warmup_missing":warmup_missing,
        "samples":all.len(),"missing":missing,"queue_drops":core.metrics()["udpDrops"].as_u64().unwrap()-drops,
        "input_retries":port.dropped()-retries,"pps":rates.get(rates.len()/2),
        "burst_mad_pct":burst_mad_pct,"pps_p10":rates.get(rates.len().div_ceil(10).saturating_sub(1)),
        "send_p99_us":send_p99.map(|v| *v as f64 / 1000.),
        "p50_us":pct(50),"p95_us":pct(95),"p99_us":pct(99)})
    );
    std::thread::sleep(Duration::from_millis(40));
    drop(rt);
}
