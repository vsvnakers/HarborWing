//! macOS utun packets carry a four-byte, network-order address family.
use super::*;
use std::os::fd::FromRawFd;
use tokio::net::UnixDatagram;

fn family(packet: &[u8]) -> Option<[u8; 4]> {
    match packet.first()? >> 4 {
        4 if packet.len() >= 20 => Some(2u32.to_be_bytes()), // Darwin AF_INET
        6 if packet.len() >= 40 => Some(30u32.to_be_bytes()), // Darwin AF_INET6
        _ => None,
    }
}

async fn pump(
    device: UnixDatagram,
    input: mpsc::Sender<Vec<u8>>,
    mut output: mpsc::Receiver<Vec<u8>>,
    mtu: usize,
) -> io::Result<()> {
    let mut buffer = vec![0; mtu + 5];
    loop {
        tokio::select! {
            result = device.recv(&mut buffer) => {
                let size = result?;
                if size == 0 {
                    return Err(bad());
                }
                if size <= 4 || size > mtu + 4 {
                    continue;
                }
                let packet = &buffer[4..size];
                if family(packet).as_ref().map(|af| af.as_slice()) == Some(&buffer[..4]) {
                    // Never block on a full queue while the stack is waiting to write.
                    if let Err(mpsc::error::TrySendError::Closed(_)) = input.try_send(packet.to_vec()) {
                        return Err(bad());
                    }
                }
            }
            packet = output.recv() => {
                let packet = packet.ok_or_else(bad)?;
                let Some(af) = family(&packet) else { continue };
                let mut frame = Vec::with_capacity(packet.len() + 4);
                frame.extend_from_slice(&af);
                frame.extend_from_slice(&packet);
                if device.send(&frame).await? != frame.len() {
                    return Err(bad());
                }
            }
        }
    }
}

pub(super) fn start(c: Arc<Config>, stats: Arc<Stats>, failed: fn()) -> io::Result<TunHandle> {
    let fd = std::env::var("HARBORWING_UTUN_FD")
        .ok()
        .and_then(|s| s.parse::<i32>().ok())
        .filter(|&n| n > 2)
        .ok_or_else(bad)?;
    let index = std::env::var("HARBORWING_OUTBOUND_IF")
        .ok()
        .and_then(|s| s.parse::<u32>().ok())
        .filter(|&n| n != 0)
        .ok_or_else(bad)?;
    // The launcher passes one owned, nonblocking datagram socket via pass_fds.
    let socket = unsafe { std::os::unix::net::UnixDatagram::from_raw_fd(fd) };
    let device = UnixDatagram::from_std(socket)?;
    c.outbound_if.store(index, Relaxed);
    let (input, packets) = mpsc::channel(512);
    let (replies, output) = mpsc::channel(512);
    let mtu = c.tun.mtu;
    let hijack = c.tun.dns_hijack;
    let stop = Arc::new(AtomicBool::new(false));
    let stopping = stop.clone();
    let task = tokio::spawn(run_stack(
        packets,
        replies,
        c,
        stats,
        Ipv4Addr::new(172, 19, 0, 1),
        mtu,
        hijack,
    ));
    let watcher = tokio::spawn(async move {
        if pump(device, input, output, mtu).await.is_err() && !stopping.load(Relaxed) {
            // Release the interface and let the desktop detect the failed transport.
            failed();
        }
    });
    Ok(TunHandle {
        stop,
        task: Some(task),
        watcher: Some(watcher),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn utun_transport_checks_and_preserves_both_families() {
        let (device, peer) = UnixDatagram::pair().unwrap();
        let (input, mut packets) = mpsc::channel(4);
        let (replies, output) = mpsc::channel(4);
        let job = tokio::spawn(pump(device, input, output, 1500));
        for (version, af) in [(0x45, 2), (0x60, 30)] {
            let mut packet = vec![0; 40];
            packet[0] = version;
            let mut frame = vec![0, 0, 0, 99];
            frame.extend_from_slice(&packet);
            peer.send(&frame).await.unwrap();
            frame[3] = af;
            peer.send(&frame).await.unwrap();
            let received = timeout(Duration::from_secs(2), packets.recv())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(received, packet);
            replies.send(packet).await.unwrap();
            let mut buf = [0; 100];
            let n = timeout(Duration::from_secs(2), peer.recv(&mut buf))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&buf[..n], &frame);
            assert!(packets.try_recv().is_err());
        }
        job.abort();
    }
}
