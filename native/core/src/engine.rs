use super::*;
use tokio::sync::mpsc;

enum Transport {
    Local,
    Desktop(fn()),
    Packets,
}

/// Owns one independent runtime, listeners, routing state and connection counters.
/// Start on a synchronous host thread. Dropping the owner stops the instance.
pub struct Core {
    rt: Option<Arc<tokio::runtime::Runtime>>,
    config: Arc<Config>,
    stats: Arc<Stats>,
    native: Option<tun::TunHandle>,
}

/// Raw IP datagrams, without utun family prefixes or Ethernet headers.
pub struct PacketPort {
    input: mpsc::Sender<Vec<u8>>,
    output: Mutex<mpsc::Receiver<Vec<u8>>>,
    mtu: usize,
    rt: std::sync::Weak<tokio::runtime::Runtime>,
    drops: AtomicU64,
}

impl PacketPort {
    /// Never block the host read callback on a full protocol stack.
    pub fn send(&self, bytes: &[u8]) -> io::Result<()> {
        if bytes.len() > self.mtu
            || !matches!(
                (bytes.first().map(|v| v >> 4), bytes.len()),
                (Some(4), 20..) | (Some(6), 40..)
            )
        {
            return Err(bad());
        }
        let slot = self.input
            .try_reserve()
            .map_err(|err| match err {
                mpsc::error::TrySendError::Full(_) => {
                    self.drops.fetch_add(1, Relaxed);
                    io::ErrorKind::WouldBlock
                }
                mpsc::error::TrySendError::Closed(_) => io::ErrorKind::BrokenPipe,
            })?;
        slot.send(bytes.to_vec());
        Ok(())
    }

    pub fn dropped(&self) -> u64 {
        self.drops.load(Relaxed)
    }

    /// One dedicated synchronous consumer. None indicates a timeout. Wait is capped at 30 s.
    pub fn receive(&self, wait: Duration) -> io::Result<Option<Vec<u8>>> {
        if tokio::runtime::Handle::try_current().is_ok() {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        let mut out = self
            .output
            .try_lock()
            .map_err(|_| io::ErrorKind::WouldBlock)?;
        if self.input.is_closed() {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        // Hold the timer driver for this bounded read, including during concurrent shutdown.
        let rt = self.rt.upgrade().ok_or(io::ErrorKind::BrokenPipe)?;
        // A queued reply needs neither a runtime entry nor a timer. Poll
        // once so an in-flight producer cannot block a zero-timeout read.
        if !out.is_empty() {
            if let Some(packet) = futures_util::FutureExt::now_or_never(out.recv()) {
                return packet.map(Some).ok_or_else(|| io::ErrorKind::BrokenPipe.into());
            }
        }
        rt.block_on(async {
            match timeout(wait.min(Duration::from_secs(30)), out.recv()).await {
                Ok(Some(packet)) => Ok(Some(packet)),
                Ok(None) => Err(io::ErrorKind::BrokenPipe.into()),
                Err(_) => Ok(None),
            }
        })
    }
}

impl Core {
    /// Loopback listeners only. Never alters host routing or opens a native TUN.
    pub fn start(config: &Value) -> io::Result<Self> {
        Self::build(config, Transport::Local).map(|v| v.0)
    }

    /// External packet provider (e.g. Network Extension). No listeners or OS routes.
    pub fn with_packets(config: &Value) -> io::Result<(Self, PacketPort)> {
        let (core, packets) = Self::build(config, Transport::Packets)?;
        Ok((core, packets.ok_or_else(bad)?))
    }

    /// Desktop launcher only. On macOS a native TUN requires the launcher's owned FD.
    ///
    /// # Safety
    /// On macOS, when enabling TUN, HARBORWING_UTUN_FD must name a fresh,
    /// owned nonblocking socket handed off exclusively by the launcher.
    #[doc(hidden)]
    pub unsafe fn desktop(config: &Value, on_tun_failure: fn()) -> io::Result<Self> {
        Self::build(config, Transport::Desktop(on_tun_failure)).map(|v| v.0)
    }

    fn build(data: &Value, transport: Transport) -> io::Result<(Self, Option<PacketPort>)> {
        if tokio::runtime::Handle::try_current().is_ok() {
            return Err(io::Error::other("start Core on a synchronous thread"));
        }
        let c = Arc::new(Config::read(data)?);
        match transport {
            Transport::Local if c.tun.enable => return Err(bad()),
            Transport::Packets
                if !c.tun.enable || c.port != 0 || !data["dns"]["listen"].is_null() =>
            {
                return Err(bad())
            }
            _ => {}
        }
        if c.has_process_rules() && process::check_access().is_err() {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "process_table_unavailable",
            ));
        }
        let workers = if cfg!(target_os = "ios") {
            2
        } else {
            std::thread::available_parallelism()
                .map(|n| n.get().clamp(2, 4))
                .unwrap_or(2)
        };
        let rt = Arc::new(
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(workers)
                .enable_all()
                .build()?,
        );
        let stats = Arc::new(Stats::default());
        rt.block_on(dns::listen(c.clone()))?;
        let mut packets = None;
        let mut native = None;
        match transport {
            Transport::Desktop(failed) => {
                native = rt.block_on(tun::start(c.clone(), stats.clone(), failed))?
            }
            Transport::Packets => {
                let (input, rx) = mpsc::channel(128);
                let (tx, output) = mpsc::channel(128);
                rt.spawn(tun::run_stack(
                    rx,
                    tx,
                    c.clone(),
                    stats.clone(),
                    std::net::Ipv4Addr::new(172, 19, 0, 1),
                    c.tun.mtu,
                    c.tun.dns_hijack,
                ));
                packets = Some(PacketPort {
                    input,
                    output: Mutex::new(output),
                    mtu: c.tun.mtu,
                    rt: Arc::downgrade(&rt),
                    drops: AtomicU64::default(),
                });
            }
            Transport::Local => {}
        }
        if c.port != 0 && !c.tun.enable {
            let config = c.clone();
            let mut previous = dialer::sources();
            rt.spawn(async move {
                loop {
                    tokio::time::sleep(std::time::Duration::from_secs(10)).await;
                    let current = dialer::sources();
                    if current != previous {
                        config.network_changed();
                        previous = current;
                    }
                }
            });
        }
        if c.port != 0 {
            let listener = rt.block_on(TcpListener::bind(("127.0.0.1", c.port)))?;
            let (c, stats) = (c.clone(), stats.clone());
            rt.spawn(async move {
                let slots = Arc::new(tokio::sync::Semaphore::new(MAX_ACTIVE_CONNS));
                loop {
                    let Ok((stream, _)) = listener.accept().await else {
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        continue;
                    };
                    let Ok(permit) = slots.clone().try_acquire_owned() else {
                        continue;
                    };
                    let job = connection(stream, c.clone(), stats.clone());
                    tokio::spawn(async move {
                        let _permit = permit;
                        let _ = job.await;
                    });
                }
            });
        }
        Ok((
            Self {
                rt: Some(rt),
                config: c,
                stats,
                native,
            },
            packets,
        ))
    }

    pub fn ready(&self) -> Value {
        json!({"ready":true,"port":self.config.port,"ruleReload":true})
    }

    pub fn metrics(&self) -> Value {
        self.stats.metrics(&self.config)
    }
    pub fn network_changed(&self) {
        self.config.network_changed();
    }

    /// Desktop-compatible control plane. Delay probes complete on a worker thread.
    pub fn request(&mut self, msg: Value, respond: impl FnOnce(Value) + Send + 'static) {
        let c = &self.config;
        let stats = &self.stats;
        let rt = self.rt.as_ref().unwrap();
        let i = msg["index"].as_u64().unwrap_or(u64::MAX) as usize;
        match msg["op"].as_str() {
            Some("network_changed") => {
                c.network_changed();
                respond(json!(true));
            }
            Some("reload_rules") => respond(json!(c.reload_rules(&msg["rules"]).is_ok())),
            Some("leases") => respond(c.dns.leases()),
            Some("connections") => respond(stats.snapshot(msg["details"] == true)),
            Some("sample") => respond(stats.collect(true, true)),
            Some("usage") => respond(json!(stats.usage())),
            Some("incidents") if msg["grouped"] == true => respond(stats.grouped_incidents_json()),
            Some("incidents") => respond(stats.incidents_json()),
            Some("metrics") => respond(self.metrics()),
            Some("disable_tun") => {
                self.native.take();
                respond(json!(true));
            }
            Some("select") => respond(json!(c.select(i))),
            Some("delay") => {
                let c = c.clone();
                rt.spawn(async move {
                    let now = Instant::now();
                    let result = timeout(
                        Duration::from_secs(5),
                        upstream::probe(&c, i, msg["url"].as_str().unwrap_or("")),
                    )
                    .await;
                    // Keep the numeric/null contract for existing hosts and health checks.
                    let detail = msg["detail"] == true;
                    respond(match result {
                        Ok(Ok(())) => json!(now.elapsed().as_millis().max(1) as u64),
                        Ok(Err(issue)) if detail => json!({"issue": issue}),
                        Err(_) if detail => json!({"issue": "timeout"}),
                        _ => Value::Null,
                    });
                });
            }
            _ => respond(Value::Null),
        }
    }
}

impl Drop for Core {
    fn drop(&mut self) {
        self.native.take();
        if let Some(rt) = self.rt.take().and_then(Arc::into_inner) {
            if tokio::runtime::Handle::try_current().is_ok() {
                rt.shutdown_background();
            } else {
                rt.shutdown_timeout(Duration::from_millis(300));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn queued_replies_respect_read_order_and_shutdown() {
        let rt = Arc::new(tokio::runtime::Builder::new_current_thread().enable_time().build().unwrap());
        let (input, rx) = mpsc::channel(1);
        let (tx, output) = mpsc::channel(3);
        let port = PacketPort {
            input,
            output: Mutex::new(output),
            mtu: 1500,
            rt: Arc::downgrade(&rt),
            drops: AtomicU64::new(0),
        };
        assert_eq!(port.receive(Duration::ZERO).unwrap(), None);
        for id in 0..3 {
            tx.try_send(vec![id]).unwrap();
        }
        {
            let _guard = rt.enter();
            assert_eq!(port.receive(Duration::ZERO).unwrap_err().kind(), io::ErrorKind::WouldBlock);
        }
        for id in 0..2 {
            assert_eq!(port.receive(Duration::ZERO).unwrap(), Some(vec![id]));
        }
        drop(rx);
        assert_eq!(port.receive(Duration::ZERO).unwrap_err().kind(), io::ErrorKind::BrokenPipe);
    }
}
