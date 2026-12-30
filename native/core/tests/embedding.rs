use harborwing_core::Core;
use serde_json::json;
use std::{net::TcpListener, time::Duration};

#[test]
fn host_owns_runtime_and_can_restart() {
    let bind = || TcpListener::bind("127.0.0.1:0").unwrap();
    let port = bind().local_addr().unwrap().port();
    let cfg = json!({"proxies":[], "mixed-port":port,"rules":["MATCH,DIRECT"]});
    for _ in 0..2 {
        let mut engine = Core::start(&cfg).unwrap();
        assert_eq!(engine.ready()["port"], port);
        assert!(Core::start(&cfg).is_err());
        let (tx, rx) = std::sync::mpsc::channel();
        engine.request(
            json!({"op":"reload_rules","rules":["MATCH,REJECT"]}),
            move |r| tx.send(r).unwrap(),
        );
        assert_eq!(rx.recv_timeout(Duration::from_secs(1)).unwrap(), true);
        drop(engine);
        assert!(TcpListener::bind(("127.0.0.1", port)).is_ok());
    }
}

#[test]
fn packet_provider_never_uses_host_adapters_or_listeners() {
    let mut cfg = json!({"proxies":[],"rules":["MATCH,DIRECT"],"tun":{"enable":true}});
    assert!(Core::start(&cfg).is_err());
    cfg["mixed-port"] = json!(7890);
    assert!(Core::with_packets(&cfg).is_err());
    cfg.as_object_mut().unwrap().remove("mixed-port");
    cfg["dns"] = json!({"enable":true,"listen":"127.0.0.1:1053"});
    assert!(Core::with_packets(&cfg).is_err());
    cfg["dns"] = json!({"enable":true,"enhanced-mode":"fake-ip"});
    let (core, port) = Core::with_packets(&cfg).unwrap();
    assert!(port.send(&[0; 20]).is_err());
    assert!(port.send(&[0x60; 19]).is_err());
    assert!(port.send(&[0x45; 9001]).is_err());
    assert!(port.receive(Duration::from_millis(1)).unwrap().is_none());
    drop(core);
    assert!(port.send(&[0x45; 20]).is_err());
    assert!(port.receive(Duration::from_millis(1)).is_err());
}

#[test]
fn external_ip_packet_crosses_real_socks_udp_relay() {
    use std::io::{Read, Write};
    use std::net::UdpSocket;
    let tcp = TcpListener::bind("127.0.0.1:0").unwrap();
    let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    let wait = Duration::from_secs(3);
    udp.set_read_timeout(Some(wait)).unwrap();
    let config = json!({
        "proxies":[{"name":"N0","type":"socks5","server":"127.0.0.1","port":tcp.local_addr().unwrap().port()}],
        "tun":{"enable":true,"auto-route":false,"mtu":1400},
        "rules":["MATCH,N0"]
    });
    let (core, packets) = Core::with_packets(&config).unwrap();
    let relay = std::thread::spawn(move || {
        let (mut control, _) = tcp.accept().unwrap();
        control.set_read_timeout(Some(wait)).unwrap();
        let mut method = [0; 3];
        control.read_exact(&mut method).unwrap();
        assert_eq!(method, [5, 1, 0]);
        control.write_all(&[5, 0]).unwrap();
        let mut request = [0; 10];
        control.read_exact(&mut request).unwrap();
        assert_eq!(&request[..3], &[5, 3, 0]);
        let [hi, lo] = udp.local_addr().unwrap().port().to_be_bytes();
        control
            .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, hi, lo])
            .unwrap();
        let mut buf = [0u8; 256];
        let (n, peer) = udp.recv_from(&mut buf).unwrap();
        assert_eq!(&buf[..n], &[0, 0, 0, 1, 203, 0, 113, 7, 1, 187, 1, 2, 3, 4]);
        udp.send_to(&buf[..n], peer).unwrap();
    });
    let packet = [
        0x45, 0, 0, 32, 0, 0, 0, 0, 64, 17, 0, 0, 172, 19, 0, 2, 203, 0, 113, 7, 0xc0, 1, 1, 187,
        0, 12, 0, 0, 1, 2, 3, 4,
    ];
    packets.send(&packet).unwrap();
    let response = packets.receive(wait).unwrap().expect("missing UDP reply");
    relay.join().unwrap();
    assert_eq!(&response[12..16], &packet[16..20]);
    assert_eq!(&response[16..20], &packet[12..16]);
    assert_eq!(&response[28..], &[1, 2, 3, 4]);
    assert_eq!(core.metrics()["uploadTotal"], 4);
}
