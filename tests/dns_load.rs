//! Standalone loopback DNS load generator. Build with rustc -O tests/dns_load.rs.
use std::{env,io,net::UdpSocket,time::{Duration,Instant}};
fn main()->io::Result<()> {
    let port:u16=env::args().nth(1).unwrap().parse().unwrap();
    let window:usize=env::args().nth(2).unwrap().parse().unwrap();
    assert!([1,16,32].contains(&window));
    let sock=UdpSocket::bind("127.0.0.1:0")?;
    sock.connect(("127.0.0.1",port))?;
    sock.set_read_timeout(Some(Duration::from_secs(2)))?;
    let mut names=Vec::new();
    for i in 0..64 {
        let mut pkt=b"\0\0\x01\0\0\x01\0\0\0\0\0\0\x06host00\x05bench\x07example\0\0\x01\0\x01".to_vec();
        pkt[17..19].copy_from_slice(format!("{i:02}").as_bytes());
        names.push(pkt);
    }
    let mut assigned=[[0;4];64];
    let mut answer=[0;512];
    let mut samples=Vec::new();
    let mut seq=0u16;
    for batch in 0..6 {
        let start=Instant::now();
        for _ in 0..4096/window {
            let base=seq;
            for _ in 0..window {
                let pkt=&mut names[seq as usize%64];
                pkt[..2].copy_from_slice(&seq.to_be_bytes());
                sock.send(pkt)?;
                seq+=1;
            }
            let mut pending=(1u64<<window)-1;
            for _ in 0..window {
                let n=sock.recv(&mut answer)?;
                assert!(n>=28 && answer[2]&128!=0 && answer[3]&15==0 && answer[6..8]==[0,1]);
                let id=u16::from_be_bytes([answer[0],answer[1]]);
                assert!(id>=base && id<seq);
                let bit=1u64<<(id-base);
                assert_ne!(pending & bit,0);
                pending &= !bit;
                let ip=&answer[n-4..n];
                assert_eq!(&ip[..2],&[198,18]);
                let old=&mut assigned[id as usize%64];
                if *old==[0;4]{old.copy_from_slice(ip);}
                assert_eq!(old,ip);
            }
        }
        if batch>0 {samples.push((4096./start.elapsed().as_secs_f64()) as u64);}
    }
    assigned.sort();
    assert!(assigned.windows(2).all(|v|v[0]!=v[1]));
    println!("{samples:?}");
    Ok(())
}
