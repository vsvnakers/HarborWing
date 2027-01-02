//! Loopback fixture for tests/bench_faults.py. No external connections.
use serde_json::json;
use std::io;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpSocket, TcpStream};
use tokio::task::JoinSet;

const HOST: std::net::Ipv4Addr = std::net::Ipv4Addr::LOCALHOST;
const HELLO: &[u8] = b"\x16\x03\x01\x00\x05\x01\x00\x00\x01\x00";
static COUNTS: [AtomicUsize; 3] = [const { AtomicUsize::new(0) }; 3];

async fn header(stream: &mut BufReader<TcpStream>) -> String {
    let mut text = String::new();
    while !text.ends_with("\r\n\r\n") {
        assert!(text.len() < 4096 && stream.read_line(&mut text).await.unwrap() > 0);
    }
    text
}

async fn upstream(socket: TcpStream) {
    let mut stream = BufReader::new(socket);
    let req = header(&mut stream).await;
    let kind = match req.split_whitespace().nth(1).unwrap() {
        "good.test:443" => 0,
        "deny.test:443" => 1,
        "reset.test:443" => 2,
        _ => panic!("unexpected target"),
    };
    COUNTS[kind].fetch_add(1, Relaxed);
    if kind == 1 {
        stream
            .write_all(b"HTTP/1.1 403 Forbidden\r\n\r\n")
            .await
            .unwrap();
        return;
    }
    stream.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
    if kind == 2 {
        let mut buf = [0; HELLO.len()];
        stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(buf, HELLO);
    } else {
        let mut buf = [0; 4];
        stream.read_exact(&mut buf).await.unwrap();
        stream.write_all(&buf).await.unwrap();
    }
}

async fn client(socket: TcpStream, kind: usize) -> (usize, f64) {
    let name = ["good", "deny", "reset"][kind];
    let req = format!("CONNECT {name}.test:443 HTTP/1.1\r\nHost: {name}.test:443\r\n\r\n");
    let start = Instant::now();
    let mut stream = BufReader::new(socket);
    stream.write_all(req.as_bytes()).await.unwrap();
    let status = header(&mut stream).await;
    assert_eq!(
        status.split_whitespace().nth(1).unwrap(),
        if kind == 1 { "502" } else { "200" }
    );
    if kind == 0 {
        stream.write_all(b"ping").await.unwrap();
        let mut buf = [0; 4];
        stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ping");
    } else if kind == 2 {
        stream.write_all(HELLO).await.unwrap();
        assert_eq!(stream.read(&mut [0]).await.unwrap(), 0);
    }
    (kind, start.elapsed().as_secs_f64() * 1000.0)
}

#[tokio::main(worker_threads = 4)]
async fn main() -> io::Result<()> {
    let mut ports = Vec::new();
    for _ in 0..4 {
        let socket = TcpSocket::new_v4()?;
        socket.bind((HOST, 0).into())?;
        let listener = socket.listen(2048)?;
        ports.push(listener.local_addr()?.port());
        tokio::spawn(async move {
            loop {
                let (socket, _) = listener.accept().await.unwrap();
                tokio::spawn(upstream(socket));
            }
        });
    }
    println!("{}", json!(ports));
    let mut input = String::new();
    io::stdin().read_line(&mut input)?;
    let (port, width, rounds, mixed): (u16, usize, usize, bool) = serde_json::from_str(&input)?;
    for _ in 0..3 {
        for kind in 0..if mixed { 3 } else { 1 } {
            client(TcpStream::connect((HOST, port)).await?, kind).await;
        }
    }
    for counter in &COUNTS {
        counter.store(0, Relaxed);
    }
    let mut samples = Vec::new();
    let mut rates = Vec::new();
    for _ in 0..rounds {
        // Stage the client side so the listener backlog does not throttle
        // the measured CONNECT burst. Every upstream dial is still timed.
        let mut clients = Vec::with_capacity(width);
        while clients.len() < width {
            let mut ready = JoinSet::new();
            for _ in 0..(width - clients.len()).min(64) {
                ready.spawn(TcpStream::connect((HOST, port)));
            }
            while let Some(result) = ready.join_next().await {
                clients.push(result??);
            }
        }
        let mut tasks = JoinSet::new();
        let start = Instant::now();
        for (i, socket) in clients.into_iter().enumerate() {
            let kind = if mixed { [0, 1, 0, 2][i % 4] } else { 0 };
            tasks.spawn(client(socket, kind));
        }
        tokio::time::timeout(Duration::from_secs(25), async {
            while let Some(result) = tasks.join_next().await {
                samples.push(result.unwrap());
            }
        })
        .await?;
        rates.push(width as f64 / start.elapsed().as_secs_f64());
    }
    let calls = COUNTS.each_ref().map(|c| c.load(Relaxed));
    println!("{}", json!([calls, rates, samples]));
    Ok(())
}
