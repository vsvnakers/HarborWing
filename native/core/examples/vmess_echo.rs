//! Loopback-only VMess codec fixture. Never dials the requested destination.
use marmo_proto::{vless::Uuid, vmess as vm};
use std::{
    io::{self, Read, Write},
    net::{TcpListener, TcpStream},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

fn echo(mut socket: TcpStream, id: &str) -> io::Result<()> {
    let bad = || io::Error::from(io::ErrorKind::InvalidData);
    socket.set_read_timeout(Some(Duration::from_secs(10)))?;
    socket.set_write_timeout(Some(Duration::from_secs(10)))?;
    socket.set_nodelay(true)?;
    let key = vm::CmdKey::derive(&Uuid::parse(id).map_err(|_| bad())?);
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let mut header = Vec::new();
    let req = loop {
        let mut tmp = [0; 4096];
        let n = socket.read(&mut tmp)?;
        if n == 0 {
            return Ok(());
        }
        header.extend_from_slice(&tmp[..n]);
        match vm::request_progress(&header, &key, now) {
            vm::RequestProgress::Complete(r) => break r,
            vm::RequestProgress::NeedMore if header.len() < vm::REQUEST_HEADER_MAX => continue,
            _ => return Err(bad()),
        }
    };
    let mut incoming = header[req.consumed..].chain(socket.try_clone()?);
    let mut response = [0; 128];
    let n = vm::encode_response(&req, &mut response).map_err(|_| bad())?;
    socket.write_all(&response[..n])?;
    let mut dec = vm::ChunkDecoder::new(req.security, &req.body_key, &req.body_iv, req.option);
    let (key, iv) = vm::response_keys(&req.body_key, &req.body_iv);
    let mut padding = [0; 64];
    ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut padding)
        .map_err(|_| bad())?;
    let mut enc = vm::ChunkEncoder::new(req.security, &key, &iv, req.option, padding);
    let (mut buf, mut out) = (Vec::new(), Vec::new());
    let mut first = true;
    loop {
        match dec.progress(&buf).map_err(|_| bad())? {
            vm::ChunkProgress::NeedMore { needed } => {
                let pos = buf.len();
                buf.resize(needed, 0);
                incoming.read_exact(&mut buf[pos..])?;
            }
            vm::ChunkProgress::Complete { data, .. } => {
                if first {
                    println!("{}", data.len());
                    first = false;
                }
                if data.is_empty() {
                    return Ok(());
                }
                for piece in data.chunks(4096) {
                    enc.encode(piece, &mut out).map_err(|_| bad())?;
                    socket.write_all(&out)?;
                }
                buf.clear();
            }
        }
    }
}
fn main() -> io::Result<()> {
    let mut id = String::new();
    io::stdin().read_line(&mut id)?;
    let listener = TcpListener::bind("127.0.0.1:0")?;
    println!("{}", listener.local_addr()?.port());
    for s in listener.incoming() {
        let _ = echo(s?, id.trim());
    }
    Ok(())
}
