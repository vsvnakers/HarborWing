use crate::{bad, Endpoint};
use http::{uri::Authority, Uri};
use std::io;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub enum Mode {
    Socks,
    Associate,
    Connect,
    Http(Vec<u8>, u64),
    HttpChunked(Vec<u8>),
}

// Keep any bytes after the header in the same buffered stream (e.g. a TLS ClientHello).
pub async fn header<S: AsyncBufRead + Unpin, T>(
    s: &mut S,
    parse: impl FnOnce(&[u8]) -> T,
) -> io::Result<T> {
    const LIMIT: usize = 32768;
    let first = s.fill_buf().await?;
    if let Some(pos) = first[..first.len().min(LIMIT)].windows(4).position(|w| w == b"\r\n\r\n") {
        let end = pos + 4;
        let parsed = parse(&first[..end]);
        s.consume(end);
        return Ok(parsed);
    }
    if first.is_empty() {
        return Err(bad());
    }
    let mut out = Vec::new();
    while out.len() < LIMIT {
        let data = s.fill_buf().await?;
        if data.is_empty() {
            break;
        }
        let mut n = 0;
        for b in data.iter().take(LIMIT - out.len()) {
            out.push(*b);
            n += 1;
            if out.ends_with(b"\r\n\r\n") {
                break;
            }
        }
        s.consume(n);
        if out.ends_with(b"\r\n\r\n") {
            return Ok(parse(&out));
        }
    }
    Err(bad())
}

pub async fn socks<S: AsyncBufRead + AsyncWrite + Unpin>(
    s: &mut S,
) -> io::Result<(Endpoint, Mode)> {
    if s.read_u8().await? != 5 {
        return Err(bad());
    }
    let mut methods = vec![0; s.read_u8().await? as usize];
    s.read_exact(&mut methods).await?;
    if !methods.contains(&0) {
        s.write_all(&[5, 255]).await?;
        return Err(bad());
    }
    s.write_all(&[5, 0]).await?;
    let mut prefix = [0; 3];
    s.read_exact(&mut prefix).await?;
    if !matches!(prefix, [5, 1 | 3, 0]) {
        s.write_all(&[5, 7, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
        return Err(bad());
    }
    let host = address(s).await?;
    let port = s.read_u16().await?;
    if prefix[1] == 3 {
        return Ok((Endpoint { host, port }, Mode::Associate));
    }
    Ok((Endpoint::new(&host, port)?, Mode::Socks))
}

pub async fn address<S: AsyncBufRead + Unpin>(s: &mut S) -> io::Result<String> {
    match s.read_u8().await? {
        1 => Ok(std::net::Ipv4Addr::from(s.read_u32().await?).to_string()),
        4 => Ok(std::net::Ipv6Addr::from(s.read_u128().await?).to_string()),
        3 => {
            let mut bytes = vec![0; s.read_u8().await? as usize];
            s.read_exact(&mut bytes).await?;
            String::from_utf8(bytes).map_err(|_| bad())
        }
        _ => Err(bad()),
    }
}

pub fn http_request(raw: &[u8]) -> io::Result<(Endpoint, Mode)> {
    let mut headers = [httparse::EMPTY_HEADER; 100];
    let mut req = httparse::Request::new(&mut headers);
    if !req.parse(raw).map_err(|_| bad())?.is_complete() {
        return Err(bad());
    }
    let method = req.method.ok_or_else(bad)?;
    let path = req.path.ok_or_else(bad)?;
    if method == "CONNECT" {
        let a: Authority = path.parse().map_err(|_| bad())?;
        if path.contains('@') {
            return Err(bad());
        }
        return Ok((
            Endpoint::new(a.host(), a.port_u16().ok_or_else(bad)?)?,
            Mode::Connect,
        ));
    }
    let uri: Uri = path.parse().map_err(|_| bad())?;
    let auth = uri.authority().ok_or_else(bad)?;
    if uri.scheme_str() != Some("http") || auth.as_str().contains('@') {
        return Err(bad());
    }
    let target = Endpoint::new(auth.host(), auth.port_u16().unwrap_or(80))?;
    let mut out = format!(
        "{method} {} HTTP/1.1\r\nHost: {auth}\r\nConnection: close\r\n",
        uri.path_and_query().map(|v| v.as_str()).unwrap_or("/")
    )
    .into_bytes();
    let mut length = None;
    let mut chunked = false;
    for h in req.headers.iter() {
        match h.name.to_ascii_lowercase().as_str() {
            "proxy-authorization"
            | "proxy-connection"
            | "connection"
            | "host"
            | "keep-alive"
            | "te" => continue,
            "upgrade" | "expect" | "trailer" => return Err(bad()),
            "transfer-encoding" => {
                if chunked {
                    return Err(bad());
                }
                let val = std::str::from_utf8(h.value)
                    .map_err(|_| bad())?
                    .trim()
                    .to_ascii_lowercase();
                if val != "chunked" {
                    return Err(bad());
                }
                chunked = true;
            }
            "content-length" => {
                if length.is_some() || !h.value.iter().all(u8::is_ascii_digit) {
                    return Err(bad());
                }
                length = Some(
                    std::str::from_utf8(h.value)
                        .map_err(|_| bad())?
                        .parse()
                        .map_err(|_| bad())?,
                );
            }
            _ => {}
        }
        out.extend(h.name.as_bytes());
        out.extend(b": ");
        out.extend(h.value);
        out.extend(b"\r\n");
    }
    // Reject Content-Length + Transfer-Encoding smuggling per RFC 9112.
    if chunked && length.is_some() {
        return Err(bad());
    }
    out.extend(b"\r\n");
    if chunked {
        Ok((target, Mode::HttpChunked(out)))
    } else {
        Ok((target, Mode::Http(out, length.unwrap_or(0))))
    }
}

async fn read_crlf_line<R: AsyncBufRead + Unpin>(r: &mut R, limit: usize) -> io::Result<Vec<u8>> {
    let mut line = Vec::with_capacity(64);
    while line.len() < limit {
        let buf = r.fill_buf().await?;
        if buf.is_empty() {
            return Err(bad());
        }
        let mut take = 0;
        let mut done = false;
        for &b in buf.iter().take(limit - line.len()) {
            line.push(b);
            take += 1;
            if line.ends_with(b"\r\n") {
                done = true;
                break;
            }
        }
        r.consume(take);
        if done {
            return Ok(line);
        }
    }
    Err(bad())
}

/// Strictly validates and forwards an HTTP/1.1 chunked request body.
pub async fn forward_chunked<R: AsyncBufRead + Unpin, W: AsyncWrite + Unpin>(
    r: &mut R,
    w: &mut W,
) -> io::Result<()> {
    loop {
        let line = read_crlf_line(r, 1024).await?;
        let text = std::str::from_utf8(&line[..line.len() - 2]).map_err(|_| bad())?;
        let size_str = text.split(';').next().unwrap_or("").trim();
        if size_str.is_empty() || !size_str.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(bad());
        }
        let size = u64::from_str_radix(size_str, 16).map_err(|_| bad())?;
        if size > 64 * 1024 * 1024 {
            return Err(bad());
        }
        w.write_all(&line).await?;
        if size == 0 {
            // Forward optional trailer headers until terminating CRLF
            loop {
                let trailer = read_crlf_line(r, 4096).await?;
                w.write_all(&trailer).await?;
                if trailer == b"\r\n" {
                    return Ok(());
                }
            }
        }
        let copied = tokio::io::copy(&mut r.take(size), w).await?;
        if copied != size {
            return Err(bad());
        }
        let mut crlf = [0u8; 2];
        r.read_exact(&mut crlf).await?;
        if &crlf != b"\r\n" {
            return Err(bad());
        }
        w.write_all(&crlf).await?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn header_keeps_the_limit_and_payload_across_buffer_boundaries() {
        let head = b"CONNECT a.test:443 HTTP/1.1\r\nHost: a.test\r\n\r\n";
        let bytes = [head.as_slice(), b"body"].concat();
        for capacity in [1, head.len() - 3, head.len() - 2, head.len() - 1, bytes.len()] {
            let mut reader = tokio::io::BufReader::with_capacity(capacity, bytes.as_slice());
            let (d, mode) = header(&mut reader, http_request).await.unwrap().unwrap();
            assert_eq!(d.host, "a.test");
            assert!(matches!(mode, Mode::Connect));
            let mut body = Vec::new();
            reader.read_to_end(&mut body).await.unwrap();
            assert_eq!(body, b"body");
        }
        for len in [32768, 32769] {
            let mut block = vec![b'x'; len - 4];
            block.extend_from_slice(b"\r\n\r\n");
            for capacity in [511, 65536] {
                let mut reader = tokio::io::BufReader::with_capacity(capacity, block.as_slice());
                let parsed = header(&mut reader, <[u8]>::len).await;
                assert_eq!(parsed.ok(), (len == 32768).then_some(len));
            }
        }
    }

    #[test]
    fn headers() {
        let (d, Mode::Http(bytes, 3)) = http_request(
            b"POST http://example.org/a?b HTTP/1.1\r\nHost: wrong\r\nProxy-Authorization: secret\r\nContent-Length: 3\r\n\r\n",
        )
        .unwrap() else {
            panic!()
        };
        assert_eq!(d.port, 80);
        let s = String::from_utf8(bytes).unwrap();
        assert!(s.starts_with("POST /a?b HTTP/1.1\r\nHost: example.org\r\n"));
        assert!(!s.contains("secret"));
        assert!(http_request(
            b"POST http://example.org/ HTTP/1.1\r\nContent-Length: 2\r\nContent-Length: 3\r\n\r\n"
        )
        .is_err());
        assert!(http_request(b"CONNECT name:0 HTTP/1.1\r\n\r\n").is_err());
    }

    #[test]
    fn chunked_and_smuggling_defense() {
        let (_, Mode::HttpChunked(bytes)) = http_request(
            b"POST http://example.org/upload HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n",
        )
        .unwrap() else {
            panic!()
        };
        let s = String::from_utf8(bytes).unwrap();
        assert!(s.contains("Transfer-Encoding: chunked\r\n"));
        // Reject CL + TE smuggling
        assert!(http_request(
            b"POST http://example.org/upload HTTP/1.1\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n"
        )
        .is_err());
    }

    #[tokio::test]
    async fn chunked_forwarding() {
        let raw = b"5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
        let mut reader = tokio::io::BufReader::new(&raw[..]);
        let mut out = Vec::new();
        forward_chunked(&mut reader, &mut out).await.unwrap();
        assert_eq!(out, raw);
    }
}
