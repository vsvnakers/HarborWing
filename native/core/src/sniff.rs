//! Zero-copy TLS ClientHello SNI and HTTP/1.x Host header sniffer.
//! Used for raw-IP connections (e.g. TUN mode when bypassing Fake-IP) so domain-based
//! routing rules still apply accurately without modifying a single byte of the stream.

/// Attempts to sniff a domain name from the initial payload bytes of a TCP stream.
/// Supports TLS ClientHello SNI (RFC 6066) and plain HTTP/1.x `Host:` headers.
pub fn sniff_domain(data: &[u8]) -> Option<String> {
    if data.is_empty() {
        return None;
    }
    if data[0] == 0x16 {
        if let Some(sni) = sniff_tls_sni(data) {
            return Some(sni);
        }
    }
    sniff_http_host(data)
}

/// Parses a TLS record containing a ClientHello handshake and extracts the SNI host_name.
pub fn sniff_tls_sni(data: &[u8]) -> Option<String> {
    // TLS record header: type(1)=0x16, version(2)=0x0300..=0x0304, length(2)
    if data.len() < 5 || data[0] != 0x16 || data[1] != 0x03 {
        return None;
    }
    let rec_len = u16::from_be_bytes([data[3], data[4]]) as usize;
    let rec_end = (5 + rec_len).min(data.len());
    let rec = &data[5..rec_end];

    // Handshake header: msg_type(1)=0x01 (ClientHello), length(3)
    if rec.len() < 4 || rec[0] != 0x01 {
        return None;
    }
    let hs_len = ((rec[1] as usize) << 16) | ((rec[2] as usize) << 8) | (rec[3] as usize);
    let hs_end = (4 + hs_len).min(rec.len());
    let mut pos = 4;
    // ClientHello: legacy_version(2) + random(32) = 34 bytes
    if pos + 34 > hs_end {
        return None;
    }
    pos += 34;

    // Session ID: len(1) + bytes
    if pos + 1 > hs_end {
        return None;
    }
    let sid_len = rec[pos] as usize;
    pos += 1 + sid_len;
    if pos + 2 > hs_end {
        return None;
    }

    // Cipher suites: len(2) + bytes
    let cs_len = u16::from_be_bytes([rec[pos], rec[pos + 1]]) as usize;
    pos += 2 + cs_len;
    if pos + 1 > hs_end {
        return None;
    }

    // Compression methods: len(1) + bytes
    let cm_len = rec[pos] as usize;
    pos += 1 + cm_len;
    if pos + 2 > hs_end {
        return None;
    }

    // Extensions: len(2) + entries
    let ext_total = u16::from_be_bytes([rec[pos], rec[pos + 1]]) as usize;
    pos += 2;
    let ext_end = (pos + ext_total).min(hs_end);

    while pos + 4 <= ext_end {
        let ext_type = u16::from_be_bytes([rec[pos], rec[pos + 1]]);
        let ext_len = u16::from_be_bytes([rec[pos + 2], rec[pos + 3]]) as usize;
        pos += 4;
        if pos + ext_len > ext_end {
            break;
        }
        if ext_type == 0x0000 {
            // server_name extension: list_len(2), name_type(1)=0x00, name_len(2), name
            let ext = &rec[pos..pos + ext_len];
            if ext.len() < 5 {
                return None;
            }
            let list_len = u16::from_be_bytes([ext[0], ext[1]]) as usize;
            let list_end = (2 + list_len).min(ext.len());
            let mut ep = 2;
            while ep + 3 <= list_end {
                let name_type = ext[ep];
                let name_len = u16::from_be_bytes([ext[ep + 1], ext[ep + 2]]) as usize;
                ep += 3;
                if ep + name_len > list_end {
                    break;
                }
                if name_type == 0x00 && name_len > 0 && name_len <= 253 {
                    let raw = std::str::from_utf8(&ext[ep..ep + name_len]).ok()?;
                    let cleaned = raw.strip_suffix('.').unwrap_or(raw).to_ascii_lowercase();
                    if is_valid_hostname(&cleaned) {
                        return Some(cleaned);
                    }
                }
                ep += name_len;
            }
            return None;
        }
        pos += ext_len;
    }
    None
}

/// Extracts the `Host` header from an HTTP/1.x request prefix.
pub fn sniff_http_host(data: &[u8]) -> Option<String> {
    const METHODS: &[&[u8]] = &[
        b"GET ",
        b"POST ",
        b"HEAD ",
        b"PUT ",
        b"DELETE ",
        b"OPTIONS ",
        b"PATCH ",
    ];
    if !METHODS.iter().any(|m| data.starts_with(m)) {
        return None;
    }
    let text = std::str::from_utf8(&data[..data.len().min(4096)]).ok()?;
    for line in text.split("\r\n").skip(1) {
        if line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("host") {
                let raw = v.trim();
                let host = raw
                    .strip_prefix('[')
                    .and_then(|s| s.split(']').next())
                    .unwrap_or_else(|| raw.split(':').next().unwrap_or(raw));
                let cleaned = host.strip_suffix('.').unwrap_or(host).to_ascii_lowercase();
                if is_valid_hostname(&cleaned) {
                    return Some(cleaned);
                }
            }
        }
    }
    None
}

fn is_valid_hostname(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 || host.parse::<std::net::IpAddr>().is_ok() {
        return false;
    }
    host.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_client_hello(sni: &str) -> Vec<u8> {
        let name = sni.as_bytes();
        let mut sni_ext = Vec::new();
        sni_ext.extend_from_slice(&((name.len() + 3) as u16).to_be_bytes());
        sni_ext.push(0x00);
        sni_ext.extend_from_slice(&(name.len() as u16).to_be_bytes());
        sni_ext.extend_from_slice(name);

        let mut exts = Vec::new();
        exts.extend_from_slice(&0u16.to_be_bytes());
        exts.extend_from_slice(&(sni_ext.len() as u16).to_be_bytes());
        exts.extend_from_slice(&sni_ext);

        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2
        body.extend_from_slice(&[0u8; 32]); // random
        body.push(0); // session id len
        body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]); // 1 cipher suite
        body.extend_from_slice(&[0x01, 0x00]); // compression
        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(&exts);

        let mut hs = vec![
            0x01,
            0,
            ((body.len() >> 8) & 0xff) as u8,
            (body.len() & 0xff) as u8,
        ];
        hs.extend_from_slice(&body);

        let mut rec = vec![0x16, 0x03, 0x01];
        rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        rec.extend_from_slice(&hs);
        rec
    }

    #[test]
    fn sniffs_tls_sni_and_http_host() {
        let hello = build_client_hello("API.Example.Org");
        assert_eq!(sniff_domain(&hello).as_deref(), Some("api.example.org"));
        assert_eq!(
            sniff_domain(b"GET /index.html HTTP/1.1\r\nHost: Web.Example.Net:8080\r\n\r\n")
                .as_deref(),
            Some("web.example.net")
        );
        // Raw IP host should not be returned as a domain
        assert_eq!(
            sniff_domain(b"GET / HTTP/1.1\r\nHost: 1.2.3.4\r\n\r\n"),
            None
        );
    }
}
