//! Built-in offline GEOIP (PRIVATE, CN) and GEOSITE (private, cn, direct,
//! geolocation-!cn, proxy, gfw, ads, AI) matchers with O(log N) binary-search
//! IP ranges and O(labels) domain suffix lookup.
use std::{
    collections::HashSet,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    sync::OnceLock,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GeoIpTag {
    Dat(usize),
    Private,
    Cn,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GeoSiteTag {
    Dat(usize),
    Private,
    Cn,
    NotCn,
    Proxy,
    Gfw,
    Ads,
    OpenAi,
    Gemini,
    Claude,
    Ai,
}

impl GeoIpTag {
    pub fn parse(s: &str) -> Option<Self> {
        if let Some(i) = crate::geo_dat::lookup(true, s.trim()) {
            return Some(Self::Dat(i));
        }
        match s.trim().to_ascii_lowercase().as_str() {
            "private" | "lan" => Some(Self::Private),
            "cn" => Some(Self::Cn),
            _ => None,
        }
    }
}

impl GeoSiteTag {
    pub fn parse(s: &str) -> Option<Self> {
        if let Some(i) = crate::geo_dat::lookup(false, s.trim()) {
            return Some(Self::Dat(i));
        }
        match s.trim().to_ascii_lowercase().as_str() {
            "private" | "lan" => Some(Self::Private),
            "cn" | "direct" => Some(Self::Cn),
            "geolocation-!cn" | "!cn" => Some(Self::NotCn),
            "proxy" => Some(Self::Proxy),
            "gfw" => Some(Self::Gfw),
            "ads" | "category-ads" | "category-ads-all" => Some(Self::Ads),
            "openai" | "chatgpt" => Some(Self::OpenAi),
            "gemini" | "google-ai" => Some(Self::Gemini),
            "claude" | "anthropic" => Some(Self::Claude),
            "ai" => Some(Self::Ai),
            _ => None,
        }
    }
}

pub fn is_private_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_private_v4(v4),
        IpAddr::V6(v6) => is_private_v6(v6),
    }
}

fn is_private_v4(v4: Ipv4Addr) -> bool {
    let o = v4.octets();
    v4.is_private()
        || v4.is_loopback()
        || v4.is_link_local()
        || v4.is_broadcast()
        || v4.is_unspecified()
        || v4.is_multicast()
        // RFC 6598 CGNAT 100.64.0.0/10
        || (o[0] == 100 && (o[1] & 0xc0) == 64)
        // RFC 2544 benchmark / Fake-IP 198.18.0.0/15
        || (o[0] == 198 && (o[1] & 0xfe) == 18)
}

fn is_private_v6(v6: Ipv6Addr) -> bool {
    if let Some(v4) = v6.to_ipv4_mapped() {
        return is_private_v4(v4);
    }
    let seg = v6.segments();
    v6.is_loopback()
        || v6.is_unspecified()
        || v6.is_multicast()
        // fc00::/7 ULA
        || (seg[0] & 0xfe00) == 0xfc00
        // fe80::/10 link-local
        || (seg[0] & 0xffc0) == 0xfe80
}

fn parse_cidr_v4(s: &str) -> Option<(u32, u32)> {
    let raw = s
        .trim()
        .trim_start_matches('-')
        .trim()
        .trim_matches(['\'', '"']);
    let raw = raw
        .strip_prefix("IP-CIDR,")
        .or_else(|| raw.strip_prefix("ip-cidr,"))
        .unwrap_or(raw)
        .split(',')
        .next()?;
    let (ip_s, p_s) = raw.trim().split_once('/')?;
    let ip: Ipv4Addr = ip_s.parse().ok()?;
    let prefix: u32 = p_s.parse().ok()?;
    if prefix > 32 {
        return None;
    }
    let mask = if prefix == 0 {
        0u32
    } else {
        !0u32 << (32 - prefix)
    };
    let start = u32::from(ip) & mask;
    let end = start | !mask;
    Some((start, end))
}

fn parse_cidr_v6(s: &str) -> Option<(u128, u128)> {
    let raw = s
        .trim()
        .trim_start_matches('-')
        .trim()
        .trim_matches(['\'', '"']);
    let raw = raw
        .strip_prefix("IP-CIDR6,")
        .or_else(|| raw.strip_prefix("ip-cidr6,"))
        .unwrap_or(raw)
        .split(',')
        .next()?;
    let (ip_s, p_s) = raw.trim().split_once('/')?;
    let ip: Ipv6Addr = ip_s.parse().ok()?;
    let prefix: u32 = p_s.parse().ok()?;
    if prefix > 128 {
        return None;
    }
    let mask = if prefix == 0 {
        0u128
    } else {
        !0u128 << (128 - prefix)
    };
    let start = u128::from(ip) & mask;
    let end = start | !mask;
    Some((start, end))
}

pub(crate) fn merge_ranges_u128(mut raw: Vec<(u128, u128)>) -> Vec<(u128, u128)> {
    raw.sort_unstable();
    let mut merged: Vec<(u128, u128)> = Vec::with_capacity(raw.len());
    for (s, e) in raw {
        if let Some(last) = merged.last_mut() {
            if s <= last.1.saturating_add(1) {
                last.1 = last.1.max(e);
                continue;
            }
        }
        merged.push((s, e));
    }
    merged
}

fn parse_domain_line(line: &str) -> Option<String> {
    let mut s = line.trim();
    if s.is_empty() || s.starts_with('#') || s.starts_with("payload:") {
        return None;
    }
    s = s.trim_start_matches('-').trim().trim_matches(['\'', '"']);
    for prefix in [
        "DOMAIN-SUFFIX,",
        "DOMAIN,",
        "domain-suffix,",
        "domain,",
        "domain:",
        "full:",
        "+.",
        "*.",
    ] {
        if let Some(rest) = s.strip_prefix(prefix) {
            s = rest;
        }
    }
    s = s.split(',').next()?.trim().trim_start_matches('.');
    if s.is_empty()
        || s.len() > 253
        || s.contains([' ', '\t', '/', ':', '*'])
        || !s
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
    {
        return None;
    }
    Some(s.to_ascii_lowercase())
}

fn load_domain_set(env_var: &str, builtin: &[&str]) -> HashSet<String> {
    let mut set: HashSet<String> = builtin.iter().map(|s| (*s).to_string()).collect();
    if let Ok(path) = std::env::var(env_var) {
        if let Ok(text) = std::fs::read_to_string(path) {
            for line in text.lines().take(250_000) {
                if let Some(dom) = parse_domain_line(line) {
                    set.insert(dom);
                }
            }
        }
    }
    set
}

fn merge_ranges(mut raw: Vec<(u32, u32)>) -> Vec<(u32, u32)> {
    raw.sort_unstable();
    let mut merged: Vec<(u32, u32)> = Vec::with_capacity(raw.len());
    for (s, e) in raw {
        if let Some(last) = merged.last_mut() {
            if s <= last.1.saturating_add(1) {
                last.1 = last.1.max(e);
                continue;
            }
        }
        merged.push((s, e));
    }
    merged
}

/// Curated Mainland China IPv4 CIDRs (major APNIC ISP & cloud supernets),
/// optionally augmented/overridden by an external newline-delimited CIDR list
/// via `HARBORWING_GEOIP_CN`.
const BUILTIN_CN_CIDRS: &[&str] = &[
    "1.0.1.0/24", "1.0.2.0/23", "1.0.8.0/21", "1.0.32.0/19", "1.1.0.0/24", "1.1.2.0/23",
    "1.1.4.0/22", "1.1.8.0/21", "1.1.16.0/20", "1.1.32.0/19", "1.2.0.0/23", "1.2.4.0/22",
    "1.2.8.0/21", "1.2.16.0/20", "1.2.32.0/19", "1.2.64.0/18", "1.4.1.0/24", "1.4.4.0/22",
    "1.4.8.0/21", "1.4.16.0/20", "1.4.32.0/19", "1.4.64.0/18", "1.8.0.0/16", "1.10.0.0/21",
    "1.12.0.0/14", "1.24.0.0/13", "1.45.0.0/16", "1.48.0.0/15", "1.50.0.0/16", "1.56.0.0/13",
    "1.68.0.0/14", "1.80.0.0/13", "1.88.0.0/14", "1.92.0.0/14", "1.116.0.0/14", "1.180.0.0/14",
    "1.184.0.0/13", "1.192.0.0/13", "1.202.0.0/15", "1.204.0.0/14",
    "14.1.0.0/22", "14.16.0.0/12", "14.104.0.0/13", "14.112.0.0/12", "14.144.0.0/12",
    "14.204.0.0/15", "14.208.0.0/12", "27.8.0.0/13", "27.16.0.0/12", "27.36.0.0/14",
    "27.40.0.0/13", "27.50.128.0/17", "27.54.192.0/18", "27.112.0.0/16", "27.128.0.0/15",
    "27.148.0.0/14", "27.152.0.0/13", "27.184.0.0/13", "27.192.0.0/11", "27.224.0.0/14",
    "36.0.0.0/12", "36.16.0.0/12", "36.32.0.0/14", "36.40.0.0/13", "36.48.0.0/14",
    "36.56.0.0/13", "36.64.0.0/16", "36.96.0.0/11", "36.128.0.0/10", "36.192.0.0/11",
    "39.64.0.0/11", "39.96.0.0/13", "39.104.0.0/13", "39.128.0.0/10",
    "42.4.0.0/14", "42.48.0.0/14", "42.52.0.0/14", "42.56.0.0/16", "42.62.0.0/15",
    "42.80.0.0/14", "42.84.0.0/14", "42.88.0.0/13", "42.96.128.0/17", "42.120.0.0/15",
    "42.128.0.0/12", "42.176.0.0/14", "42.180.0.0/14", "42.192.0.0/14", "42.196.0.0/14",
    "42.202.0.0/15", "42.224.0.0/12", "42.240.0.0/13", "42.248.0.0/15",
    "43.224.0.0/14", "45.112.0.0/14", "47.92.0.0/14", "47.96.0.0/12", "47.112.0.0/14",
    "47.116.0.0/14", "47.120.0.0/15", "203.119.0.0/16",
    "49.4.0.0/15", "49.64.0.0/11", "49.96.0.0/16", "49.112.0.0/13", "49.120.0.0/15",
    "49.140.0.0/15", "49.208.0.0/13", "49.220.0.0/14", "49.232.0.0/14", "58.14.0.0/15",
    "58.16.0.0/13", "58.24.0.0/15", "58.30.0.0/15", "58.32.0.0/11", "58.66.0.0/15",
    "58.68.128.0/17", "58.82.0.0/15", "58.100.0.0/15", "58.128.0.0/13", "58.144.0.0/16",
    "58.154.0.0/15", "58.192.0.0/12", "58.208.0.0/12", "58.240.0.0/12",
    "59.32.0.0/11", "59.64.0.0/12", "59.80.0.0/15", "59.82.0.0/15", "59.108.0.0/14",
    "59.151.0.0/16", "59.172.0.0/14", "60.0.0.0/11", "60.160.0.0/11", "60.194.0.0/15",
    "60.200.0.0/13", "60.208.0.0/12", "60.224.0.0/15", "60.232.0.0/15", "60.247.0.0/16",
    "61.4.176.0/20", "61.48.0.0/13", "61.128.0.0/10", "61.232.0.0/13", "61.240.0.0/14",
    "101.0.0.0/16", "101.4.0.0/14", "101.16.0.0/12", "101.32.0.0/14", "101.36.0.0/14",
    "101.64.0.0/11", "101.96.0.0/16", "101.128.0.0/14", "101.192.0.0/11", "101.224.0.0/12",
    "101.240.0.0/13", "106.0.0.0/13", "106.8.0.0/13", "106.16.0.0/12", "106.32.0.0/12",
    "106.48.0.0/13", "106.56.0.0/14", "106.60.0.0/15", "106.75.0.0/16", "106.80.0.0/12",
    "106.108.0.0/14", "106.112.0.0/12", "106.224.0.0/13",
    "110.6.0.0/15", "110.16.0.0/14", "110.40.0.0/13", "110.52.0.0/14", "110.64.0.0/16",
    "110.72.0.0/13", "110.80.0.0/12", "110.96.0.0/11", "110.152.0.0/13", "110.166.0.0/15",
    "110.176.0.0/12", "110.192.0.0/11", "110.240.0.0/12",
    "111.0.0.0/10", "111.72.0.0/13", "111.112.0.0/12", "111.128.0.0/10", "111.192.0.0/11",
    "111.224.0.0/12", "112.0.0.0/10", "112.64.0.0/11", "112.96.0.0/11", "112.128.0.0/12",
    "112.192.0.0/12", "112.224.0.0/11", "113.0.0.0/11", "113.54.0.0/15", "113.64.0.0/10",
    "113.128.0.0/12", "113.194.0.0/15", "113.200.0.0/13", "113.208.0.0/12", "113.224.0.0/11",
    "114.16.0.0/12", "114.54.0.0/15", "114.64.0.0/14", "114.80.0.0/12", "114.96.0.0/11",
    "114.112.0.0/14", "114.114.114.0/24", "114.128.0.0/11", "114.212.0.0/14", "114.216.0.0/13",
    "114.224.0.0/11", "115.16.0.0/12", "115.48.0.0/12", "115.148.0.0/14", "115.152.0.0/13",
    "115.168.0.0/14", "115.192.0.0/11", "115.224.0.0/12", "116.0.0.0/11", "116.52.0.0/14",
    "116.64.0.0/14", "116.76.0.0/14", "116.112.0.0/12", "116.128.0.0/10", "116.192.0.0/11",
    "116.224.0.0/11", "117.0.0.0/10", "117.64.0.0/11", "117.96.0.0/12", "117.112.0.0/12",
    "117.128.0.0/10", "118.16.0.0/12", "118.72.0.0/13", "118.80.0.0/14", "118.112.0.0/12",
    "118.144.0.0/15", "118.176.0.0/12", "118.192.0.0/14", "118.212.0.0/15", "118.228.0.0/14",
    "118.244.0.0/14", "118.248.0.0/13", "119.0.0.0/11", "119.36.0.0/14", "119.40.0.0/15",
    "119.48.0.0/13", "119.56.0.0/15", "119.60.0.0/14", "119.84.0.0/14", "119.96.0.0/12",
    "119.112.0.0/12", "119.128.0.0/11", "119.160.0.0/12", "119.176.0.0/12", "119.192.0.0/12",
    "119.224.0.0/13", "119.232.0.0/14", "119.248.0.0/13",
    "120.0.0.0/11", "120.32.0.0/12", "120.48.0.0/14", "120.52.0.0/14", "120.64.0.0/11",
    "120.128.0.0/14", "120.192.0.0/10", "121.0.16.0/20", "121.8.0.0/13", "121.16.0.0/12",
    "121.32.0.0/13", "121.40.0.0/14", "121.48.0.0/15", "121.56.0.0/13", "121.68.0.0/14",
    "121.76.0.0/14", "121.192.0.0/12", "121.208.0.0/12", "121.224.0.0/11",
    "122.0.0.0/12", "122.48.0.0/14", "122.64.0.0/11", "122.96.0.0/14", "122.112.0.0/14",
    "122.136.0.0/13", "122.156.0.0/14", "122.188.0.0/14", "122.192.0.0/12", "122.224.0.0/11",
    "123.0.0.0/12", "123.48.0.0/13", "123.56.0.0/14", "123.64.0.0/10", "123.128.0.0/11",
    "123.160.0.0/11", "123.232.0.0/13", "123.244.0.0/14", "124.0.0.0/12", "124.42.0.0/16",
    "124.64.0.0/15", "124.72.0.0/13", "124.88.0.0/13", "124.112.0.0/12", "124.128.0.0/13",
    "124.160.0.0/13", "124.192.0.0/14", "124.200.0.0/13", "124.224.0.0/11",
    "125.32.0.0/11", "125.64.0.0/11", "125.104.0.0/13", "125.112.0.0/12", "125.192.0.0/13",
    "139.0.0.0/16", "139.128.0.0/15", "139.155.0.0/16", "139.196.0.0/14", "139.208.0.0/12",
    "140.205.0.0/16", "140.206.0.0/15", "140.224.0.0/12", "140.240.0.0/12",
    "150.138.0.0/15", "153.0.0.0/13", "153.32.0.0/13", "159.226.0.0/16",
    "166.111.0.0/16", "171.8.0.0/13", "171.34.0.0/15", "171.36.0.0/14", "171.40.0.0/13",
    "171.80.0.0/13", "171.88.0.0/14", "171.104.0.0/12", "171.208.0.0/12",
    "175.0.0.0/12", "175.16.0.0/12", "175.42.0.0/15", "175.44.0.0/16", "175.146.0.0/15",
    "175.148.0.0/14", "175.152.0.0/14", "175.160.0.0/12", "175.184.0.0/13",
    "180.76.0.0/16", "180.96.0.0/11", "180.136.0.0/13", "180.152.0.0/13", "180.160.0.0/12",
    "180.208.0.0/12", "182.32.0.0/11", "182.80.0.0/12", "182.96.0.0/11", "182.128.0.0/11",
    "182.192.0.0/12", "182.240.0.0/13", "183.0.0.0/10", "183.64.0.0/13", "183.128.0.0/10",
    "183.192.0.0/10",
    "202.96.0.0/12", "202.112.0.0/12", "202.192.0.0/12", "202.200.0.0/13",
    "210.25.0.0/16", "210.28.0.0/14", "210.32.0.0/12", "210.51.0.0/16", "210.72.0.0/13",
    "211.64.0.0/12", "211.80.0.0/13", "211.90.0.0/15", "211.92.0.0/13", "211.100.0.0/14",
    "211.136.0.0/13", "211.144.0.0/13", "211.152.0.0/13", "211.160.0.0/13",
    "218.0.0.0/11", "218.56.0.0/13", "218.64.0.0/11", "218.96.0.0/13", "218.104.0.0/14",
    "218.192.0.0/12", "218.240.0.0/13", "219.128.0.0/11", "219.216.0.0/12", "219.232.0.0/13",
    "220.160.0.0/11", "220.192.0.0/12", "220.248.0.0/14",
    "221.0.0.0/12", "221.176.0.0/12", "221.192.0.0/12", "221.208.0.0/12", "221.224.0.0/12",
    "222.16.0.0/12", "222.32.0.0/11", "222.64.0.0/11", "222.128.0.0/11", "222.160.0.0/11",
    "222.208.0.0/12", "222.240.0.0/12",
    "223.4.0.0/14", "223.64.0.0/11", "223.96.0.0/12", "223.112.0.0/12", "223.144.0.0/12",
    "223.160.0.0/14", "223.166.0.0/15", "223.198.0.0/15", "223.208.0.0/12", "223.240.0.0/12",
];

fn cn_v4_ranges() -> &'static Vec<(u32, u32)> {
    static RANGES: OnceLock<Vec<(u32, u32)>> = OnceLock::new();
    RANGES.get_or_init(|| {
        let mut raw = Vec::with_capacity(BUILTIN_CN_CIDRS.len());
        for &c in BUILTIN_CN_CIDRS {
            if let Some(r) = parse_cidr_v4(c) {
                raw.push(r);
            }
        }
        if let Ok(path) = std::env::var("HARBORWING_GEOIP_CN") {
            if let Ok(text) = std::fs::read_to_string(path) {
                for line in text.lines() {
                    let s = line.trim();
                    if s.is_empty() || s.starts_with('#') {
                        continue;
                    }
                    if let Some(r) = parse_cidr_v4(s) {
                        raw.push(r);
                    }
                }
            }
        }
        merge_ranges(raw)
    })
}

/// Official APNIC/CNNIC Mainland China IPv6 ISP & cloud supernets so offline
/// GEOIP,CN covers IPv6 domestic sites/apps before external Geo files are fetched.
const BUILTIN_CN_V6_CIDRS: &[&str] = &[
    "2001:250::/32",    // CERNET
    "2001:da8::/32",    // CERNET2
    "2400:3200::/32",   // Alibaba Cloud
    "2400:da00::/32",   // Baidu / CNNIC
    "2400:dd00::/32",   // Baidu Cloud
    "2401:b180::/32",   // China Telecom cloud
    "2402:4e00::/32",   // Tencent Cloud
    "2402:f000::/32",   // Tsinghua / CERNET
    "2403:d400::/32",   // Dr.Peng / CN
    "2404:c800::/32",   // CN ISP
    "2405:b500::/32",   // CN ISP
    "2406:d400::/32",   // CN ISP
    "2408:8000::/20",   // China Unicom
    "2409:8000::/20",   // China Mobile
    "240a:4000::/21",   // China Broadcast Network (CBN)
    "240c::/28",        // CSTNET / CERNET / Next-gen CN
    "240d:c000::/20",   // Huawei / CN Cloud
    "240e::/18",        // China Telecom
];

fn cn_v6_ranges() -> &'static Vec<(u128, u128)> {
    static RANGES: OnceLock<Vec<(u128, u128)>> = OnceLock::new();
    RANGES.get_or_init(|| {
        let mut raw = Vec::with_capacity(BUILTIN_CN_V6_CIDRS.len());
        for &c in BUILTIN_CN_V6_CIDRS {
            if let Some(r) = parse_cidr_v6(c) {
                raw.push(r);
            }
        }
        if let Ok(path) = std::env::var("HARBORWING_GEOIP_CN") {
            if let Ok(text) = std::fs::read_to_string(path) {
                for line in text.lines().take(250_000) {
                    let s = line.trim();
                    if s.is_empty() || s.starts_with('#') || !s.contains(':') {
                        continue;
                    }
                    if let Some(r) = parse_cidr_v6(s) {
                        raw.push(r);
                    }
                }
            }
        }
        merge_ranges_u128(raw)
    })
}

pub fn is_cn_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let val = u32::from(v4);
            let ranges = cn_v4_ranges();
            let idx = ranges.partition_point(|&(start, _)| start <= val);
            idx > 0 && val <= ranges[idx - 1].1
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_cn_ip(IpAddr::V4(v4));
            }
            let ranges = cn_v6_ranges();
            if ranges.is_empty() {
                return false;
            }
            let val = u128::from(v6);
            let idx = ranges.partition_point(|&(start, _)| start <= val);
            idx > 0 && val <= ranges[idx - 1].1
        }
    }
}

pub fn match_geoip(tag: GeoIpTag, ip: IpAddr) -> bool {
    match tag {
        GeoIpTag::Dat(i) => crate::geo_dat::contains(i,ip),
        GeoIpTag::Private => is_private_ip(ip),
        GeoIpTag::Cn => is_cn_ip(ip),
    }
}

fn cn_domain_set() -> &'static HashSet<String> {
    static SET: OnceLock<HashSet<String>> = OnceLock::new();
    SET.get_or_init(|| {
        load_domain_set(
            "HARBORWING_GEOSITE_CN",
            &[
            "cn", "xn--fiqs8s", "xn--fiqz9s",
            "baidu.com", "bdstatic.com", "bdimg.com", "bcebos.com",
            "qq.com", "wechat.com", "tenpay.com", "gtimg.com", "qpic.cn", "myqcloud.com",
            "tencent.com", "tencent-cloud.net", "tencent-cloud.com", "qcloud.com", "idqqimg.com",
            "wegame.com", "wegame.com.cn", "gcloudsdk.com", "gcloudcs.com",
            "anticheatexpert.com", "igamecj.com", "mihoyo.com",
            "wmsjsteam.com", "steamcontent.com", "steamserver.net", "battlenet.com.cn", "blizzard.cn",
            "taobao.com", "tmall.com", "alipay.com", "alipayobjects.com", "alicdn.com",
            "aliyun.com", "aliyuncs.com", "alibaba.com", "alibaba-inc.com", "antgroup.com",
            "1688.com", "amap.com", "autonavi.com",
            "dingtalk.com", "dingtalkapps.com", "dingding.xin", "laiwang.com", "ddurl.to",
            "youku.com", "ykimg.com", "ucweb.com", "ele.me", "fliggy.com",
            "jd.com", "360buyimg.com", "jcloudcs.com", "jdcloud.com",
            "bilibili.com", "bilivideo.com", "bilivideo.cn", "hdslb.com", "biliapi.com", "biliapi.net", "acgvideo.com", "szbdyd.com",
            "zhihu.com", "zhimg.com", "douban.com", "doubanio.com",
            "douyin.com", "douyinliving.com", "douyincdn.com", "douyinpic.com", "douyinvod.com", "douyinstatic.com",
            "iesdouyin.com", "amemv.com", "zijieapi.com",
            "bytedance.com", "byteimg.com", "bytetos.com", "bytegecko.com", "bytefcdnrd.com",
            "bytegoofy.com", "byted-static.com", "byteeffecttos.com", "bytednsdoc.com",
            "zjbyte.net", "zjcdn.com", "bdurl.net", "ixigua.com", "ixiguavideo.com",
            "toutiao.com", "toutiaovod.com", "toutiaoapi.com", "toutiaocdn.com", "toutiaocdn.net", "toutiaostatic.com",
            "snssdk.com", "pstatp.com",
            "feishu.cn", "feishu.net", "feishucdn.com", "larkoffice.com", "larksuite.com",
            "volcengine.com", "volccdn.com",
            "sapsf.cn", "sap.cn", "wps.com", "kdocs.cn", "shimo.im", "teambition.com",
            "cmbchina.com", "abchina.com", "ccb.com", "bankcomm.com", "pingan.com",
            "citicbank.com", "cebbank.com", "psbc.com", "10010.com",
            "weibo.com", "weibocdn.com", "sina.com", "sinaimg.cn",
            "163.com", "126.com", "126.net", "127.net", "netease.com", "ydstatic.com",
            "mi.com", "xiaomi.com", "miui.com", "xiaomicp.com",
            "huawei.com", "huaweicloud.com", "dbankcdn.com", "vmall.com",
            "oppo.com", "vivo.com", "meizu.com", "lenovo.com",
            "meituan.com", "meituan.net", "dpfile.com", "dianping.com",
            "pinduoduo.com", "pddpic.com", "yangkeduo.com",
            "ctrip.com", "qunar.com", "12306.cn",
            "csdn.net", "cnblogs.com", "oschina.net", "gitee.com", "juejin.cn", "segmentfault.com",
            "iqiyi.com", "qiyipic.com", "mgtv.com", "sohu.com", "sogou.com", "360.cn",
            "wps.cn", "wpscdn.cn", "kugou.com", "kuwo.cn", "ximalaya.com", "xmcdn.com",
            "xiaohongshu.com", "xhscdn.com", "kuaishou.com", "kwimgs.com", "yximgs.com", "gifshow.com",
            "ksapisrv.com", "kwaicdn.com", "kwaizt.com",
            "icbc.com.cn", "ccb.com", "cmbchina.com", "boc.cn", "abchina.com", "bankcomm.com",
            "10086.cn", "189.cn", "10010.com", "cctv.com", "xinhuanet.com", "people.com.cn",
            // OS connectivity checks, Windows Update, M365/Edge/Steam & Apple CN-edge CDNs (direct-first, auto-rescued via proxy if blocked)
            "msftconnecttest.com", "msftncsi.com", "windowsupdate.com", "delivery.mp.microsoft.com",
            "microsoftonline.com", "msftauth.net", "msauth.net", "cloud.microsoft", "msedge.net",
            "officecdn.microsoft.com", "steamcontent.com", "steamstatic.com", "steamserver.net",
            "dl.steam.clngaa.com", "st.dl.eccdnx.com", "st.dl.bscstorage.net",
            "icloud.com.cn", "apple-cloudkit.cn", "cdn-apple.com", "mzstatic.com", "aaplimg.com",
            // Major Mainland China CDNs & cloud edge networks
            "kunluncan.com", "kunlunar.com", "kunlunsl.com", "alikunlun.com",
            "qiniucdn.com", "clouddn.com", "qbox.me", "upyun.com", "upaiyun.com",
            "ksyun.com", "ks-cdn.com", "ucloud.cn", "cdngslb.com", "chinanetcenter.com",
            "wscdns.com", "wswebpic.com", "ourdvs.com", "lxdns.com", "trpcdn.net",
            "bdydns.com", "bdydns.net", "ovscdns.com", "ovscdns.net", "baishancdnx.cn",
            "lxdns.com", "wsdvs.com", "bytedns.net", "volcglb.com", "cdntips.net",
            "dnsv1.com", "myhuaweicloud.com", "cdnhwc1.com", "cdnhwc2.com", "jdcloud-oss.com",
            // Domestic Captcha, risk-control, payment & finance
            "geetest.com", "shumeipai.com", "fengkongcloud.com", "unionpay.com",
            "95516.com", "yeepay.com", "lakala.com", "cfca.com.cn",
            "eastmoney.com", "xueqiu.com", "cls.cn", "tianyancha.com", "qcc.com",
            // Domestic AI, cloud drives, mirrors, work & everyday apps
            "deepseek.com", "moonshot.cn", "kimi.ai", "doubao.com", "zhipuai.cn",
            "bigmodel.cn", "qianwen.com", "modelscope.cn", "npmmirror.com",
            "aliyundrive.com", "aliyundrive.net", "alipan.com", "alicloudccp.com",
            "quark.cn", "myquark.cn", "uc.cn", "uczzd.cn",
            "baidupcs.com", "baidupcs.cn", "baiduyun.com", "115.com", "115cdn.com", "115cdn.net",
            "123pan.com", "123pan.cn", "123684.com", "123865.com", "weiyun.com",
            "xunlei.com", "sandai.net", "xycdn.com", "jianguoyun.com",
            "gaode.com", "didi.cn", "xiaojukeji.com", "sf-express.com", "cainiao.com",
            "kuaidi100.com", "yuque.com", "jianshu.com", "shimo.im", "chaoxing.com",
            "cnki.net", "xuexi.cn", "taptap.cn", "taptap.com",
            "huya.com", "msstatic.com", "huyagame.cn", "hycdn.cn",
            "douyu.com", "douyucdn.cn", "douyucdn2.cn", "douyuscdn.com",
            "yy.com", "acfun.cn", "qidian.com", "zhipin.com", "bosszhipin.com",
            "36kr.com", "ithome.com", "chiphell.com", "hupu.com", "ngabbs.com",
            "smzdm.com", "vip.com", "suning.com",
            ],
        )
    })
}

fn private_domain_set() -> &'static HashSet<&'static str> {
    static SET: OnceLock<HashSet<&'static str>> = OnceLock::new();
    SET.get_or_init(|| {
        [
            "localhost", "local", "lan", "home.arpa", "internal", "intranet",
            "localdomain", "corp", "home",
        ]
        .into_iter()
        .collect()
    })
}

fn ads_domain_set() -> &'static HashSet<String> {
    static SET: OnceLock<HashSet<String>> = OnceLock::new();
    SET.get_or_init(|| {
        load_domain_set(
            "HARBORWING_GEOSITE_ADS",
            &[
            "doubleclick.net", "googlesyndication.com", "googleadservices.com",
            "adservice.google.com", "pagead2.googlesyndication.com",
            "cpro.baidu.com", "pos.baidu.com", "eclick.baidu.com", "hm.baidu.com",
            "umeng.com", "umengcloud.com", "pangolin-sdk-toutiao.com",
            "ads.tiktok.com", "analytics.tiktok.com", "ad.qq.com", "e.qq.com",
            "gdt.qq.com", "miaozhen.com", "cnzz.com", "tanx.com", "mmstat.com",
            "adnxs.com", "adsrvr.org", "taboola.com", "outbrain.com", "criteo.com",
            ],
        )
    })
}

fn proxy_domain_set() -> &'static HashSet<String> {
    static SET: OnceLock<HashSet<String>> = OnceLock::new();
    SET.get_or_init(|| {
        load_domain_set(
            "HARBORWING_GEOSITE_PROXY",
            &[
            "google.com", "googleapis.com", "googlevideo.com", "gstatic.com", "youtube.com",
            "ytimg.com", "ggpht.com", "facebook.com", "fbcdn.net", "instagram.com",
            "whatsapp.com", "whatsapp.net", "twitter.com", "x.com", "twimg.com", "t.co",
            "telegram.org", "telegram.me", "t.me", "telegra.ph", "wikipedia.org",
            "wikimedia.org", "github.com", "githubusercontent.com", "discord.com",
            "discordapp.net", "discord.gg", "reddit.com", "redd.it", "netflix.com",
            "nflxvideo.net", "spotify.com", "twitch.tv", "ttvnw.net", "dropbox.com",
            "medium.com", "pinterest.com", "tumblr.com", "signal.org", "proton.me",
            "protonmail.com", "archive.org", "duckduckgo.com", "vimeo.com",
            ],
        )
    })
}

fn gfw_domain_set() -> &'static HashSet<String> {
    static SET: OnceLock<HashSet<String>> = OnceLock::new();
    SET.get_or_init(|| {
        load_domain_set(
            "HARBORWING_GEOSITE_GFW",
            &[
            "google.com", "google.com.hk", "googleapis.com", "googlevideo.com", "gstatic.com",
            "youtube.com", "youtu.be", "ytimg.com", "ggpht.com", "blogspot.com",
            "facebook.com", "fbcdn.net", "instagram.com", "whatsapp.com", "whatsapp.net",
            "twitter.com", "x.com", "twimg.com", "t.co", "telegram.org", "telegram.me",
            "t.me", "telegra.ph", "wikipedia.org", "wikimedia.org", "wikileaks.org",
            "discord.com", "discordapp.net", "discord.gg", "reddit.com", "redd.it",
            "netflix.com", "nflxvideo.net", "spotify.com", "twitch.tv", "ttvnw.net",
            "soundcloud.com", "dropbox.com", "medium.com", "pinterest.com", "tumblr.com",
            "signal.org", "proton.me", "protonmail.com", "archive.org", "quora.com",
            "vimeo.com", "dailymotion.com", "behance.net", "flickr.com", "scribd.com",
            "slideshare.net", "duckduckgo.com", "nytimes.com", "bbc.com", "bbc.co.uk",
            ],
        )
    })
}

fn openai_domain_set() -> &'static HashSet<&'static str> {
    static SET: OnceLock<HashSet<&'static str>> = OnceLock::new();
    SET.get_or_init(|| {
        [
            "openai.com", "chatgpt.com", "oaistatic.com", "oaiusercontent.com",
            "sora.com", "openaicom.imgix.net", "chat.com", "ai.com", "openai.org",
            "openaiapi-site.azureedge.net",
        ]
        .into_iter()
        .collect()
    })
}

fn gemini_domain_set() -> &'static HashSet<&'static str> {
    static SET: OnceLock<HashSet<&'static str>> = OnceLock::new();
    SET.get_or_init(|| {
        [
            "gemini.google.com", "gemini.google", "aistudio.google.com", "aistudio.google",
            "generativelanguage.googleapis.com", "alkalimakersuite-pa.clients6.google.com",
            "ai.google.dev", "generativeai.google", "makersuite.google.com",
            "deepmind.com", "deepmind.google", "notebooklm.google.com", "notebooklm.google",
            "bard.google.com", "labs.google", "jules.google.com", "jules.google",
            "opal.google", "opal.withgoogle.com", "codeassist.google.com",
            "geller-pa.googleapis.com", "proactivebackend-pa.googleapis.com",
            "robinfrontend-pa.googleapis.com", "aisandbox-pa.googleapis.com",
            "aiplatform.googleapis.com", "cloudaicompanion.googleapis.com",
            "content-cloudaicompanion.googleapis.com",
            "cloudcode-pa.googleapis.com", "daily-cloudcode-pa.googleapis.com",
            "autopush-cloudcode-pa.googleapis.com", "staging-cloudcode-pa.googleapis.com",
            "cloudcode-pa.sandbox.googleapis.com", "daily-cloudcode-pa.sandbox.googleapis.com",
            "antigravity.google", "antigravity-unleashed.goog",
            "antigravity-pa.googleapis.com", "daily-antigravity-pa.googleapis.com",
            "autopush-antigravity-pa.googleapis.com",
            "antigravity-auto-updater-release.storage.googleapis.com",
        ]
        .into_iter()
        .collect()
    })
}

fn claude_domain_set() -> &'static HashSet<&'static str> {
    static SET: OnceLock<HashSet<&'static str>> = OnceLock::new();
    SET.get_or_init(|| {
        [
            "claude.ai", "anthropic.com", "claude.com", "claudeusercontent.com",
            "clau.de", "claude.gg", "claude.new",
        ]
        .into_iter()
        .collect()
    })
}

fn other_ai_domain_set() -> &'static HashSet<&'static str> {
    static SET: OnceLock<HashSet<&'static str>> = OnceLock::new();
    SET.get_or_init(|| {
        [
            "perplexity.ai", "poe.com", "grok.com", "x.ai", "copilot.microsoft.com",
            "mistral.ai", "groq.com", "cohere.com", "huggingface.co",
            "cursor.sh", "cursor.com", "windsurf.com", "codeium.com",
            "deepseek.com", "openrouter.ai", "trae.ai", "kiro.dev",
        ]
        .into_iter()
        .collect()
    })
}

pub(crate) fn matches_suffix_set<S: std::borrow::Borrow<str> + Eq + std::hash::Hash>(
    host: &str,
    set: &HashSet<S>,
) -> bool {
    let mut rem = host;
    loop {
        if set.contains(rem) {
            return true;
        }
        match rem.find('.') {
            Some(dot) => rem = &rem[dot + 1..],
            None => return false,
        }
    }
}

pub fn match_geosite(tag: GeoSiteTag, host: &str) -> bool {
    if host.is_empty() || host.parse::<IpAddr>().is_ok() {
        return false;
    }
    match tag {
        GeoSiteTag::Dat(i) => crate::geo_dat::matches(i,host),
        GeoSiteTag::Private => {
            !host.contains('.') || matches_suffix_set(host, private_domain_set())
        }
        GeoSiteTag::Cn => matches_suffix_set(host, cn_domain_set()),
        GeoSiteTag::NotCn => {
            host.contains('.')
                && !matches_suffix_set(host, private_domain_set())
                && (!matches_suffix_set(host, cn_domain_set())
                    || matches_suffix_set(host, proxy_domain_set()))
        }
        GeoSiteTag::Proxy => matches_suffix_set(host, proxy_domain_set()),
        GeoSiteTag::Gfw => matches_suffix_set(host, gfw_domain_set()),
        GeoSiteTag::Ads => matches_suffix_set(host, ads_domain_set()),
        GeoSiteTag::OpenAi => matches_suffix_set(host, openai_domain_set()),
        GeoSiteTag::Gemini => matches_suffix_set(host, gemini_domain_set()),
        GeoSiteTag::Claude => matches_suffix_set(host, claude_domain_set()),
        GeoSiteTag::Ai => {
            matches_suffix_set(host, openai_domain_set())
                || matches_suffix_set(host, gemini_domain_set())
                || matches_suffix_set(host, claude_domain_set())
                || matches_suffix_set(host, other_ai_domain_set())
        }
    }
}

fn direct_first_cdn_set() -> &'static HashSet<&'static str> {
    static SET: OnceLock<HashSet<&'static str>> = OnceLock::new();
    SET.get_or_init(|| {
        [
            "microsoftonline.com", "msftauth.net", "msauth.net", "cloud.microsoft",
            "msedge.net", "office.com", "office365.com", "officecdn.microsoft.com",
            "live.com", "outlook.com", "windowsupdate.com", "delivery.mp.microsoft.com",
            "msftconnecttest.com", "msftncsi.com",
            "cdn-apple.com", "mzstatic.com", "aaplimg.com", "icloud.com.cn", "apple-cloudkit.cn",
            "steamcontent.com", "steamstatic.com", "steamserver.net",
            "dl.steam.clngaa.com", "st.dl.eccdnx.com", "st.dl.bscstorage.net",
        ]
        .into_iter()
        .collect()
    })
}

/// High-bandwidth global services with nearby CN edge nodes that should try DIRECT first
/// to save proxy bandwidth, and transparently rescue via proxy if direct fails or resets.
pub fn is_direct_first_cdn(host: &str) -> bool {
    matches_suffix_set(host, direct_first_cdn_set())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn geoip_private_and_cn() {
        assert!(match_geoip(GeoIpTag::Private, "192.168.1.1".parse().unwrap()));
        assert!(match_geoip(GeoIpTag::Private, "10.0.0.5".parse().unwrap()));
        assert!(match_geoip(GeoIpTag::Private, "100.64.1.1".parse().unwrap()));
        assert!(match_geoip(GeoIpTag::Private, "fe80::1".parse().unwrap()));
        assert!(!match_geoip(GeoIpTag::Private, "8.8.8.8".parse().unwrap()));

        assert!(match_geoip(GeoIpTag::Cn, "114.114.114.114".parse().unwrap()));
        assert!(match_geoip(GeoIpTag::Cn, "223.5.5.5".parse().unwrap()));
        assert!(match_geoip(GeoIpTag::Cn, "180.76.76.76".parse().unwrap()));
        assert!(match_geoip(GeoIpTag::Cn, "240e:123::1".parse().unwrap()));
        assert!(match_geoip(GeoIpTag::Cn, "2409:8000::1".parse().unwrap()));
        assert!(match_geoip(GeoIpTag::Cn, "2408:8000::1".parse().unwrap()));
        assert!(!match_geoip(GeoIpTag::Cn, "2606:4700::1111".parse().unwrap()));
        assert!(!match_geoip(GeoIpTag::Cn, "8.8.8.8".parse().unwrap()));
        assert!(!match_geoip(GeoIpTag::Cn, "1.1.1.1".parse().unwrap()));
    }

    #[test]
    fn geosite_matching() {
        assert!(match_geosite(GeoSiteTag::Private, "localhost"));
        assert!(match_geosite(GeoSiteTag::Private, "printer.lan"));
        assert!(match_geosite(GeoSiteTag::Cn, "www.baidu.com"));
        assert!(match_geosite(GeoSiteTag::Cn, "api.bilibili.com"));
        assert!(match_geosite(GeoSiteTag::Cn, "example.cn"));
        assert!(match_geosite(GeoSiteTag::Cn, "www.msftconnecttest.com"));
        assert!(match_geosite(GeoSiteTag::Cn, "api.geetest.com"));
        assert!(match_geosite(GeoSiteTag::Cn, "chat.deepseek.com"));
        assert!(match_geosite(GeoSiteTag::Cn, "img.kunluncan.com"));
        assert!(!match_geosite(GeoSiteTag::Cn, "github.com"));
        assert!(match_geosite(GeoSiteTag::NotCn, "github.com"));
        assert!(!match_geosite(GeoSiteTag::NotCn, "www.baidu.com"));
        assert!(!match_geosite(GeoSiteTag::NotCn, "localhost"));
        assert!(match_geosite(GeoSiteTag::Ads, "ad.doubleclick.net"));
        assert!(match_geosite(GeoSiteTag::OpenAi, "api.openai.com"));
        assert!(match_geosite(GeoSiteTag::OpenAi, "chatgpt.com"));
        assert!(match_geosite(GeoSiteTag::Gemini, "gemini.google.com"));
        assert!(match_geosite(GeoSiteTag::Gemini, "aistudio.google.com"));
        assert!(match_geosite(GeoSiteTag::Claude, "claude.ai"));
        assert!(match_geosite(GeoSiteTag::Claude, "api.anthropic.com"));
        assert!(match_geosite(GeoSiteTag::Ai, "perplexity.ai"));
        assert!(match_geosite(GeoSiteTag::Ai, "claude.ai"));
        assert_eq!(GeoSiteTag::parse("direct"), Some(GeoSiteTag::Cn));
        assert_eq!(GeoSiteTag::parse("gfw"), Some(GeoSiteTag::Gfw));
        assert_eq!(GeoSiteTag::parse("proxy"), Some(GeoSiteTag::Proxy));
        assert_eq!(GeoSiteTag::parse("geolocation-!cn"), Some(GeoSiteTag::NotCn));
        assert!(match_geosite(GeoSiteTag::Gfw, "www.youtube.com"));
        assert!(!match_geosite(GeoSiteTag::Gfw, "www.baidu.com"));
        assert!(match_geosite(GeoSiteTag::Proxy, "github.com"));
        assert!(!match_geosite(GeoSiteTag::Proxy, "www.baidu.com"));
        assert!(match_geosite(GeoSiteTag::Cn, "login.microsoftonline.com"));
        assert!(match_geosite(GeoSiteTag::Cn, "cr.m365copilotapp.svc.cloud.microsoft"));
        assert!(is_direct_first_cdn("login.microsoftonline.com"));
        assert!(is_direct_first_cdn("cr.m365copilotapp.svc.cloud.microsoft"));
        assert!(!is_direct_first_cdn("copilot.microsoft.com"));
        assert!(!is_direct_first_cdn("www.douyin.com"));
        assert!(match_geosite(GeoSiteTag::Cn, "dl.alicloudccp.com"));
        assert!(match_geosite(GeoSiteTag::Cn, "pds.myquark.cn"));
        assert!(match_geosite(GeoSiteTag::Cn, "d.baidupcs.com"));
        assert!(match_geosite(GeoSiteTag::Cn, "cdn.115cdn.com"));
        assert!(match_geosite(GeoSiteTag::Cn, "dl.xycdn.com"));
        assert!(!is_direct_first_cdn("dl.alicloudccp.com"));
        assert!(!is_direct_first_cdn("d.baidupcs.com"));
    }

    #[test]
    fn external_geo_parsers_handle_v4_v6_and_domain_formats() {
        assert_eq!(parse_cidr_v4("- '114.114.114.0/24'"), parse_cidr_v4("114.114.114.0/24"));
        assert_eq!(parse_cidr_v4("IP-CIDR,223.5.5.0/24,no-resolve"), parse_cidr_v4("223.5.5.0/24"));
        let v6 = parse_cidr_v6("240e::/20").unwrap();
        let ip6 = u128::from("240e:123::1".parse::<Ipv6Addr>().unwrap());
        assert!(ip6 >= v6.0 && ip6 <= v6.1);
        assert_eq!(parse_domain_line("  - '+.Example.CN'").as_deref(), Some("example.cn"));
        assert_eq!(parse_domain_line("DOMAIN-SUFFIX,tracker.test,REJECT").as_deref(), Some("tracker.test"));
        assert_eq!(parse_domain_line("domain:foo.bar").as_deref(), Some("foo.bar"));
        assert!(parse_domain_line("payload:").is_none());
        assert!(parse_domain_line("# comment").is_none());
    }
}
