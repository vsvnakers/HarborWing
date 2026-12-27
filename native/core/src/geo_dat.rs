//! Read V2Ray GeoIPList / GeoSiteList. Index once, compile only referenced groups.
use regex_automata::meta::Regex;
use std::{collections::HashSet, net::IpAddr, sync::OnceLock};

fn varint(buf: &mut &[u8]) -> Option<u64> {
    let mut n = 0;
    for shift in (0..64).step_by(7) {
        let (&x, tail) = buf.split_first()?;
        *buf = tail;
        if shift == 63 && x > 1 {
            return None;
        }
        n |= u64::from(x & 127) << shift;
        if x < 128 {
            return Some(n);
        }
    }
    None
}

fn field<'a>(buf: &mut &'a [u8]) -> Option<(u64, u64, &'a [u8])> {
    let key = varint(buf)?;
    if key < 8 {
        return None;
    }
    let len = match key & 7 {
        0 => return Some((key, varint(buf)?, &[])),
        1 => 8,
        2 => usize::try_from(varint(buf)?).ok()?,
        5 => 4,
        _ => return None,
    };
    let (data, tail) = buf.split_at_checked(len)?;
    *buf = tail;
    Some((key, 0, data))
}

#[derive(Default)]
struct Group {
    ranges: [Vec<(u128, u128)>; 2],
    inverse: bool,
    suffix: HashSet<String>,
    exact: HashSet<String>,
    patterns: Option<Regex>,
}

impl Group {
    fn compile(mut raw: &[u8], ip: bool) -> Option<Self> {
        let mut g = Self::default();
        let mut patterns = Vec::new();
        let mut count = 0;
        while !raw.is_empty() {
            let (key, n, mut data) = field(&mut raw)?;
            if ip && key == 24 {
                g.inverse = n != 0
            }
            if key != 18 {
                continue;
            }
            count += 1;
            if count > 2_000_000 {
                return None;
            }
            let (mut kind, mut value) = (0, None);
            while !data.is_empty() {
                match (ip, field(&mut data)?) {
                    (true, (10, _, v)) | (false, (18, _, v)) => value = Some(v),
                    (true, (16, n, _)) | (false, (8, n, _)) => kind = n,
                    _ => {}
                }
            }
            let v = value?;
            if ip {
                let (idx, x, bits) = match v.len() {
                    4 => (0, u32::from_be_bytes(v.try_into().ok()?) as u128, 32u64),
                    16 => (1, u128::from_be_bytes(v.try_into().ok()?), 128),
                    _ => return None,
                };
                let mask = 1u128
                    .checked_shl(bits.checked_sub(kind)? as u32)
                    .unwrap_or(0)
                    .wrapping_sub(1);
                g.ranges[idx].push((x & !mask, x | mask));
            } else {
                let s = std::str::from_utf8(v).ok()?;
                if s.is_empty() {
                    return None;
                }
                match kind {
                    0 => patterns.push(regex_syntax::escape(&s.to_ascii_lowercase())),
                    1 => patterns.push(s.to_owned()),
                    2 => {
                        g.suffix.insert(s.to_ascii_lowercase());
                    }
                    3 => {
                        g.exact.insert(s.to_ascii_lowercase());
                    }
                    _ => return None,
                }
            }
        }
        if count == 0 {
            return None;
        }
        for r in &mut g.ranges {
            *r = super::geo::merge_ranges_u128(std::mem::take(r))
        }
        if !patterns.is_empty() {
            g.patterns = Some(Regex::new_many(&patterns).ok()?)
        }
        Some(g)
    }
    fn contains(&self, addr: IpAddr) -> bool {
        let (idx, x) = match addr {
            IpAddr::V4(v) => (0, u32::from(v) as u128),
            IpAddr::V6(v) => (1, u128::from(v)),
        };
        let r = &self.ranges[idx];
        let i = r.partition_point(|&(a, _)| a <= x);
        (i > 0 && x <= r[i - 1].1) ^ self.inverse
    }
    fn matches(&self, host: &str) -> bool {
        self.exact.contains(host)
            || super::geo::matches_suffix_set(host, &self.suffix)
            || self.patterns.as_ref().is_some_and(|r| r.is_match(host))
    }
}

struct Entry {
    name: String,
    start: usize,
    end: usize,
    group: OnceLock<Option<Group>>,
}
struct Db {
    raw: Vec<u8>,
    entries: Vec<Entry>,
}
impl Db {
    fn index(raw: Vec<u8>) -> Option<Self> {
        let mut buf = raw.as_slice();
        let mut entries = Vec::new();
        while !buf.is_empty() {
            let (key, _, mut group) = field(&mut buf)?;
            if key != 10 {
                continue;
            }
            let end = raw.len() - buf.len();
            let start = end - group.len();
            loop {
                let (key, _, s) = field(&mut group)?;
                if key == 10 {
                    if s.is_empty() || s.len() > 256 || entries.len() >= 65536 {
                        return None;
                    }
                    entries.push(Entry {
                        name: std::str::from_utf8(s).ok()?.to_ascii_lowercase(),
                        start,
                        end,
                        group: OnceLock::new(),
                    });
                    break;
                }
            }
        }
        Some(Self { raw, entries })
    }
}
fn database(ip: bool) -> Option<&'static Db> {
    static IPS: OnceLock<Option<Db>> = OnceLock::new();
    static SITES: OnceLock<Option<Db>> = OnceLock::new();
    let (slot, key) = if ip {
        (&IPS, "HARBORWING_IP_DAT")
    } else {
        (&SITES, "HARBORWING_SITE_DAT")
    };
    slot.get_or_init(|| {
        use std::io::Read;
        let f = std::fs::File::open(std::env::var_os(key)?).ok()?;
        let mut data = Vec::new();
        let limit = 128 << 20;
        if f.take(limit + 1).read_to_end(&mut data).ok()? as u64 > limit {
            return None;
        }
        Db::index(data)
    })
    .as_ref()
}
fn group(ip: bool, index: usize) -> Option<&'static Group> {
    let db = database(ip)?;
    let e = db.entries.get(index)?;
    e.group
        .get_or_init(|| Group::compile(&db.raw[e.start..e.end], ip))
        .as_ref()
}
pub fn lookup(ip: bool, name: &str) -> Option<usize> {
    let i = database(ip)?
        .entries
        .iter()
        .position(|e| e.name.eq_ignore_ascii_case(name))?;
    group(ip, i)?;
    Some(i)
}
pub fn contains(i: usize, addr: IpAddr) -> bool {
    group(true, i).is_some_and(|g| g.contains(addr))
}
pub fn matches(i: usize, host: &str) -> bool {
    group(false, i).is_some_and(|g| g.matches(host))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn dat_cidr_and_domains() {
        let ips = Group::compile(b"\x12\x08\x0a\x04\x08\x08\x08\x00\x10\x18", true).unwrap();
        assert!(ips.contains("8.8.8.8".parse().unwrap()));
        assert!(!ips.contains("8.8.9.0".parse().unwrap()));
        let sites=Group::compile(b"\x12\x07\x08\x02\x12\x03foo\x12\x07\x08\x03\x12\x03bar\x12\x06\x08\x01\x12\x02^x\x12\x03\x12\x01+",false).unwrap();
        assert!(
            sites.matches("a.foo")
                && sites.matches("bar")
                && sites.matches("xyz")
                && sites.matches("a+b")
        );
        assert!(!sites.matches("a.bar") && !sites.matches("afoo"));
        assert!(Db::index(vec![10, 10, 1]).is_none());
        assert!(Group::compile(b"\x12\x08\x0a\x04\x08\x08\x08\x00\x10\x21", true).is_none());
    }
}
