"""Complete GeoIP/GeoSite text database updater and remote rule-set provider cache.
All downloaded data stays inside the current user's isolated HarborWing home directory."""
import hashlib
import secrets
import os
from functools import lru_cache
from ipaddress import ip_address, ip_network
import json
from pathlib import Path
import time
from urllib import request
from urllib.parse import urlsplit

import bridge as b
import filters

GEO_DIR = b.HOME / "geo"
GEO_META = GEO_DIR / "meta.json"
RULESETS_DIR = b.HOME / "rulesets"

MAX_GEO_BYTES = 6 * 1024 * 1024
MAX_RULESET_BYTES = 1024 * 1024
MAX_RULE_PROVIDERS = 16

GEO_SPECS = {
    "geoip_cn": {
        "env": "HARBORWING_GEOIP_CN",
        "file": "geoip-cn.txt",
        "label": "GeoIP · 中国大陆 IPv4/IPv6",
        "kind": "cidr",
        "url": "https://raw.githubusercontent.com/Loyalsoldier/geoip/release/text/cn.txt",
        "mirrors": (
            "https://fastly.jsdelivr.net/gh/Loyalsoldier/geoip@release/text/cn.txt",
            "https://gcore.jsdelivr.net/gh/Loyalsoldier/geoip@release/text/cn.txt",
        ),
    },
    "geosite_cn": {
        "env": "HARBORWING_GEOSITE_CN",
        "file": "geosite-cn.txt",
        "label": "GeoSite · 中国大陆 / 直连域名",
        "kind": "domain",
        "url": "https://raw.githubusercontent.com/Loyalsoldier/v2ray-rules-dat/release/direct-list.txt",
        "mirrors": (
            "https://fastly.jsdelivr.net/gh/Loyalsoldier/v2ray-rules-dat@release/direct-list.txt",
            "https://gcore.jsdelivr.net/gh/Loyalsoldier/v2ray-rules-dat@release/direct-list.txt",
        ),
    },
    "geosite_ads": {
        "env": "HARBORWING_GEOSITE_ADS",
        "file": "geosite-ads.txt",
        "label": "GeoSite · 广告与追踪器拦截库",
        "kind": "domain",
        "url": "https://raw.githubusercontent.com/Loyalsoldier/v2ray-rules-dat/release/reject-list.txt",
        "mirrors": (
            "https://fastly.jsdelivr.net/gh/Loyalsoldier/v2ray-rules-dat@release/reject-list.txt",
            "https://gcore.jsdelivr.net/gh/Loyalsoldier/v2ray-rules-dat@release/reject-list.txt",
        ),
    },
    "geosite_proxy": {
        "env": "HARBORWING_GEOSITE_PROXY",
        "file": "geosite-proxy.txt",
        "label": "GeoSite · 国际/代理域名（geolocation-!cn）",
        "kind": "domain",
        "url": "https://raw.githubusercontent.com/Loyalsoldier/v2ray-rules-dat/release/proxy-list.txt",
        "mirrors": (
            "https://fastly.jsdelivr.net/gh/Loyalsoldier/v2ray-rules-dat@release/proxy-list.txt",
            "https://gcore.jsdelivr.net/gh/Loyalsoldier/v2ray-rules-dat@release/proxy-list.txt",
        ),
    },
    "geosite_gfw": {
        "env": "HARBORWING_GEOSITE_GFW",
        "file": "geosite-gfw.txt",
        "label": "GeoSite · GFW 屏蔽域名列表",
        "kind": "domain",
        "url": "https://raw.githubusercontent.com/Loyalsoldier/clash-rules/release/gfw.txt",
        "mirrors": (
            "https://fastly.jsdelivr.net/gh/Loyalsoldier/clash-rules@release/gfw.txt",
            "https://gcore.jsdelivr.net/gh/Loyalsoldier/clash-rules@release/gfw.txt",
        ),
    },
}


def _validate_https(url):
    raw = str(url or "").strip()
    u = urlsplit(raw)
    if u.scheme != "https" or not u.hostname or u.username is not None or len(raw) > 2048:
        raise ValueError("仅支持不带凭据的 HTTPS 规则/数据库地址")
    return raw


class _HttpsRedirect(request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return super().redirect_request(req, fp, code, msg, headers, _validate_https(newurl))


def _fetch_bytes(url, max_bytes, proxy=None, timeout=25):
    url = _validate_https(url)
    handlers = [request.ProxyHandler(proxy)] if proxy is not None else []
    opener = request.build_opener(_HttpsRedirect(), *handlers)
    req = request.Request(url, headers={"User-Agent": "HarborWing/0.6"})
    with opener.open(req, timeout=timeout) as resp:
        data = resp.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise ValueError(f"远端文件超过 {max_bytes // 1048576} MiB 大小限制")
    return data


def _fetch_text(url, max_bytes, proxy=None, timeout=25):
    return _fetch_bytes(url, max_bytes, proxy, timeout).decode("utf-8", errors="strict")


def _clean_cidr_lines(text):
    out = []
    seen = set()
    for line in text.splitlines():
        s = line.strip().lstrip("-").strip().strip("'\"")
        if not s or s.startswith("#"):
            continue
        for prefix in ("IP-CIDR,", "IP-CIDR6,", "ip-cidr,", "ip-cidr6,"):
            if s.startswith(prefix):
                s = s[len(prefix):]
        s = s.split(",", 1)[0].strip()
        try:
            net = str(ip_network(s, strict=False))
        except ValueError:
            continue
        if net not in seen:
            seen.add(net)
            out.append(net)
    return out


def _clean_domain_lines(text):
    out = []
    seen = set()
    for line in text.splitlines():
        s = line.strip()
        if not s or s.startswith("#") or s.startswith("payload:"):
            continue
        s = s.lstrip("-").strip().strip("'\"")
        for prefix in ("DOMAIN-SUFFIX,", "DOMAIN,", "domain-suffix,", "domain,", "domain:", "full:", "+.", "*."):
            if s.startswith(prefix):
                s = s[len(prefix):]
        s = s.split(",", 1)[0].strip().lstrip(".").lower()
        if not s or len(s) > 253 or any(c in s for c in " \t/:*@"):
            continue
        if all(c.isalnum() or c in "-." for c in s) and s not in seen:
            seen.add(s)
            out.append(s)
    return out


def _load_meta():
    if GEO_META.is_file():
        try:
            data = json.loads(GEO_META.read_text(encoding="utf8"))
            if isinstance(data, dict):
                return data
        except Exception:
            pass
    return {"items": {}}


def _save_meta(meta):
    GEO_DIR.mkdir(parents=True, exist_ok=True)
    tmp = GEO_META.with_suffix(".tmp")
    tmp.write_text(json.dumps(meta, ensure_ascii=False, indent=2), encoding="utf8")
    tmp.replace(GEO_META)


def import_geo_text(key, raw_text, source_label="本地导入"):
    spec = GEO_SPECS.get(key)
    if not spec:
        raise ValueError("未知 Geo 数据库类型")
    items = _clean_cidr_lines(raw_text) if spec["kind"] == "cidr" else _clean_domain_lines(raw_text)
    if not items:
        raise ValueError(f"{spec['label']} 中未解析到有效条目")
    GEO_DIR.mkdir(parents=True, exist_ok=True)
    dest = GEO_DIR / spec["file"]
    tmp = dest.with_suffix(".tmp")
    tmp.write_text("\n".join(items) + "\n", encoding="utf8")
    tmp.replace(dest)
    meta = _load_meta()
    meta.setdefault("items", {})[key] = {
        "count": len(items),
        "updated": int(time.time()),
        "source": source_label,
    }
    _save_meta(meta)
    return len(items)


def _fetch_text_with_mirrors(candidates, max_bytes, proxy=None, timeout=20):
    last_err = None
    # Try primary/mirrors via proxy first (if available), then direct CDN mirrors as fallback.
    attempts = []
    if proxy:
        for u in candidates:
            attempts.append((u, proxy))
    for u in candidates:
        attempts.append((u, {}))
    for u, px in attempts:
        try:
            return _fetch_text(u, max_bytes, proxy=px, timeout=timeout), u
        except Exception as exc:
            last_err = exc
    if last_err:
        raise last_err
    raise ValueError("未能获取 Geo 数据库")


def update_geo_all(proxy=None, urls=None):
    results = {}
    for key, spec in GEO_SPECS.items():
        custom = (urls or {}).get(key)
        candidates = (custom,) if custom else (spec["url"], *spec.get("mirrors", ()))
        raw, used = _fetch_text_with_mirrors(candidates, MAX_GEO_BYTES, proxy=proxy)
        count = import_geo_text(key, raw, source_label=urlsplit(used).hostname or "HTTPS")
        results[key] = count
    return results


def geo_needs_refresh(max_age=7 * 86400, now=None):
    """Return True when core CN/GFW Geo text lists are missing or older than max_age."""
    clock = time.time() if now is None else now
    meta = _load_meta().get("items", {})
    for key in ("geoip_cn", "geosite_cn", "geosite_gfw", "geosite_ads"):
        spec = GEO_SPECS[key]
        f = GEO_DIR / spec["file"]
        if not f.is_file() or f.stat().st_size == 0:
            return True
        updated = int((meta.get(key) or {}).get("updated", 0))
        if updated <= 0 or clock - updated >= max_age:
            return True
    return False


DAT_FILES = {"geoip": ("HARBORWING_IP_DAT", "geoip.dat"),
             "geosite": ("HARBORWING_SITE_DAT", "geosite.dat")}


def dat_file(kind):
    key, name = DAT_FILES[kind]
    return Path(os.environ.get(key) or GEO_DIR / name)


def _integer(f):
    value = 0
    for shift in range(0, 64, 7):
        b = f.read(1)
        if not b or (shift == 63 and b[0] > 1):
            raise ValueError("Invalid Protobuf integer")
        value |= (b[0] & 127) << shift
        if b[0] < 128:
            return value
    raise ValueError("Invalid Protobuf integer")


@lru_cache(maxsize=8)
def _index_dat(path, size, modified):
    # Skip the payload of each group. Only Rust compiles networks and domains.
    tags = set()
    with path.open("rb") as f:
        while f.tell() < size:
            if _integer(f) != 10:
                raise ValueError("Expected Geo list")
            length = _integer(f)
            end = f.tell() + length
            if end > size or _integer(f) != 10 or len(tags) >= 65536:
                raise ValueError("Invalid Geo group")
            n = _integer(f)
            if not 0 < n <= 256 or f.tell() + n > end:
                raise ValueError("Invalid Geo name")
            tags.add(f.read(n).decode("ascii").lower())
            f.seek(end)
    return frozenset(tags)


def dat_tags(kind):
    path = dat_file(kind)
    try:
        st = path.stat()
        if 0 < st.st_size <= 128 << 20:
            return _index_dat(path, st.st_size, st.st_mtime_ns)
    except (OSError, ValueError):
        pass
    return frozenset()


def update_dat(proxy=None):
    """Stage both lists before replacing either. Never write to user overrides."""
    import tempfile
    base = "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/"
    if any(os.environ.get(key) for key, _ in DAT_FILES.values()):
        raise ValueError("正在使用外部 DAT 文件，请在数据源处更新")
    GEO_DIR.mkdir(parents=True, exist_ok=True)
    counts = {}
    with tempfile.TemporaryDirectory(dir=GEO_DIR) as td:
        stage = Path(td)
        for kind, (_, name) in DAT_FILES.items():
            sums = _fetch_text(base + name + ".sha256sum", 1024, proxy).split()
            data = _fetch_bytes(base + name, 128 << 20, proxy, timeout=90)
            if not sums or hashlib.sha256(data).hexdigest() != sums[0].lower():
                raise ValueError(f"{name} 校验失败，已保留原数据库")
            path = stage / name
            path.write_bytes(data)
            tags = _index_dat(path, len(data), path.stat().st_mtime_ns)
            if "cn" not in tags:
                raise ValueError(f"{name} 缺少基础标签")
            counts[kind] = len(tags)
        installed = []
        try:
            for _, name in DAT_FILES.values():
                dest, backup = GEO_DIR / name, stage / (name + ".old")
                if dest.exists():
                    os.link(dest, backup)
                (stage / name).replace(dest)
                installed.append((dest, backup))
        except OSError:
            for dest, backup in reversed(installed):
                if backup.exists():
                    backup.replace(dest)
                else:
                    dest.unlink(missing_ok=True)
            raise
    _index_dat.cache_clear()
    return counts


def geo_env():
    env = {key: str(dat_file(kind).resolve()) for kind, (key, _) in DAT_FILES.items()
           if dat_tags(kind)}
    for key, spec in GEO_SPECS.items():
        f = GEO_DIR / spec["file"]
        if f.is_file() and f.stat().st_size > 0:
            env[spec["env"]] = str(f.resolve())
    return env


def geo_status():
    meta = _load_meta().get("items", {})
    out = []
    for key, spec in GEO_SPECS.items():
        f = GEO_DIR / spec["file"]
        exists = f.is_file() and f.stat().st_size > 0
        info = meta.get(key, {}) if exists else {}
        out.append({
            "key": key,
            "label": spec["label"],
            "installed": exists,
            "count": int(info.get("count", 0)) if exists else 0,
            "updated": int(info.get("updated", 0)) if exists else 0,
        })
    for kind, (_, name) in DAT_FILES.items():
        tags = dat_tags(kind)
        if tags:
            out.append(dict(key=kind, label=name, installed=True, count=len(tags), updated=0))
    return out


# ==================== Remote Rule-Set Providers ====================
def _ruleset_path(rid):
    safe = "".join(c for c in str(rid) if c.isalnum() or c in "-_")[:32]
    if not safe:
        raise ValueError("无效规则集标识")
    return RULESETS_DIR / f"{safe}.txt"


def make_ruleset_id(name, url):
    # A create and refresh can share a Windows clock tick. Keep generations independent.
    return "rs-" + secrets.token_hex(12)


def save_ruleset_cache(rid, rule_lines):
    RULESETS_DIR.mkdir(parents=True, exist_ok=True)
    dest = _ruleset_path(rid)
    tmp = dest.with_suffix(".tmp")
    tmp.write_text("\n".join(rule_lines) + ("\n" if rule_lines else ""), encoding="utf8")
    tmp.replace(dest)


def load_ruleset_cache(rid):
    try:
        p = _ruleset_path(rid)
        if p.is_file():
            return p.read_text(encoding="utf8")
    except (OSError, ValueError):
        pass
    return ""


def delete_ruleset_cache(rid):
    try:
        _ruleset_path(rid).unlink(missing_ok=True)
    except (OSError, ValueError):
        pass


def _parse_remote_ruleset(raw, act):
    """Parse remote Clash YAML/text rule-sets (tolerant of large files & unsupported entries)."""
    # Fast path: reuse strict filters.import_ruleset for small clean payloads
    if len(raw.encode("utf8")) <= 262144:
        try:
            lines = filters.import_ruleset(raw, act)
            if lines:
                return lines, 0
        except ValueError:
            pass
    out = {}
    skipped = 0
    for row in raw.lstrip("\ufeff").splitlines():
        s = row.strip()
        if not s or s.startswith("#") or s.startswith("payload:"):
            continue
        if s.startswith("- "):
            s = s[2:].strip()
        s = s.strip("'\"")
        if not s:
            continue
        try:
            fields = [p.strip() for p in s.split(",")]
            if len(fields) == 1:
                v = fields[0]
                if v.startswith("+."):
                    v = filters.domain(v[2:])
                elif v.startswith("*."):
                    v = filters.domain(v[2:])
                elif "/" in v:
                    v = str(ip_network(v, strict=False))
                else:
                    try:
                        ip_address(v)
                    except ValueError:
                        v = "=" + filters.domain(v)
            else:
                kind, val = fields[0].upper(), fields[1]
                if kind in ("IP-CIDR", "IP-CIDR6"):
                    v = str(ip_network(val, strict=False))
                elif kind in ("DOMAIN", "DOMAIN-SUFFIX"):
                    v = ("=" if kind == "DOMAIN" else "") + filters.domain(val)
                elif kind in ("DOMAIN-KEYWORD", "NETWORK", "DST-PORT"):
                    v = {"DOMAIN-KEYWORD": "keyword", "NETWORK": "network", "DST-PORT": "port"}[kind] + ":" + val
                elif kind in ("PROCESS-NAME", "GEOIP", "GEOSITE"):
                    v = {"PROCESS-NAME": "proc", "GEOIP": "geoip", "GEOSITE": "geosite"}[kind] + ":" + val
                else:
                    skipped += 1
                    continue
            out[act + " " + filters.normalize(v)] = None
            if len(out) >= 25000:
                break
        except (ValueError, TypeError):
            skipped += 1
    return list(out), skipped


def fetch_ruleset(url, action, proxy=None):
    act = filters.normalize_action(action)
    if not act:
        raise ValueError("请选择有效的规则集出口动作")
    raw = _fetch_text(url, MAX_RULESET_BYTES, proxy=proxy)
    lines, skipped = _parse_remote_ruleset(raw, act)
    if not lines:
        raise ValueError("远端规则集未解析到有效规则")
    return lines, skipped


def compile_rule_sources(rule_sources, actions, nodes=(), delays=None, stats=None):
    compiled = []
    for src in rule_sources or ():
        if not isinstance(src, dict) or not src.get("enabled"):
            continue
        rid = src.get("cacheId") or src.get("id")
        if not rid:
            continue
        text = load_ruleset_cache(rid)
        if not text.strip():
            continue
        # Re-bind action if user changed the provider's action after caching
        override_act = filters.normalize_action(src.get("action") or "")
        if override_act:
            rebound = []
            for raw in text.splitlines():
                s = raw.strip()
                if not s or s.startswith("#"):
                    continue
                parts = s.split(None, 1)
                if len(parts) == 2:
                    rebound.append(f"{override_act} {parts[1]}")
            text = "\n".join(rebound)
        try:
            compiled.extend(filters.compile_rules(text, actions, nodes, delays=delays, stats=stats))
        except ValueError:
            # Skip broken/orphaned provider without breaking core startup
            continue
    return compiled
