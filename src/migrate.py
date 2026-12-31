"""Opt-in read-only scanner for importing subscriptions and nodes from other local proxy clients.
Only runs when explicitly triggered by the user. Never exposes raw URLs, tokens, or full file
paths in public scan summaries."""
import hashlib
import json
import os
from pathlib import Path
import secrets
import sqlite3
from urllib.parse import urlsplit

import yaml

import nodes

MAX_SCAN_BYTES = 8 * 1024 * 1024
MAX_IMPORT_BYTES = 1048576
SKIP_NAMES = {
    "merge.yaml", "merge.yml", "profiles.yaml", "profiles.yml",
    "profile.yaml", "profile.yml", "list.yml", "list.yaml",
    "verge.yaml", "dns_config.yaml", "clash-verge.yaml", "clash-verge-check.yaml",
}


def _valid_https(url):
    s = str(url or "").strip()
    if not s or len(s) > 2048:
        return ""
    u = urlsplit(s)
    if u.scheme == "https" and u.hostname and u.username is None:
        return s
    return ""


def _safe_yaml_load(text):
    try:
        if any(isinstance(t, (yaml.tokens.AnchorToken, yaml.tokens.AliasToken)) for t in yaml.scan(text)):
            return None
        return yaml.safe_load(text)
    except Exception:
        return None


def _extract_parseable_text(path):
    """Read a local profile YAML and return text suitable for nodes.parse_report()."""
    if not path.is_file():
        return ""
    size = path.stat().st_size
    if size <= 0 or size > MAX_SCAN_BYTES:
        return ""
    raw = path.read_text("utf8", errors="ignore")
    if len(raw.encode("utf8")) <= MAX_IMPORT_BYTES:
        return raw
    # Large Clash configs often have huge `rules:` sections; extract only `proxies:` safely.
    obj = _safe_yaml_load(raw)
    if isinstance(obj, dict) and isinstance(obj.get("proxies"), list) and obj["proxies"]:
        slim = json.dumps({"proxies": obj["proxies"][:500]}, ensure_ascii=False)
        if len(slim.encode("utf8")) <= MAX_IMPORT_BYTES:
            return slim
    return ""


def _clean_profile_name(raw):
    s = str(raw or "").strip()
    for ext in (".yaml", ".yml"):
        if s.lower().endswith(ext) and len(s) > len(ext):
            s = s[:-len(ext)].strip()
    return s[:48]


def _normalize_usage(extra):
    if not isinstance(extra, dict):
        return None
    try:
        up = int(extra.get("upload") or 0)
        down = int(extra.get("download") or 0)
        total = int(extra.get("total") or 0)
        exp = int(extra.get("expire") or 0)
    except (TypeError, ValueError):
        return None
    if total > 0 or exp > 0 or up > 0 or down > 0:
        return {"upload": max(0, up), "download": max(0, down), "total": max(0, total), "expire": max(0, exp)}
    return None


def _extract_comment_url(raw):
    for ln in str(raw or "").splitlines()[:20]:
        s = ln.strip()
        if not s.startswith("#"):
            continue
        low = s.lower()
        for key in ("subscription-url:", "profile-url:", "sub-url:", "url:"):
            pos = low.find(key)
            if pos >= 0:
                u = _valid_https(s[pos + len(key):].strip())
                if u:
                    return u
    return ""


def _parse_verge_meta(base_dir):
    meta = {}
    for fname in ("profiles.yaml", "profile.yaml", "profiles.yml"):
        p = base_dir / fname
        if not p.is_file() or p.stat().st_size > 1024 * 1024:
            continue
        obj = _safe_yaml_load(p.read_text("utf8", errors="ignore"))
        items = obj.get("items") if isinstance(obj, dict) else None
        if not isinstance(items, list):
            continue
        for item in items:
            if not isinstance(item, dict):
                continue
            fname_key = str(item.get("file") or "").strip()
            uid = str(item.get("uid") or item.get("id") or "").strip()
            name = str(item.get("name") or item.get("desc") or "").strip()
            url = _valid_https(item.get("url") or "")
            usage = _normalize_usage(item.get("extra"))
            try:
                updated = int(item.get("updated") or 0)
            except (TypeError, ValueError):
                updated = 0
            for key in (fname_key, f"{uid}.yaml" if uid else "", f"{uid}.yml" if uid else ""):
                if key:
                    meta[key.lower()] = (name, url, usage, updated)
    return meta


def _parse_cfw_meta(profiles_dir):
    meta = {}
    p = profiles_dir / "list.yml"
    if not p.is_file() or p.stat().st_size > 1024 * 1024:
        return meta
    obj = _safe_yaml_load(p.read_text("utf8", errors="ignore"))
    files = obj.get("files") if isinstance(obj, dict) else None
    if not isinstance(files, list):
        return meta
    for item in files:
        if not isinstance(item, dict):
            continue
        key = str(item.get("time") or "").strip()
        name = str(item.get("name") or "").strip()
        url = _valid_https(item.get("url") or "")
        usage = _normalize_usage(item.get("subInfo") or item.get("extra"))
        if key:
            meta[key.lower()] = (name, url, usage, 0)
    return meta


def _parse_flclash_sqlite(base_dir, meta):
    db = base_dir / "database.sqlite"
    if not db.is_file() or db.stat().st_size > 32 * 1024 * 1024:
        return
    con = None
    try:
        uri = f"file:{db.resolve().as_posix()}?mode=ro"
        con = sqlite3.connect(uri, uri=True, timeout=1.0)
        cur = con.cursor()
        cols = {c[1] for c in cur.execute('PRAGMA table_info("profiles")')}
        if "id" not in cols:
            return
        sel = [c for c in ("id", "label", "url", "last_update_date", "subscription_info") if c in cols]
        for row in cur.execute(f'SELECT {", ".join(sel)} FROM "profiles"'):
            rec = dict(zip(sel, row))
            pid = str(rec.get("id") or "").strip()
            if not pid:
                continue
            label = str(rec.get("label") or "").strip()
            url = _valid_https(rec.get("url") or "")
            raw_si = rec.get("subscription_info")
            if isinstance(raw_si, str):
                try:
                    raw_si = json.loads(raw_si)
                except Exception:
                    raw_si = None
            usage = _normalize_usage(raw_si)
            try:
                upd = int(rec.get("last_update_date") or 0)
                if upd > 10**11:
                    upd //= 1000
            except (TypeError, ValueError):
                upd = 0
            meta[f"{pid}.yaml".lower()] = (label, url, usage, upd)
            meta[f"{pid}.yml".lower()] = (label, url, usage, upd)
    except Exception:
        return
    finally:
        if con is not None:
            try:
                con.close()
            except Exception:
                pass


def _parse_flclash_meta(base_dir):
    meta = {}
    sources = []
    for fname in ("shared_preferences.json", "config.json", "profiles.json"):
        sp = base_dir / fname
        if not sp.is_file() or sp.stat().st_size > 4 * 1024 * 1024:
            continue
        try:
            data = json.loads(sp.read_text("utf8", errors="ignore"))
        except Exception:
            continue
        if isinstance(data, list):
            sources.append(data)
        elif isinstance(data, dict):
            for key in ("flutter.config", "config", "flutter.profiles", "profiles"):
                val = data.get(key)
                if isinstance(val, str):
                    try:
                        val = json.loads(val)
                    except Exception:
                        val = None
                if isinstance(val, dict) and isinstance(val.get("profiles"), list):
                    sources.append(val["profiles"])
                elif isinstance(val, list):
                    sources.append(val)
    for profiles in sources:
        for item in profiles:
            if not isinstance(item, dict):
                continue
            pid = str(item.get("id") or "").strip()
            label = str(item.get("label") or item.get("name") or "").strip()
            url = _valid_https(item.get("url") or "")
            usage = _normalize_usage(item.get("subscriptionInfo") or item.get("extra"))
            if pid:
                meta[f"{pid}.yaml".lower()] = (label, url, usage, 0)
                meta[f"{pid}.yml".lower()] = (label, url, usage, 0)
    # Newer FlClash versions store profile labels, URLs, and subscriptionInfo in database.sqlite.
    _parse_flclash_sqlite(base_dir, meta)
    return meta


def default_client_roots():
    roots = []
    if os.name == "nt":
        appdata = Path(os.environ.get("APPDATA", ""))
        home = Path.home()
        if appdata.is_dir():
            roots.extend([
                ("FlClash", appdata / "com.follow" / "clash", "flclash"),
                ("Clash Verge Rev", appdata / "io.github.clash-verge-rev.clash-verge-rev", "verge"),
                ("Clash Verge", appdata / "clash-verge", "verge"),
                ("Mihomo Party", appdata / "mihomo-party", "verge"),
                ("Clash Nyanpasu", appdata / "clash-nyanpasu", "verge"),
            ])
        roots.append(("Clash for Windows", home / ".config" / "clash", "cfw"))
    else:
        home = Path.home()
        sup = home / "Library" / "Application Support"
        cfg = home / ".config"
        for base in (sup, cfg):
            if base.is_dir():
                roots.extend([
                    ("FlClash", base / "com.follow" / "clash", "flclash"),
                    ("Clash Verge Rev", base / "io.github.clash-verge-rev.clash-verge-rev", "verge"),
                    ("Mihomo Party", base / "mihomo-party", "verge"),
                    ("Clash", base / "clash", "cfw"),
                ])
    return roots


def lookup_profile_metadata(profile_ids, roots=None):
    """Lightweight read-only metadata lookup for already-imported profile IDs (no YAML proxy scan)."""
    wanted = {str(x).strip(): str(x).strip().lower() for x in (profile_ids or ()) if str(x).strip()}
    if not wanted:
        return {}
    found = {}
    for _app_name, base_dir, kind in (roots if roots is not None else default_client_roots()):
        base_dir = Path(base_dir)
        if not base_dir.is_dir():
            continue
        profiles_dir = base_dir / "profiles"
        if kind == "flclash":
            meta = _parse_flclash_meta(base_dir)
        elif kind == "cfw":
            meta = _parse_cfw_meta(profiles_dir if profiles_dir.is_dir() else base_dir)
        else:
            meta = _parse_verge_meta(base_dir)
        if not meta:
            continue
        for raw_id, low_id in wanted.items():
            if raw_id in found:
                continue
            hit = None
            for key in (f"{low_id}.yaml", f"{low_id}.yml", low_id):
                if key in meta:
                    hit = meta[key]
                    break
            if not hit:
                continue
            m_name, m_url, m_usage, m_updated = hit
            domain = urlsplit(m_url).hostname or "" if m_url else ""
            label = _clean_profile_name(m_name or domain)
            if (label and not label.isdigit()) or m_url or m_usage:
                found[raw_id] = {
                    "name": label if (label and not label.isdigit()) else "",
                    "url": m_url,
                    "usage": m_usage,
                    "updated": int(m_updated or 0),
                }
        if len(found) >= len(wanted):
            break
    return found


def scan_clients(roots=None):
    """Return (public_items, secret_map). Only safe display metadata enters public_items."""
    public_items = []
    secret_map = {}
    seen_hashes = set()

    for app_name, base_dir, kind in (roots if roots is not None else default_client_roots()):
        base_dir = Path(base_dir)
        if not base_dir.is_dir():
            continue
        profiles_dir = base_dir / "profiles"
        if kind == "flclash":
            meta = _parse_flclash_meta(base_dir)
        elif kind == "cfw":
            meta = _parse_cfw_meta(profiles_dir if profiles_dir.is_dir() else base_dir)
        else:
            meta = _parse_verge_meta(base_dir)

        candidates = []
        if profiles_dir.is_dir():
            for f in sorted(profiles_dir.iterdir()):
                if f.is_file() and f.suffix.lower() in (".yaml", ".yml") and f.name.lower() not in SKIP_NAMES:
                    candidates.append(f)
        # Fallback: active merged config.yaml when no named profiles exist
        if not candidates and (base_dir / "config.yaml").is_file():
            candidates.append(base_dir / "config.yaml")

        for f in candidates:
            raw = _extract_parseable_text(f)
            if not raw:
                continue
            try:
                entries, _ = nodes.parse_report(raw)
            except Exception:
                continue
            if not entries:
                continue
            sig = hashlib.sha256(
                json.dumps([(e["type"], e["server"], e["port"], e["name"]) for e in entries[:40]], sort_keys=True).encode("utf8")
            ).hexdigest()
            if sig in seen_hashes:
                continue
            seen_hashes.add(sig)

            m_name, m_url, m_usage, m_updated = meta.get(f.name.lower(), ("", "", None, 0))
            if not m_url:
                m_url = _extract_comment_url(raw)
            if not m_usage:
                m_usage = nodes.infer_userinfo_from_names(entries)
            if not m_updated:
                try:
                    m_updated = int(f.stat().st_mtime)
                except OSError:
                    m_updated = 0
            label = _clean_profile_name(m_name or (urlsplit(m_url).hostname if m_url else "") or f.stem)
            cid = "mig-" + secrets.token_hex(8)
            domain = urlsplit(m_url).hostname or "" if m_url else ""
            public_items.append({
                "id": cid,
                "app": app_name,
                "name": label,
                "count": len(entries),
                "hasUrl": bool(m_url),
                "domain": domain,
                "usage": m_usage,
                "updated": m_updated,
            })
            secret_map[cid] = {
                "path": str(f),
                "stem": f.stem,
                "sig": sig,
                "url": m_url,
                "app": app_name,
                "name": label,
                "usage": m_usage,
                "updated": m_updated,
            }
            if len(public_items) >= 24:
                return public_items, secret_map

    return public_items, secret_map


def read_candidate(candidate):
    """Read the selected local profile text for offline import."""
    if not isinstance(candidate, dict) or not candidate.get("path"):
        raise ValueError("迁移项已失效，请重新扫描")
    raw = _extract_parseable_text(Path(candidate["path"]))
    if not raw:
        raise ValueError("无法读取本地配置文件或文件为空")
    return raw, _valid_https(candidate.get("url") or "")
