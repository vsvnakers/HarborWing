"""Encrypted bounded configuration snapshots for safe preview and one-click rollback."""
import copy
import json
import secrets
import time
from pathlib import Path

import bridge as b

MAX_SNAPSHOTS = 12
SNAPSHOT_KEYS = (
    "default", "lines", "bypass", "channels", "nodes", "selected",
    "port", "portMode", "target", "speedRegion", "auto", "automatic",
    "autoFast", "fallback", "startupMode", "autoTakeover", "autostartSilent",
    "advanced", "extensions", "pins",
)


def _store_path():
    return b.HOME / "snapshots.bin"


def _extract_payload(data):
    out = {}
    for k in SNAPSHOT_KEYS:
        if k in data:
            out[k] = copy.deepcopy(data[k])
    return out


def _summarize(payload):
    lines = [
        ln.strip() for ln in str(payload.get("lines", "")).splitlines()
        if ln.strip() and not ln.strip().startswith("#")
    ]
    return {
        "nodes": len(payload.get("nodes") or ()),
        "rules": len(lines),
        "bypass": len(payload.get("bypass") or ()),
        "channels": sum(1 for c in (payload.get("channels") or ()) if isinstance(c, dict) and c.get("enabled")),
        "default": str(payload.get("default", "DIRECT")),
        "port": int(payload.get("port") or 7890),
    }


def _load_all():
    path = _store_path()
    if not path.is_file():
        return []
    try:
        raw = b.protect(path.read_bytes(), False)
        items = json.loads(raw.decode("utf-8"))
        if isinstance(items, list):
            return [x for x in items if isinstance(x, dict) and x.get("id") and isinstance(x.get("data"), dict)]
    except Exception:
        return []
    return []


def _save_all(items):
    path = _store_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    trimmed = items[:MAX_SNAPSHOTS]
    raw = json.dumps(trimmed, ensure_ascii=False).encode("utf-8")
    enc = b.protect(raw, True)
    tmp = path.with_suffix(".tmp")
    tmp.write_bytes(enc)
    tmp.replace(path)


def capture(data, reason="manual"):
    """Capture a bounded encrypted snapshot. Skips if identical to latest snapshot."""
    payload = _extract_payload(data)
    items = _load_all()
    if items and items[0].get("data") == payload:
        return None
    entry = {
        "id": secrets.token_hex(4),
        "ts": int(time.time()),
        "reason": str(reason or "manual")[:48],
        "summary": _summarize(payload),
        "data": payload,
    }
    items.insert(0, entry)
    _save_all(items)
    return {k: entry[k] for k in ("id", "ts", "reason", "summary")}


def list_public():
    return [{k: x[k] for k in ("id", "ts", "reason", "summary")} for x in _load_all()]


def get_data(snap_id):
    sid = str(snap_id or "").strip()
    for item in _load_all():
        if item.get("id") == sid:
            return copy.deepcopy(item["data"])
    return None


def delete_snapshot(snap_id):
    sid = str(snap_id or "").strip()
    items = _load_all()
    kept = [x for x in items if x.get("id") != sid]
    if len(kept) == len(items):
        return False
    _save_all(kept)
    return True


def diff_snapshot(snap_id, current_data):
    """Return a concise structural diff between a stored snapshot and current config."""
    snap_data = get_data(snap_id)
    if snap_data is None:
        return None
    cur = _extract_payload(current_data)
    cur_sum = _summarize(cur)
    snap_sum = _summarize(snap_data)
    changes = []
    if snap_sum["default"] != cur_sum["default"]:
        changes.append({"field": "default", "from": cur_sum["default"], "to": snap_sum["default"]})
    if snap_sum["port"] != cur_sum["port"]:
        changes.append({"field": "port", "from": cur_sum["port"], "to": snap_sum["port"]})
    if snap_data.get("lines", "") != cur.get("lines", ""):
        changes.append({"field": "rules", "from": cur_sum["rules"], "to": snap_sum["rules"]})
    if snap_data.get("bypass") != cur.get("bypass"):
        changes.append({"field": "bypass", "from": cur_sum["bypass"], "to": snap_sum["bypass"]})
    if snap_data.get("nodes") != cur.get("nodes"):
        changes.append({"field": "nodes", "from": cur_sum["nodes"], "to": snap_sum["nodes"]})
    if snap_data.get("channels") != cur.get("channels"):
        changes.append({"field": "channels", "from": cur_sum["channels"], "to": snap_sum["channels"]})
    if snap_data.get("advanced") != cur.get("advanced"):
        changes.append({"field": "advanced", "from": "cur", "to": "snap"})
    return {
        "id": snap_id,
        "summary": snap_sum,
        "current": cur_sum,
        "changes": changes,
    }
