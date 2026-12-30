"""Minute usage, attributed once per exit and service. Host names are session-only by default."""
from collections import OrderedDict
from contextlib import closing, nullcontext
import hashlib
import ipaddress
import json
import secrets
import sqlite3
import threading
import time

import filters

RETENTION = 30 * 24 * 60
UNKNOWN = "unassigned"
# Specific services win over the overlapping umbrella and platform rules.
SERVICES = {c["preset"]: c["name"] for c in filters.DEFAULT_CHANNELS}
SERVICES.update(cloudcode="Cloud Code", codex="Codex", gemini="Gemini", googleai="Google AI",
                openai="ChatGPT / OpenAI", google="Google", microsoft="Microsoft", apple="Apple",
                bilibili="Bilibili", douyin="Douyin", download="Download")
_BY_DOMAIN = {}
for _service in ("antigravity", "cloudcode", "openai", "gemini", "claude", "copilot",
                 "youtube", "netflix", "tiktok", "telegram", "twitter", "whatsapp", "bilibili",
                 "douyin", "steam", "github", "microsoft", "apple", "download", "google"):
    _domains = filters.CLOUD_CODE_DOMAINS if _service == "cloudcode" else filters.CHANNEL_DOMAINS[_service]
    for _domain in _domains:
        _BY_DOMAIN.setdefault(_domain, _service)
# The routing group is broader than the product. Avoid charging NotebookLM,
# Vertex or Google developer tools to a Gemini browser session.
for _domain in filters.CHANNEL_DOMAINS["gemini"]:
    if _BY_DOMAIN[_domain] == "gemini" and _domain not in (
            "gemini.google.com", "gemini.google", "bard.google.com",
            "generativelanguage.googleapis.com", "robinfrontend-pa.googleapis.com"):
        _BY_DOMAIN[_domain] = "googleai"
for _name, _domains in {
    "NotebookLM": ("notebooklm.google.com", "notebooklm.google"),
    "Google AI Studio": ("aistudio.google.com", "aistudio.google", "makersuite.google.com"),
    "Sora": ("sora.com",),
    "Cursor": ("cursor.sh", "cursor.com"), "Windsurf": ("windsurf.com", "codeium.com"),
    "Grok": ("grok.com", "x.ai"), "DeepSeek": ("deepseek.com",), "Perplexity": ("perplexity.ai",),
    "Poe": ("poe.com",), "OpenRouter": ("openrouter.ai",), "Hugging Face": ("huggingface.co",),
    "Kiro": ("kiro.dev",), "Mistral": ("mistral.ai",), "Trae": ("trae.ai",),
}.items():
    SERVICES[_name] = _name
    _BY_DOMAIN.update(dict.fromkeys(_domains, _name))


def address(value):
    """Accept only a bare hostname or IP, never an authority, path, query or URL."""
    if not isinstance(value, str) or not value or len(value) > 254 or "%" in value:
        return ""
    try:
        if ":" in value:
            return str(ipaddress.ip_address(value))
        return filters.domain(value)
    except ValueError:
        return ""


def classify(host, process="", custom=None):
    if not host:
        return UNKNOWN
    part = host
    while part:
        if custom and part in custom:
            return custom[part]
        service = _BY_DOMAIN.get(part)
        if service:
            # Never infer an app from a shared endpoint alone.
            app = str(process or "").lower().removesuffix(".exe")
            if service in ("cloudcode", "gemini") and app in (
                    "antigravity", "antigravity helper", "antigravity helper (plugin)",
                    "antigravity helper (renderer)", "antigravity helper (gpu)"):
                return "antigravity"
            if service == "openai" and app in ("codex", "codex-cli", "codex helper"):
                return "codex"
            return service
        part = part.partition(".")[2]
    return "other"


def _custom_id(channel):
    return "custom:" + hashlib.blake2s(channel["id"].encode(), digest_size=8).hexdigest()


def node_id(node):
    data = [node.get(field) for field in ("name", "type", "server", "port")]
    return hashlib.blake2s(json.dumps(data).encode(), digest_size=16).hexdigest()


def _delta(pair, previous):
    return tuple(n - old if n >= old else n for n, old in zip(pair, previous))


def _increment(rows, key, up, down):
    if up or down:
        row = rows.setdefault(key, [0, 0])
        row[0] += up
        row[1] += down


class Session:
    """Serialize the sampler and final drain across stop/restart."""
    def __init__(self, history, nodes, follow):
        self.history = history
        self.keys = {f"N{i}": node_id(n) for i, n in enumerate(nodes)}
        self.follow = follow
        self.prev = {}
        self.total = (0, 0)
        self.finished = False
        self.lock = threading.RLock()

    def key(self, chain):
        if chain == "DIRECT":
            return "direct"
        return "system" if self.follow else self.keys.get(chain, UNKNOWN)

    def poll(self, core, final=False, channels=()):
        with self.lock:
            if self.finished:
                return {}
            raw = core.call("connections")
            self.sample(raw, final, channels=channels)
            return raw

    def sample(self, raw, final=False, now=None, channels=()):
        with self.lock:
            if self.finished:
                return
            self.finished = final
            changes, details, current = {}, {}, {}
            custom = {}
            for ch in channels or ():
                if not ch.get("preset") and ch.get("id"):
                    for domain in filters.parse_domain_list(ch.get("domains")):
                        custom.setdefault(domain, _custom_id(ch))

            def detail(chain, host, proc, up, down):
                if up or down:
                    host = address(host)
                    _increment(details, (self.key(chain), classify(host, proc, custom), host), up, down)

            if isinstance(raw.get("exitTotals"), dict):
                for chain, pair in raw["exitTotals"].items():
                    current[chain] = tuple(pair)
                    _increment(changes, self.key(chain), *_delta(pair, self.prev.get(chain, (0, 0))))
                for item in raw.get("destinationDeltas", ()):
                    detail(*item)
            else:
                # Snapshot-only engines may miss short flows. Never guess the missing destination.
                seen = set()
                for group in ("connections", "closed"):
                    for conn in raw.get(group) or ():
                        ref = conn.get("id")
                        if ref is None or ref in seen:
                            continue
                        seen.add(ref)
                        chain = next((v for v in conn.get("chains") or ()
                                      if v == "DIRECT" or v in self.keys), UNKNOWN)
                        pair = (conn.get("upload", 0), conn.get("download", 0))
                        if group == "connections":
                            current[ref] = pair
                        delta = _delta(pair, self.prev.get(ref, (0, 0)))
                        _increment(changes, self.key(chain), *delta)
                        meta = conn.get("metadata") or {}
                        detail(chain, meta.get("host") or conn.get("host") or meta.get("destinationIP"),
                               meta.get("process"), *delta)
                total = (raw.get("uploadTotal", 0), raw.get("downloadTotal", 0))
                for i, amount in enumerate(_delta(total, self.total)):
                    missing = amount - sum(row[i] for row in changes.values())
                    if missing > 0:
                        changes.setdefault(UNKNOWN, [0, 0])[i] += missing
                self.total = total
            self.prev = current
            self.history.add(changes, now, final, details)


class History:
    def __init__(self, home, standalone=False):
        self.path = home / ("traffic-core.sqlite3" if standalone else "traffic.sqlite3")
        self.pending = {}
        self.lock = threading.Lock()
        self.last_write = self.last_prune = 0
        self.salt = secrets.token_bytes(16)
        self.hosts = OrderedDict()

    def _connect(self):
        db = sqlite3.connect(self.path, timeout=1)
        db.execute("PRAGMA secure_delete=ON")
        db.execute("CREATE TABLE IF NOT EXISTS options (key TEXT PRIMARY KEY, value INTEGER)")
        db.execute("CREATE TABLE IF NOT EXISTS traffic (minute INTEGER, node TEXT, service TEXT, host TEXT,"
                   " up INTEGER, down INTEGER, PRIMARY KEY(minute,node,service,host)) WITHOUT ROWID")
        # Import pre-destination buckets exactly once, without inventing a service.
        if db.execute("SELECT 1 FROM sqlite_master WHERE name='usage' AND type='table'").fetchone():
            with db:
                db.execute("INSERT INTO traffic SELECT minute,node,?,'',up,down FROM usage", (UNKNOWN,))
                db.execute("DROP TABLE usage")
        return db

    @staticmethod
    def _remember(db):
        return bool(db.execute("SELECT 1 FROM options WHERE key='hosts' AND value=1").fetchone())

    def _token(self, host, remember):
        if not host or remember:
            return host
        token = "@" + hashlib.blake2s(host.encode(), key=self.salt, digest_size=12).hexdigest()
        self.hosts[token] = host
        self.hosts.move_to_end(token)
        if len(self.hosts) > 8192:
            self.hosts.popitem(last=False)
        return token

    def _resolve(self, token):
        return self.hosts.get(token, "") if token.startswith("@") else token

    def _flush(self, minute):
        prune = minute - self.last_prune >= 60 or minute < self.last_prune
        if not self.pending and not (prune and self.path.exists()):
            return
        with closing(self._connect()) as db, db:
            remember = self._remember(db)
            db.executemany("INSERT INTO traffic VALUES (?,?,?,?,?,?) ON CONFLICT DO UPDATE SET "
                           "up=up+excluded.up, down=down+excluded.down",
                           ((m, k, s, self._token(h, remember), u, d)
                            for (m, k, s, h), (u, d) in self.pending.items()))
            if prune:
                db.execute("DELETE FROM traffic WHERE minute < ?", (minute + 1 - RETENTION,))
        self.pending.clear()
        self.last_write = time.monotonic()
        if prune:
            self.last_prune = minute

    def add(self, changes, now=None, final=False, details=None):
        minute = int(time.time() if now is None else now) // 60
        with self.lock:
            # Reconcile per-exit deltas even after sample loss or a full native buffer.
            left = {k: list(pair) for k, pair in changes.items()}
            for (node, service, host), (up, down) in (details or {}).items():
                if node not in left or len(self.pending) >= 8192:
                    continue
                pair = left[node]
                up, down = min(pair[0], up), min(pair[1], down)
                _increment(self.pending, (minute, node, service, host), up, down)
                pair[0] -= up
                pair[1] -= down
            for node, pair in left.items():
                _increment(self.pending, (minute, node, UNKNOWN, ""), *pair)
            if final or len(self.pending) >= 4096 or time.monotonic() - self.last_write >= 15:
                try:
                    self._flush(minute)
                except (sqlite3.Error, OSError):
                    self.last_write = time.monotonic()
                    if len(self.pending) > 8192:
                        self.pending = {k: v for k, v in self.pending.items() if k[0] == minute}

    def rename(self, session, index, old, new):
        before, after = node_id(old), node_id(new)
        if before == after:
            return
        with (session.lock if session else nullcontext()), self.lock:
            if session and session.keys.get(f"N{index}") == before:
                session.keys[f"N{index}"] = after
            self._flush(int(time.time()) // 60)
            if not self.path.exists():
                return
            with closing(self._connect()) as db, db:
                db.execute("INSERT INTO traffic SELECT minute,?,service,host,up,down FROM traffic WHERE node=? "
                           "ON CONFLICT DO UPDATE SET up=up+excluded.up, down=down+excluded.down", (after, before))
                db.execute("DELETE FROM traffic WHERE node=?", (before,))

    def _set_remember(self, db, enabled):
        if type(enabled) is not bool:
            raise ValueError()
        with db:
            db.execute("INSERT OR REPLACE INTO options VALUES ('hosts',?)", (int(enabled),))
            if not enabled:
                # Fold saved addresses into anonymous totals, preserving service & exit.
                db.execute("INSERT INTO traffic SELECT minute,node,service,'',SUM(up),SUM(down) FROM traffic "
                           "WHERE host!='' AND host NOT LIKE '@%' GROUP BY minute,node,service "
                           "ON CONFLICT DO UPDATE SET up=up+excluded.up,down=down+excluded.down")
                db.execute("DELETE FROM traffic WHERE host!='' AND host NOT LIKE '@%'")

    def report(self, msg, nodes, now=None, channels=()):
        minute = int(time.time() if now is None else now) // 60
        end = minute + 1
        if "hours" in msg:
            hours = msg["hours"]
            if type(hours) is not int or not 1 <= hours <= 720:
                raise ValueError()
            start = end - hours * 60
        else:
            start, stop = msg.get("start"), msg.get("end")
            if type(start) is not int or type(stop) is not int:
                raise ValueError()
            end = min(stop, end)
        if not minute + 1 - RETENTION <= start < end:
            raise ValueError()
        step = next(n for n in (1, 2, 3, 5, 10, 15, 30, 60, 120, 180, 240, 360, 720) if 60*n >= end-start)
        points = [[0, 0] for _ in range((end - start + step - 1) // step)]
        mode = msg.get("by", "node")
        selected = msg.get("pick", msg.get("node", ""))
        scope = msg.get("exit", "")
        search = msg.get("search", "")
        if mode not in ("service", "address", "node") or not all(
                isinstance(x, str) and len(x) <= 253 for x in (selected, scope, search)):
            raise ValueError()
        nodes_by_id = {node_id(n): n.get("name", "") for n in nodes}
        services = SERVICES.copy()
        for ch in channels or ():
            if not ch.get("preset") and ch.get("id"):
                services[_custom_id(ch)] = ch.get("name", "")
        def name(kind, key):
            if kind == "address":
                return key if key != UNKNOWN else ""
            return (nodes_by_id if kind == "node" else services).get(key, "")

        expr = {"node": "node", "service": "service", "address": "COALESCE(NULLIF(address(host),''),'unassigned')"}[mode]
        order = {"up": "SUM(up)", "down": "SUM(down)"}.get(msg.get("sort"), "SUM(up+down)")
        with self.lock:
            self._flush(minute)
            with closing(self._connect()) as db:
                if "remember" in msg:
                    self._set_remember(db, msg["remember"])
                remember = self._remember(db)
                db.create_function("address", 1, self._resolve, deterministic=True)
                where = " FROM traffic WHERE minute>=? AND minute<?"
                args = (start, end)
                if msg.get("nodesOnly") is True:
                    where += " AND node NOT IN ('direct','system','unassigned')"
                exits = [dict(id=k, name=name("node", k)) for k, in db.execute("SELECT DISTINCT node" + where, args)]
                if scope:
                    where += " AND node=?"
                    args += (scope,)
                if search:
                    db.create_function("matches", 1, lambda k: search.casefold() in
                                       (name(mode, k) or k).casefold(), deterministic=True)
                    where += f" AND matches({expr})"
                rows = [dict(id=k, name=name(mode, k), up=u, down=d)
                        for k, u, d in db.execute(f"SELECT {expr},SUM(up),SUM(down)" + where +
                                                  f" GROUP BY 1 ORDER BY {order} DESC,1 LIMIT 1001", args)]
                truncated = len(rows) > 1000
                totals = None
                if truncated:
                    rows.pop()
                    totals = db.execute("SELECT SUM(up),SUM(down)" + where, args).fetchone()
                details = []
                if selected:
                    where += f" AND {expr}=?"
                    args += (selected,)
                    sql = ("SELECT address(host),service,node,SUM(up),SUM(down)" + where +
                           " GROUP BY 1,2,3 ORDER BY SUM(up+down) DESC LIMIT 101")
                    details = [dict(host=h, service=s, label=name("service", s), exit=k,
                                    node=name("node", k), up=u, down=d)
                               for h, s, k, u, d in db.execute(sql, args)]
                for bucket, up, down in db.execute("SELECT (minute-?)/?,SUM(up),SUM(down)" +
                                                   where + " GROUP BY 1", (start, step) + args):
                    points[bucket] = [up, down]
        return dict(rows=rows, points=points, start=start, end=end, step=step, node=selected,
                    by=mode, exits=exits, truncated=truncated, totals=totals, details=details[:100], more=len(details)>100, remember=remember)
