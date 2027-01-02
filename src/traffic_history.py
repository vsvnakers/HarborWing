"""Minute usage, attributed once per exit and service. Host names are session-only by default."""
from collections import OrderedDict
from pathlib import PureWindowsPath
from contextlib import closing, nullcontext
import hashlib
import ipaddress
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
                bilibili="Bilibili", douyin="Douyin", download="Download", cloud_drive="Cloud Drives")
_BY_DOMAIN = {}
for _service in ("antigravity", "cloudcode", "openai", "gemini", "claude", "copilot",
                 "youtube", "netflix", "tiktok", "telegram", "twitter", "whatsapp", "bilibili",
                 "douyin", "steam", "github", "microsoft", "apple", "download", "cloud_drive", "google"):
    _domains = filters.CLOUD_CODE_DOMAINS if _service == "cloudcode" else filters.CHANNEL_DOMAINS[_service]
    for _domain in _domains:
        _BY_DOMAIN.setdefault(_domain, _service)
_CLOUD_DRIVE_PROCS = frozenset(
    p.lower().removesuffix(".exe") for p in filters.CHANNEL_PROCESSES.get("cloud_drive", ())
)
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
                    "antigravity helper (renderer)", "antigravity helper (gpu)",
                    "language_server", "language_server_windows_x64"):
                return "antigravity"
            if service == "openai" and app in ("codex", "codex-cli", "codex helper"):
                return "codex"
            return service
        part = part.partition(".")[2]
    if str(process or "").lower().removesuffix(".exe") in _CLOUD_DRIVE_PROCS:
        return "cloud_drive"
    return "other"


def _custom_id(channel):
    return "custom:" + hashlib.blake2s(channel["id"].encode(), digest_size=8).hexdigest()


node_id = filters.node_id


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
        self.ahead = {}
        self.unmatched = [0, 0]
        self.finished = False
        self.lock = threading.RLock()

    def key(self, chain):
        if chain == "DIRECT":
            return "direct"
        return "system" if self.follow else self.keys.get(chain, UNKNOWN)

    def poll(self, core, final=False, channels=(), compact=False):
        with self.lock:
            if self.finished:
                return {}
            raw = core.sample() if compact and callable(getattr(core, "sample", None)) else core.call("connections")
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
                    app = PureWindowsPath(str(proc or "")).name.strip().casefold()[:128]
                    _increment(details, (self.key(chain), classify(host, app, custom), host, app), up, down)

            if isinstance(raw.get("exitTotals"), dict):
                for chain, pair in raw["exitTotals"].items():
                    current[chain] = tuple(pair)
                    _increment(changes, self.key(chain), *_delta(pair, self.prev.get(chain, (0, 0))))
                for item in raw.get("destinationDeltas", ()):
                    detail(*item)
            else:
                total = (raw.get("uploadTotal", self.total[0]), raw.get("downloadTotal", self.total[1]))
                reset = [n < old for n, old in zip(total, self.total)]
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
                        old = self.prev.get(ref, (0, 0))
                        delta = _delta(pair, [0 if reset[i] else old[i] for i in range(2)])
                        meta = conn.get("metadata") or {}
                        detail(chain, meta.get("host") or conn.get("host") or meta.get("destinationIP"),
                               meta.get("process") or meta.get("processPath"), *delta)
                changes, details = self._reconcile(raw, total, reset, details, final)
                self.total = total
            self.prev = current
            self.history.add(changes, now, final, details)

    def _reconcile(self, raw, total, reset, details, final):
        """Connections and global counters are read at different instants.
        Only book bytes covered by the global budget. Keep one interval of
        unmatched observations in each direction to absorb either ordering.
        """
        budget = list(_delta(total, self.total))
        names = ("uploadTotal", "downloadTotal")
        changes, accepted, ahead = {}, {}, {}
        prior = self.unmatched
        self.unmatched = [0, 0]
        for i in range(2):
            if reset[i]:
                # The old generation has ended. Never assign its remainder to new flows.
                if prior[i]:
                    changes.setdefault(UNKNOWN, [0, 0])[i] += prior[i]
                prior[i] = 0
            if names[i] not in raw:
                budget[i] = sum(row[i] for row in details.values())
            budget[i] += prior[i]
        for batch in (self.ahead, details):
            for key, row in batch.items():
                for i, amount in enumerate(row):
                    if not amount or (batch is self.ahead and reset[i]):
                        continue
                    taken = min(amount, budget[i])
                    if taken:
                        accepted.setdefault(key, [0, 0])[i] += taken
                        changes.setdefault(key[0], [0, 0])[i] += taken
                        budget[i] -= taken
                        prior[i] = max(0, prior[i] - taken)
                    if amount > taken and batch is details and not final and len(ahead) < 4096:
                        ahead.setdefault(key, [0, 0])[i] += amount - taken
        self.ahead = ahead
        for i, amount in enumerate(budget):
            # Unknown short flows get one poll to surface. Always settle on stop.
            settle = amount if final else prior[i]
            if settle:
                changes.setdefault(UNKNOWN, [0, 0])[i] += settle
            self.unmatched[i] = amount - settle
        return changes, accepted


# Minute facts remain authoritative. Use rollups only for complete intervals.
TABLES = ((720, "half_days"), (60, "hours"), (1, "minutes"))


def _spans(start, end, level=0):
    width, table = TABLES[level]
    left, right = -(-start // width)*width, end//width*width
    if left >= right:
        if start < end:
            yield from _spans(start, end, level+1)
        return
    if start < left:
        yield from _spans(start, left, level+1)
    yield table, left, right
    if right < end:
        yield from _spans(right, end, level+1)


def _schema(db):
    db.execute("CREATE TABLE IF NOT EXISTS options (key TEXT PRIMARY KEY, value INTEGER)")
    db.execute("CREATE TABLE targets (id INTEGER PRIMARY KEY, node TEXT, service TEXT,"
               " host TEXT, app TEXT, last_seen INTEGER)")
    # Allow equivalent targets after an exit rename or address purge. Reports
    # combine by display identity, and new writes use the first matching id.
    db.execute("CREATE INDEX lookup ON targets(node,service,host,app)")
    for _, table in TABLES:
        db.execute(f"CREATE TABLE {table} (minute INTEGER, target INTEGER, up INTEGER, down INTEGER,"
                   " PRIMARY KEY(minute,target)) WITHOUT ROWID")
    if db.execute("SELECT 1 FROM sqlite_master WHERE name='usage' AND type='table'").fetchone():
        db.execute("INSERT INTO targets SELECT NULL,node,?,'','',MAX(minute) FROM usage GROUP BY node", (UNKNOWN,))
        db.execute("INSERT INTO minutes SELECT minute,id,up,down FROM usage JOIN targets USING(node)")
        db.execute("DROP TABLE usage")
    if db.execute("SELECT 1 FROM sqlite_master WHERE name='traffic' AND type='table'").fetchone():
        db.execute("INSERT INTO targets SELECT NULL,node,service,host,'',MAX(minute) FROM traffic "
                   "GROUP BY node,service,host")
        db.execute("INSERT INTO minutes SELECT minute,id,up,down FROM traffic JOIN targets "
                   "USING(node,service,host)")
        db.execute("DROP TABLE traffic")
    for width, table in TABLES[:-1]:
        db.execute(f"INSERT INTO {table} SELECT minute/{width}*{width},target,SUM(up),SUM(down) "
                   "FROM minutes GROUP BY 1,2")


class History:
    def __init__(self, home, standalone=False):
        self.path = home / ("traffic-core.sqlite3" if standalone else "traffic.sqlite3")
        self.pending = {}
        self.lock = threading.Lock()
        self.last_write = self.last_prune = 0
        self.salt = secrets.token_bytes(16)
        self.hosts = OrderedDict()
        self.apps = OrderedDict()
        self.privacy_generation = 0

    def _connect(self):
        db = sqlite3.connect(self.path, timeout=2)
        try:
            db.execute("PRAGMA secure_delete=ON")
            if not db.execute("PRAGMA user_version").fetchone()[0]:
                db.execute("PRAGMA journal_mode=WAL")
                with db:
                    db.execute("BEGIN IMMEDIATE")
                    if not db.execute("PRAGMA user_version").fetchone()[0]:
                        _schema(db)
                        db.execute("PRAGMA user_version=1")
                # Reclaim the old wide table only after its replacement commits.
                # A full disk or a reader must never make migration fail here.
                if db.execute("PRAGMA freelist_count").fetchone()[0] > 1024:
                    try:
                        db.execute("VACUUM")
                    except sqlite3.Error:
                        pass
            return db
        except Exception:
            db.close()
            raise

    @staticmethod
    def _remember(db):
        return bool(db.execute("SELECT 1 FROM options WHERE key='hosts' AND value=1").fetchone())

    def _opaque(self, value, cache, limit):
        if not value:
            return ""
        token = "@" + hashlib.blake2s(value.encode(), key=self.salt, digest_size=12).hexdigest()
        cache[token] = value
        cache.move_to_end(token)
        if len(cache) > limit:
            cache.popitem(last=False)
        return token

    def _token(self, host, remember):
        return host if remember else self._opaque(host, self.hosts, 8192)

    def _flush(self, minute):
        prune = minute - self.last_prune >= 60 or minute < self.last_prune
        if not self.pending and not (prune and self.path.exists()):
            return
        with closing(self._connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            remember = self._remember(db)
            ids, rows = {}, []
            for (m, node, service, host, app), (up, down) in self.pending.items():
                key = (node, service, self._token(host, remember), self._opaque(app, self.apps, 1024))
                if key not in ids:
                    hit = db.execute("SELECT id FROM targets WHERE node=? AND service=? AND host=? AND app=? LIMIT 1",
                                     key).fetchone()
                    ids[key] = hit[0] if hit else db.execute(
                        "INSERT INTO targets VALUES(NULL,?,?,?,?,?)", (*key, m)).lastrowid
                rows.append((m, ids[key], up, down))
            db.executemany("UPDATE targets SET last_seen=MAX(last_seen,?) WHERE id=?",
                           ((m, idx) for m, idx, _, _ in rows))
            for width, table in TABLES:
                db.executemany(f"INSERT INTO {table} VALUES (?,?,?,?) ON CONFLICT DO UPDATE SET "
                               "up=up+excluded.up,down=down+excluded.down",
                               ((m//width*width, idx, u, d) for m, idx, u, d in rows))
                if prune:
                    db.execute(f"DELETE FROM {table} WHERE minute < ?", (minute + 1 - RETENTION,))
            if prune:
                db.execute("DELETE FROM targets WHERE last_seen < ?", (minute + 1 - RETENTION,))
        self.pending.clear()
        self.last_write = time.monotonic()
        if prune:
            self.last_prune = minute

    def add(self, changes, now=None, final=False, details=None):
        minute = int(time.time() if now is None else now) // 60
        with self.lock:
            # Reconcile per-exit deltas even after sample loss or a full native buffer.
            left = {k: list(pair) for k, pair in changes.items()}
            for (node, service, host, *app), (up, down) in (details or {}).items():
                if node not in left or len(self.pending) >= 8192:
                    continue
                pair = left[node]
                up, down = min(pair[0], up), min(pair[1], down)
                _increment(self.pending, (minute, node, service, host, app[0] if app else ""), up, down)
                pair[0] -= up
                pair[1] -= down
            for node, pair in left.items():
                _increment(self.pending, (minute, node, UNKNOWN, "", ""), *pair)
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
                db.execute("UPDATE targets SET node=? WHERE node=?", (after, before))

    def _set_remember(self, db, enabled):
        if type(enabled) is not bool:
            raise ValueError()
        with db:
            db.execute("INSERT OR REPLACE INTO options VALUES ('hosts',?)", (int(enabled),))
            if not enabled:
                db.execute("UPDATE targets SET host='' WHERE host!='' AND host NOT LIKE '@%'")
        self.privacy_generation += 1

    @staticmethod
    def _aggregate(db, start, end):
        # Resolve each dictionary entry once, not once per minute of traffic.
        sql, args = [], []
        for table, left, right in _spans(start, end):
            sql.append(f"SELECT target,up,down FROM {table} WHERE minute>=? AND minute<?")
            args.extend((left, right))
        return db.execute("SELECT id,node,service,host,app,u,d FROM (SELECT target,SUM(up) u,SUM(down) d FROM ("
                          + " UNION ALL ".join(sql) + ") GROUP BY target) JOIN targets ON id=target", args)

    @staticmethod
    def _trend(db, start, end, step, included, all_targets):
        if not included:
            return [[0, 0] for _ in range((end-start+step-1)//step)]
        where = ""
        if len(included) != all_targets:
            db.execute("CREATE TEMP TABLE chosen(id INTEGER PRIMARY KEY)")
            db.executemany("INSERT INTO chosen VALUES(?)", ((k,) for k in included))
            where = " AND target IN chosen"
        points = []
        for m in range(start, end, step):
            up = down = 0
            for table, left, right in _spans(m, min(m+step, end)):
                u, d = db.execute(f"SELECT SUM(up),SUM(down) FROM {table} WHERE minute>=? AND minute<?"
                                  + where, (left, right)).fetchone()
                up += u or 0
                down += d or 0
            points.append([up, down])
        return points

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
        mode = msg.get("by", "node")
        selected = msg.get("pick", msg.get("node", ""))
        scope = msg.get("exit", "")
        search = msg.get("search", "")
        application = msg.get("app", "")
        service_filter = msg.get("service", "")
        address_filter = msg.get("address", "")
        search_by = msg.get("searchBy", mode)
        if search_by not in ("app", "service", "address", "node"):
            raise ValueError()
        if mode not in ("service", "address", "node", "app") or not all(
                isinstance(x, str) and len(x) <= 253 for x in (selected, scope, search, application, service_filter, address_filter)):
            raise ValueError()
        nodes_by_id = {node_id(n): n.get("name", "") for n in nodes}
        services = SERVICES.copy()
        for ch in channels or ():
            if not ch.get("preset") and ch.get("id"):
                services[_custom_id(ch)] = ch.get("name", "")
        def name(kind, key):
            if kind == "app":
                return apps.get(key, "")
            if kind == "address":
                return key if key != UNKNOWN else ""
            return (nodes_by_id if kind == "node" else services).get(key, "")

        # Hold the writer lock only until a WAL read snapshot and matching
        # in-memory labels are pinned. Long searches cannot stall sampling.
        with self.lock:
            self._flush(minute)
            db = self._connect()
            try:
                if "remember" in msg:
                    self._set_remember(db, msg["remember"])
                db.execute("BEGIN")
                remember = self._remember(db)
                hosts, apps = dict(self.hosts), dict(self.apps)
                generation = self.privacy_generation
            except Exception:
                db.close()
                raise

        with closing(db):
            counts, breakdown, exits, app_labels = {}, {}, {}, {}
            included, target_count, unidentified = [], 0, 0
            needle = search.casefold()
            for idx, node, service, token, app, up, down in self._aggregate(db, start, end):
                target_count += 1
                if msg.get("nodesOnly") is True and node in ("direct", "system", UNKNOWN):
                    continue
                host = hosts.get(token, "") if token.startswith("@") else token
                app_name = apps.get(app, "")
                app_key = app if app_name else UNKNOWN
                exits[node] = name("node", node)
                if scope and node != scope:
                    continue
                app_labels[app_key] = app_name
                if application and app_key != application:
                    continue
                if service_filter and service != service_filter:
                    continue
                if address_filter and (host or UNKNOWN) != address_filter:
                    continue
                dimensions = {"service":service, "node":node, "address":host or UNKNOWN, "app":app_key}
                key = dimensions[mode]
                search_key = dimensions[search_by]
                if needle and needle not in (name(search_by, search_key) or search_key).casefold():
                    continue
                _increment(counts, key, up, down)
                if selected and key != selected:
                    continue
                included.append(idx)
                if not app_name:
                    unidentified += up + down
                if selected:
                    _increment(breakdown, (host, service, node, app_name), up, down)
            points = self._trend(db, start, end, step, included, target_count)
        if generation != self.privacy_generation:
            raise sqlite3.OperationalError("privacy settings changed")

        sort = msg.get("sort")
        def order(k):
            up, down = counts[k]
            return (-{"up":up, "down":down}.get(sort, up+down), k)
        top = sorted(counts, key=order)[:1000]
        if selected in counts and selected not in top:
            top[-1] = selected
        rows = [dict(id=k, name=name(mode,k), up=counts[k][0], down=counts[k][1]) for k in top]
        totals = tuple(map(sum, zip(*counts.values()))) if len(counts)>1000 else None
        details = [dict(host=h, service=s, label=name("service", s), exit=k,
                        node=name("node", k), app=a, up=u, down=d)
                   for (h,s,k,a),(u,d) in sorted(breakdown.items(), key=lambda row:-sum(row[1]))[:100]]
        # A zero-match intersection must never cause a client to drop an active filter.
        if scope:
            exits[scope] = name("node", scope)
        if application:
            app_labels[application] = name("app", application)
        def options(labels):
            return [dict(id=k,name=v) for k,v in sorted(labels.items(),key=lambda row:row[1])]
        return dict(rows=rows, points=points, start=start, end=end, step=step, node=selected,
                    by=mode, exits=options(exits), apps=options(app_labels), unidentified=unidentified,
                    truncated=len(counts)>1000, totals=totals, details=details,
                    more=len(breakdown)>100, remember=remember)
