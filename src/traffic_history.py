"""Minute-resolution payload accounting. No addresses, names or credentials on disk."""
from collections import defaultdict
from contextlib import closing, nullcontext
import hashlib
import json
import sqlite3
import threading
import time

RETENTION = 30 * 24 * 60
UNKNOWN = "unassigned"


def node_id(node):
    # Bind history to the endpoint and display identity, never to a mutable slot number.
    data = [node.get(field) for field in ("name", "type", "server", "port")]
    return hashlib.blake2s(json.dumps(data).encode(), digest_size=16).hexdigest()


def _delta(pair, previous):
    return tuple(n - old if n >= old else n for n, old in zip(pair, previous))


class Session:
    """One counter generation. Never subtract counters from an earlier core."""
    def __init__(self, history, nodes, follow):
        self.history = history
        self.keys = {f"N{i}": node_id(n) for i, n in enumerate(nodes)}
        self.follow = follow
        self.prev = {}
        self.total = (0, 0)
        self.finished = False
        self.lock = threading.Lock()

    def key(self, chain):
        if chain == "DIRECT":
            return "direct"
        return "system" if self.follow else self.keys.get(chain, UNKNOWN)

    def sample(self, raw, final=False, now=None):
        with self.lock:
            if self.finished:
                return
            self.finished = final
            changes = defaultdict(lambda: [0, 0])
            current = {}
            def count(ref, chain, pair):
                current[ref] = pair
                delta = _delta(pair, self.prev.get(ref, (0, 0)))
                row = changes[self.key(chain)]
                row[0] += delta[0]
                row[1] += delta[1]

            if isinstance(raw.get("exitTotals"), dict):
                for chain, pair in raw["exitTotals"].items():
                    count(chain, chain, tuple(pair))
            else:
                # Snapshot-only engines may miss short flows. Never guess the node.
                for group in ("connections", "closed"):
                    for conn in raw.get(group) or ():
                        ref = conn.get("id")
                        if ref is None or ref in current:
                            continue
                        chain = next((v for v in conn.get("chains") or ()
                                      if v == "DIRECT" or v in self.keys), UNKNOWN)
                        count(ref, chain, (conn.get("upload", 0), conn.get("download", 0)))
                        if group == "closed":
                            current.pop(ref)
                total = (raw.get("uploadTotal", 0), raw.get("downloadTotal", 0))
                for i, amount in enumerate(_delta(total, self.total)):
                    missing = amount - sum(row[i] for row in changes.values())
                    if missing > 0:
                        changes[UNKNOWN][i] += missing
                self.total = total
            self.prev = current
            self.history.add(changes, now, final)


class History:
    def __init__(self, home, standalone=False):
        self.path = home / ("traffic-core.sqlite3" if standalone else "traffic.sqlite3")
        self.pending = {}
        self.lock = threading.Lock()
        self.last_write = self.last_prune = 0

    def _connect(self):
        db = sqlite3.connect(self.path, timeout=1)
        db.execute("CREATE TABLE IF NOT EXISTS usage (minute INTEGER, node TEXT, up INTEGER, down INTEGER,"
                   " PRIMARY KEY(minute,node)) WITHOUT ROWID")
        return db

    def _flush(self, minute):
        # Periodically expire old buckets even when a previously busy profile is idle.
        prune = minute - self.last_prune >= 60 or minute < self.last_prune
        if not self.pending and not (prune and self.path.exists()):
            return
        with closing(self._connect()) as db, db:
            db.executemany("INSERT INTO usage VALUES (?,?,?,?) ON CONFLICT(minute,node) DO UPDATE SET "
                           "up=up+excluded.up, down=down+excluded.down",
                           ((m, k, u, d) for (m, k), (u, d) in self.pending.items()))
            if prune:
                db.execute("DELETE FROM usage WHERE minute < ?", (minute + 1 - RETENTION,))
        self.pending.clear()
        self.last_write = time.monotonic()
        if prune:
            self.last_prune = minute

    def add(self, changes, now=None, final=False):
        minute = int(time.time() if now is None else now) // 60
        with self.lock:
            for node, (up, down) in changes.items():
                if up or down:
                    row = self.pending.setdefault((minute, node), [0, 0])
                    row[0] += up
                    row[1] += down
            if final or time.monotonic() - self.last_write >= 15:
                try:
                    self._flush(minute)
                except (sqlite3.Error, OSError):
                    # Storage faults must not interrupt the proxy or grow memory indefinitely.
                    self.last_write = time.monotonic()
                    if len(self.pending) > 8192:
                        self.pending = {k: v for k, v in self.pending.items() if k[0] == minute}

    def rename(self, session, index, old, new):
        """Keep the running counter baseline and past minutes across an explicit rename."""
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
                db.execute("INSERT INTO usage SELECT minute,?,up,down FROM usage WHERE node=? "
                           "ON CONFLICT(minute,node) DO UPDATE SET "
                           "up=up+excluded.up, down=down+excluded.down", (after, before))
                db.execute("DELETE FROM usage WHERE node=?", (before,))

    def report(self, msg, nodes, now=None):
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
        selected = msg.get("node", "")
        if not isinstance(selected, str) or len(selected) > 32:
            raise ValueError()
        labels = {node_id(n): n.get("name", "") for n in nodes}
        with self.lock:
            self._flush(minute)
            if not self.path.exists():
                rows = []
            else:
                with closing(self._connect()) as db:
                    where = " FROM usage WHERE minute>=? AND minute<?"
                    args = (start, end)
                    if msg.get("nodesOnly") is True:
                        where += " AND node NOT IN ('direct','system','unassigned')"
                    rows = [dict(id=k, name=labels.get(k, ""), up=u, down=d)
                            for k, u, d in db.execute("SELECT node,SUM(up),SUM(down)" + where +
                                                      " GROUP BY node ORDER BY SUM(up+down) DESC", args)]
                    if selected:
                        where += " AND node=?"
                        args += (selected,)
                    for bucket, up, down in db.execute("SELECT (minute-?)/?,SUM(up),SUM(down)" +
                                                       where + " GROUP BY 1", (start, step) + args):
                        points[bucket] = [up, down]
        return dict(rows=rows, points=points, start=start, end=end, step=step, node=selected)
