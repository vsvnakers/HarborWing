"""Local traffic ledger, reporting boundaries and real loopback proxy accounting."""
import asyncio
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

import bridge
import cores
import processes
import filters
from service import Service
from traffic_history import History, Session, RETENTION, node_id


class UsageTests(unittest.TestCase):
    def setUp(self):
        self.home = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.history = History(self.home)
        self.nodes = [dict(name=f"Sample {i}", type="http", server="node.example", port=9000+i) for i in range(2)]
        self.now = 1800000000

    def test_restart_delta_window_and_identity(self):
        run = Session(self.history, self.nodes, False)
        def sample(when, a, b):
            run.sample({"exitTotals": {"N0": a, "N1": b}}, now=when)
        sample(self.now-3600, [10, 20], [100, 0])
        sample(self.now-120, [25, 40], [120, 0])
        sample(self.now-120, [25, 40], [120, 0])
        sample(self.now, [25, 50], [120, 6])
        run.sample({"exitTotals": {"N0": [30, 50]}}, now=self.now, final=True)
        sample(self.now, [99, 99], [99, 99])
        run = Session(self.history, self.nodes[::-1], False)
        sample(self.now, [3, 4], [2, 0])
        run.sample({}, final=True, now=self.now)
        hist = History(self.home)
        result = hist.report(dict(hours=1), self.nodes, self.now)
        self.assertEqual([(r['name'], r['up'], r['down']) for r in result['rows']],
                         [('Sample 0', 22, 30), ('Sample 1', 23, 10)])
        self.assertEqual([sum(x) for x in zip(*result['points'])], [45, 40])
        start = self.now // 60 - 2
        custom = hist.report(dict(start=start, end=start+1, node=node_id(self.nodes[0])), self.nodes, self.now)
        self.assertEqual(custom['points'], [[15, 20]])
        self.assertNotIn(b"node.example", hist.path.read_bytes())
        self.assertNotIn(b"Sample", hist.path.read_bytes())

    def test_rename_while_running_keeps_history_and_baseline(self):
        run = Session(self.history, self.nodes, False)
        run.sample({"exitTotals":{"N0":[42,70]}}, final=False)
        new = dict(self.nodes[0], name="Renamed")
        self.history.rename(run, 0, self.nodes[0], new)
        run.sample({"exitTotals":{"N0":[60,99]}}, final=True)
        report = self.history.report(dict(hours=1), [new])
        self.assertEqual(report['rows'], [dict(id=node_id(new), name="Renamed", up=60, down=99)])

    def test_legacy_controller_unknown_and_direct(self):
        run = Session(self.history, self.nodes, False)
        for n in (10, 20):
            run.sample(dict(connections=[dict(id=1, chains=["N1","group"], upload=n, download=5),
                                         dict(id=2, chains=["DIRECT"], upload=0, download=10)],
                            uploadTotal=n,downloadTotal=25), now=self.now)
        report = self.history.report(dict(hours=24), self.nodes, self.now)
        rows = {r['id']:(r['up'],r['down']) for r in report['rows']}
        self.assertEqual(rows, {node_id(self.nodes[1]):(20,5), 'direct':(0,10), 'unassigned':(0,10)})
        self.assertEqual(len(self.history.report(dict(hours=1,nodesOnly=True), self.nodes, self.now)['rows']),1)

    def test_shared_dedicated_and_custom_service_are_counted_once(self):
        run = Session(self.history, self.nodes, False)
        channels = [dict(id="custom-abc", name="My tool", preset="", domains="assets.example")]
        run.sample(dict(exitTotals={"N0": [16, 165], "N1": [5, 50]}, destinationDeltas=[
            ("N0", "GEMINI.google.com.", None, 1, 10),
            ("N0", "daily-cloudcode-pa.googleapis.com", "Antigravity.exe", 2, 20),
            ("N0", "daily-cloudcode-pa.googleapis.com", "browser", 3, 30),
            ("N0", "antigravity-pa.googleapis.com", None, 4, 40),
            ("N0", "chatgpt.com.invalid", None, 1, 10),
            ("N0", "cdn.assets.example", None, 5, 50),
            ("N1", "chatgpt.com", None, 5, 50),
        ]), now=self.now, channels=channels)
        def query(**kw):
            return self.history.report(dict(hours=1, **kw), self.nodes, self.now, channels)
        result = query(by="service", pick="antigravity")
        rows = {r["name"] or r["id"]: r["down"] for r in result["rows"]}
        self.assertEqual(sum(rows.values()), 215)
        self.assertEqual(rows["Antigravity"], 60)
        self.assertEqual(rows["Cloud Code"], 30)
        self.assertEqual(rows["other"], 10)
        self.assertEqual(rows["My tool"], 50)
        self.assertEqual(rows["unassigned"], 5)
        self.assertEqual(result["points"][-1], [6, 60])
        self.assertEqual({r["node"] for r in result["details"]}, {"Sample 0"})
        self.assertEqual(query(by="service", search="gpt")["rows"][0]["down"], 50)
        addr = query(by="address", search="cloudcode", exit=node_id(self.nodes[0]))
        self.assertEqual(addr["rows"][0]["down"], 50)
        self.assertEqual(query(by="address", search="gemini")["rows"][0]["id"], "gemini.google.com")
        self.assertFalse(query(by="address", search="cloudcode", exit=node_id(self.nodes[1]))["rows"])
        self.assertNotIn(b"daily-cloudcode-pa.googleapis.com", self.history.path.read_bytes())
        cold = History(self.home).report(dict(hours=1, by="address"), self.nodes, self.now)
        self.assertEqual([(r["id"],r["down"]) for r in cold["rows"]], [("unassigned",215)])

    def test_snapshot_host_opt_in_revoke_and_sanitization(self):
        run = Session(self.history, self.nodes, False)
        msg = dict(hours=1, by="address")
        self.history.report(dict(msg, remember=True), self.nodes, self.now)
        for size in [10, 22]:
            run.sample(dict(connections=[
                dict(id=1, chains=["N1"], metadata={"host":"cdn.example"}, download=size),
                dict(id=2, chains=["N1"], metadata={"host":"malformed.example/private"}, download=11),
                dict(id=3, chains=["N0"], metadata={"destinationIP":"2001:db8::1"}, download=7),
            ], downloadTotal=size+18), now=self.now, final=size==22)
        hist = History(self.home)
        result = hist.report(msg, self.nodes, self.now)
        self.assertTrue(result["remember"])
        self.assertEqual({r["id"]:r["down"] for r in result["rows"]},
                         {"cdn.example":22, "unassigned":11, "2001:db8::1":7})
        self.assertNotIn(b"malformed", hist.path.read_bytes())
        off = hist.report(dict(msg, remember=False), self.nodes, self.now)
        self.assertEqual(off["rows"][0]["down"], 40)
        self.assertNotIn(b"cdn.example", hist.path.read_bytes())
        self.assertEqual(sum(r["down"] for r in hist.report(dict(hours=1), self.nodes, self.now)["rows"]), 40)

    def test_burst_flush_and_address_rank_limits_preserve_totals(self):
        run = Session(self.history, self.nodes, False)
        for i in range(9):
            run.sample(dict(exitTotals={"N0": [0, 1000*(i+1)]}, destinationDeltas=[
                ("N0", f"host{j}.example", None, 0, 1) for j in range(i*1000, i*1000+1000)
            ]), now=self.now)
        report = self.history.report(dict(hours=1, by="service"), self.nodes, self.now)
        self.assertEqual([(r["id"],r["down"]) for r in report["rows"]], [("other",9000)])
        report = self.history.report(dict(hours=1, by="address"), self.nodes, self.now)
        self.assertTrue(report["truncated"])
        self.assertEqual(report["totals"], (0,9000))
        self.assertEqual(len(report["rows"]), 1000)
        self.assertEqual(len(self.history.hosts), 8192)
        report = self.history.report(dict(hours=1, by="address", search="host8999"), self.nodes, self.now)
        self.assertEqual(report["rows"][0]["down"], 1)

    def test_pre_destination_migration_is_idempotent(self):
        db = sqlite3.connect(self.history.path)
        with db:
            db.execute("CREATE TABLE usage(minute INTEGER,node TEXT,up INTEGER,down INTEGER)")
            db.execute("INSERT INTO usage VALUES (?, 'direct',10,20)", (self.now//60,))
        db.close()
        for _ in range(2):
            rows = self.history.report(dict(hours=1, by="service"), [], self.now)["rows"]
            self.assertEqual(rows, [dict(id="unassigned",name="",up=10,down=20)])

    def test_antigravity_override_preserves_gemini_and_shared_routes(self):
        legacy = [dict(id="gemini", preset="gemini", name="Gemini", enabled=True, exit="N0")]
        filters.complete_channels(legacy)
        def routes():
            return filters.compile_channels(legacy, {"PROXY":"N0"}, self.nodes)
        ag = "DOMAIN-SUFFIX,antigravity-pa.googleapis.com,"
        self.assertIn(ag+"N0", routes())
        next(ch for ch in legacy if ch["id"]=="antigravity").update(enabled=True, exit="N1")
        rules = routes()
        self.assertLess(rules.index(ag+"N1"), rules.index(ag+"N0"))
        self.assertIn("DOMAIN-SUFFIX,gemini.google.com,N0", rules)
        self.assertIn("DOMAIN-SUFFIX,daily-cloudcode-pa.googleapis.com,N0", rules)
        self.assertNotIn("DOMAIN-SUFFIX,daily-cloudcode-pa.googleapis.com,N1", rules)

    def test_retention_and_validation(self):
        self.history.add({'direct':(10,5)}, self.now-RETENTION*60, final=True)
        self.history.add({'direct':(4,7)}, self.now, final=True)
        result = self.history.report(dict(hours=720), [], self.now)
        self.assertEqual(len(result["points"]),60)
        self.assertEqual(result["rows"][0]["down"],7)
        for req in [dict(hours=721),dict(hours=-1),dict(hours=True),dict(start=4,end=3),{}]:
            with self.assertRaises(ValueError):
                self.history.report(req, [], self.now)


@unittest.skipUnless(cores.rust_binary(), "build native/core first")
class LiveUsage(unittest.IsolatedAsyncioTestCase):
    async def test_actual_fallback_exit_and_stop_flush(self):
        home = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.multiple(bridge, HOME=home, STATE=home/"profile", BACKUP=home/"backup"))
        async def handler(reader, writer, good):
            try:
                await reader.readuntil(b"\r\n\r\n")
                if not good:
                    writer.write(b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
                else:
                    writer.write(b"HTTP/1.1 200 OK\r\n\r\n")
                    await writer.drain()
                    while chunk := await reader.read(128):
                        writer.write(chunk)
                        await writer.drain()
            finally:
                writer.close()
        nodes = []
        for ok in [False, True]:
            server = await asyncio.start_server(lambda r,w,good=ok:handler(r,w,good),"127.0.0.1",0)
            self.addCleanup(server.close)
            nodes.append(dict(type="http",name="Healthy" if ok else "Refused",
                              server="127.0.0.1",port=server.sockets[0].getsockname()[1]))
        s = Service(lambda _:None)
        self.addAsyncCleanup(s.shutdown)
        s.data.update(engine="rust",nodes=nodes,lines="",default="PROXY",port=bridge.freeport())
        await s.start("local",s.data)
        async with asyncio.timeout(6):
            reader,writer = await asyncio.open_connection("127.0.0.1",s.port)
            writer.write(b"CONNECT echo.example:443 HTTP/1.1\r\nHost: echo.example:443\r\n\r\n")
            self.assertIn(b"200", await reader.readuntil(b"\r\n\r\n"))
            for size in (101,57):
                writer.write(b"a"*size)
                self.assertEqual(await reader.readexactly(size),b"a"*size)
                if size==101:
                    await asyncio.to_thread(processes.describe,s.core,s.port,s.names,usage=s.usage_session)
            writer.close()
            await writer.wait_closed()
        await s.stop()
        report = await s.usage_report(dict(hours=1))
        self.assertEqual([(r["name"],r["up"],r["down"]) for r in report["rows"]],[("Healthy",158,158)])
        address = await s.usage_report(dict(by="address", pick="echo.example", hours=1))
        self.assertEqual([(r["host"], r["node"], r["up"], r["down"]) for r in address["details"]],
                         [("echo.example", "Healthy", 158, 158)])

    async def test_two_pinned_exits_for_google_services(self):
        home = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.multiple(bridge, HOME=home, STATE=home/"profile", BACKUP=home/"backup"))
        observed = {}

        async def relay(reader, writer, name):
            try:
                request = await reader.readuntil(b"\r\n\r\n")
                observed[request.split()[1].decode().split(":")[0]] = name
                writer.write(b"HTTP/1.1 200 OK\r\n\r\n")
                await writer.drain()
                while data := await reader.read(4096):
                    writer.write(data)
                    await writer.drain()
            finally:
                writer.close()

        nodes = []
        for name in ("First", "Second"):
            server = await asyncio.start_server(lambda r,w,n=name:relay(r,w,n), "127.0.0.1", 0)
            self.addCleanup(server.close)
            nodes.append(dict(type="http", name=name, server="127.0.0.1",
                              port=server.sockets[0].getsockname()[1]))
        svc = Service(lambda _: None)
        self.addAsyncCleanup(svc.shutdown)
        svc.data.update(engine="rust", nodes=nodes, lines="", default="BLOCK", port=bridge.freeport())
        for ch in svc.data["channels"]:
            if ch["id"] in ("gemini", "antigravity"):
                ch.update(enabled=True, exit="N0" if ch["id"] == "gemini" else "N1")
        await svc.start("local", svc.data)

        async def transfer(host, n):
            reader, writer = await asyncio.open_connection("127.0.0.1", svc.port)
            try:
                writer.write(f"CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\n\r\n".encode())
                self.assertIn(b"200", await reader.readuntil(b"\r\n\r\n"))
                writer.write(b"x" * n)
                self.assertEqual(await reader.readexactly(n), b"x" * n)
            finally:
                writer.close()
                await writer.wait_closed()

        expected = {"gemini.google.com": ("gemini", "First", 123),
                    "antigravity-pa.googleapis.com": ("antigravity", "Second", 456),
                    "daily-cloudcode-pa.googleapis.com": ("cloudcode", "First", 78)}
        async with asyncio.timeout(8):
            await asyncio.gather(*(transfer(h, n) for h, (_, _, n) in expected.items()))
        await svc.stop()
        for host, (label, exit_name, n) in expected.items():
            self.assertEqual(observed[host], exit_name)
            result = await svc.usage_report(dict(hours=1, by="service", pick=label))
            self.assertEqual([(r["host"], r["node"], r["up"], r["down"]) for r in result["details"]],
                             [(host, exit_name, n, n)])
