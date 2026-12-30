"""Local traffic ledger, reporting boundaries and real loopback proxy accounting."""
import asyncio
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import bridge
import cores
import processes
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
