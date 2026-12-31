import asyncio
import json
from pathlib import Path
import random
import socket
import tempfile
import unittest
from unittest.mock import patch

import bridge
import inherit
import processes
import ranking
import service


class Ranking(unittest.TestCase):
    def test_restricted(self):
        class Core:
            def call(self, path):
                return {"connections":[{"metadata":{"sourceIP":"127.0.0.1","network":"tcp"}},
                                        {"metadata":{"process":"client.exe"}}]}
        with patch.object(processes, "clients", return_value=None):
            result=processes.describe(Core(), 12345, {})
        self.assertTrue(result["restricted"])
        self.assertEqual(result["rows"][1]["app"], "client.exe")

    def test_stable_top(self):
        rand = random.Random(1)
        rows = [dict(upload=rand.randrange(100), download=rand.randrange(100), id=i)
                for i in range(5400)]
        rows.append(dict(upload=2**64-1, download=22))
        expected = sorted(rows, key=lambda r:r["upload"]+r["download"], reverse=True)[:500]
        self.assertEqual(ranking.top_rows(rows), expected)
        with patch.object(ranking, "native", None):
            self.assertEqual(ranking.top_rows(rows), expected)

    @unittest.skipUnless(bridge.WINDOWS, "Windows TCP table")
    def test_own_process(self):
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen()
            with socket.create_connection(listener.getsockname()) as client, listener.accept()[0]:
                owners = processes.clients(listener.getsockname()[1])
                if owners is None:
                    self.skipTest("Windows denied access to the TCP table")
                self.assertIn("python", owners[str(client.getsockname()[1])].lower())


class Desktop(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        path = Path(tmp.name)
        self.enterContext(patch.multiple(bridge, HOME=path, STATE=path/"profile.bin",
                                         BACKUP=path/"recovery.json"))
        self.enterContext(patch.object(service, "PREF", path/"theme"))
        self.messages = []
        self.s = service.Service(self.messages.append)
        self.addAsyncCleanup(self.s.shutdown)

    def test_default_and_saved_port(self):
        self.assertEqual(self.s.data["port"], 7890)
        bridge.save({"port": 9321})
        self.assertEqual(service.Service(self.messages.append).data["port"], 9321)

    async def test_legacy_launch_never_takes_over(self):
        bridge.save({"port": 9234})
        app = service.Service(self.messages.append)
        self.addAsyncCleanup(app.shutdown)
        with patch.object(bridge, "WINDOWS", True), patch.object(app, "state"), patch.object(inherit, "_port_in_use", return_value=False):
            self.assertEqual(app.data["startupMode"], "manual")
            self.assertFalse(app.data["autoTakeover"])
            self.assertEqual(app.data["port"], 9234)
            with patch.object(app, "execute") as execute:
                await app.startup()
                execute.assert_not_called()
                app.data["startupMode"] = "system"
                # With autoTakeover off (default), PAC stays protected
                with patch.object(inherit, "read_system", return_value=("", "", True, False)):
                    await app.startup()
                    execute.assert_not_called()
                # With autoTakeover explicitly enabled in Settings, startup overrides PAC cleanly
                app.data["autoTakeover"] = True
                with patch.object(inherit, "read_system", return_value=("", "", True, False)):
                    await app.startup()
                    execute.assert_awaited_once_with({"cmd": "start", "mode": "system", "startup": True})
                execute.reset_mock()
                app.data["autoTakeover"] = False
                with patch.object(inherit, "read_system", return_value=("", "", False, False)):
                    await app.startup()
                    execute.assert_awaited_once_with({"cmd": "start", "mode": "system"})

    async def test_startup_protects_active_proxy_and_busy_listener(self):
        self.s.data["startupMode"] = "system"
        with patch.object(self.s, "state"), patch.object(self.s, "execute") as execute, \
             patch.object(inherit, "_port_in_use", return_value=True) as busy, \
             patch.object(inherit, "read_system", return_value=("", "", False, False)) as read:
            await self.s.startup()
            busy.return_value = False
            read.return_value = ("127.0.0.1:7890", "", False, False)
            await self.s.startup()
            execute.assert_not_awaited()

    async def test_permission_is_not_persisted(self):
        with patch.object(bridge, "WINDOWS", True), patch.object(bridge, "save") as save:
            await self.s.action(dict(cmd="settings", portOnly=True, port=7890, manualTakeover=True))
            self.assertTrue(self.s.manual_takeover)
            self.assertNotIn("manualTakeover", save.call_args.args[0])
            await self.s.action(dict(cmd="settings", portOnly=True, port=7890, manualTakeover=False))
            self.assertFalse(self.s.manual_takeover)

    async def test_port_dialog_persists_without_starting(self):
        cmd = dict(cmd="settings", portOnly=True, port=9321, portMode="fixed", startupMode="local")
        with patch.object(inherit, "_port_in_use", return_value=True):
            with self.assertRaises(ValueError):
                await self.s.action(cmd)
        self.assertEqual(self.s.data["port"], 7890)
        self.s.management_port = 8123
        for value in ("", 0, 1.5, "1e3", 65536, 8123):
            with self.assertRaises(ValueError):
                await self.s.action(dict(cmd, port=value))
        with self.assertRaises(ValueError):
            await self.s.action(dict(cmd, startupMode="takeover"))
        with patch.object(inherit, "_port_in_use", return_value=False):
            await self.s.action(cmd)
        self.assertFalse(self.s.core)
        saved = bridge.load()
        self.assertEqual((saved["port"], saved["portMode"], saved["startupMode"]), (9321, "fixed", "local"))
        with patch.object(self.s, "execute") as execute:
            await self.s.startup()
            execute.assert_awaited_once_with({"cmd": "start", "mode": "local"})

    async def test_private_subscription(self):
        with patch.object(inherit, "subscription_proxy", return_value={}), \
             patch.object(service.nodes, "fetch", return_value="http://user:privpass99@127.0.0.1:8787#Demo"):
            await self.s.action(dict(cmd="import", url="https://example.org/secret", remember=True))
            await self.s.action(dict(cmd="refresh", i=0))
        self.s.state()
        self.assertNotIn("privpass99", json.dumps(self.messages))
        self.assertNotIn("secret", json.dumps(self.messages))
        self.assertEqual(len(self.s.data["nodes"]), 1)
        self.assertEqual(sum(x["event"]=="imported" for x in self.messages), 1)
        await self.s.action(dict(cmd="source", i=0, remove=True))
        self.assertEqual(bridge.load()["sources"], [])

    async def test_source_ownership(self):
        with patch.object(inherit, "subscription_proxy", return_value={}), \
             patch.object(service.nodes, "fetch", side_effect=[
                 f"http://user:{key}@127.0.0.1:8760#Demo" for key in ("a","b","c")]):
            for name in ("one","two"):
                await self.s.action(dict(cmd="import",url=f"https://{name}.example.org/",remember=True))
            # Profile two is currently active with password 'b'
            self.assertEqual([n["password"] for n in self.s.data["nodes"]],["b"])
            # Refreshing profile 0 updates profile 0 in isolation without clobbering active profile 1
            await self.s.action(dict(cmd="refresh",i=0))
            self.assertEqual([n["password"] for n in self.s.data["nodes"]],["b"])
            # Switching to profile 0 activates its refreshed nodes ('c')
            await self.s.action(dict(cmd="selectSource",i=0))
            self.assertEqual([n["password"] for n in self.s.data["nodes"]],["c"])
            # Copy source URL on explicit request (never leaked in state)
            await self.s.action(dict(cmd="getSourceUrl",i=0))
            url_evts=[e for e in self.messages if e.get("event")=="sourceUrl"]
            self.assertTrue(url_evts and url_evts[-1]["url"]=="https://one.example.org/")

    async def test_rollback(self):
        self.s.data["port"]=bridge.freeport()
        await self.s.start("local",self.s.data)
        try:
            with patch.object(bridge,"save",side_effect=OSError("disk full")):
                with self.assertRaises(OSError):
                    await self.s.action(dict(cmd="rules",lines="BLOCK example.org",default="BLOCK"))
            self.assertEqual(self.s.data["default"],"DIRECT")
            self.assertEqual(self.s.core.call("rules")["rules"][-1]["proxy"],"DIRECT")
        finally:
            await self.s.stop()

    async def test_follow_port_change(self):
        async def proxy(reader, writer):
            try:
                await reader.readuntil(b"\r\n\r\n")
                writer.write(b"HTTP/1.1 200 OK\r\n\r\n")
                await writer.drain()
                await reader.read()
            finally:
                writer.close()

        async def connect():
            reader, writer = await asyncio.open_connection("127.0.0.1", self.s.port)
            writer.write(b"CONNECT example.org:443 HTTP/1.1\r\nHost: example.org:443\r\n\r\n")
            try:
                response = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 4)
                self.assertIn(b"200", response)
                writer.write(b"probe")
                await writer.drain()
                await asyncio.sleep(.1)
                sample = await asyncio.to_thread(processes.describe, self.s.core, self.s.port, self.s.names)
                self.assertGreater(sample["count"], 0)
                self.assertIn("example.org", sample["rows"][0]["dest"])
            finally:
                writer.close()
                await writer.wait_closed()

        first = await asyncio.start_server(proxy, "127.0.0.1", 0)
        second = await asyncio.start_server(proxy, "127.0.0.1", 0)
        self.addCleanup(first.close)
        self.addCleanup(second.close)
        a, b = [s.sockets[0].getsockname()[1] for s in (first, second)]
        self.s.data["port"] = a
        self.s.data["startupMode"] = "follow"
        with patch.object(inherit, "read_system") as read, patch.object(bridge, "system_on") as write:
            read.return_value = (f"127.0.0.1:{a}", "", False, False)
            self.s.task(self.s.loop())
            async def wait_for(port):
                async with asyncio.timeout(9):
                    while not self.s.core or self.s.busy or not self.s.upstream.endswith(str(port)):
                        await asyncio.sleep(.1)
            await wait_for(a)
            self.assertNotEqual(self.s.port, a)
            await connect()
            read.return_value = (f"127.0.0.1:{b}", "", False, False)
            self.s.next_follow = 0
            await wait_for(b)
            await connect()
            await self.s.shutdown()
            write.assert_not_called()
