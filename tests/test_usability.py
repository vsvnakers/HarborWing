"""Local-only regression checks for coexistence and nonblocking node tests."""
import asyncio as aio
from pathlib import Path
import socket
import tempfile
import unittest
from unittest.mock import patch

import bridge as b
import cores
import inherit
import service


class Probe:
    def __init__(self):
        self.started = aio.Event()
        self.release = aio.Event()
        self.closed = False

    async def start(self, cfg):
        self.pool = cfg["proxies"]
        self.started.set()

    async def delay(self, slot, target):
        await self.release.wait()
        return 20 + slot

    async def stop(self):
        self.closed = True


class Usability(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        home = Path(self.enterContext(tempfile.TemporaryDirectory()))
        for obj, key, value in [
            (b, "HOME", home),
            (service, "PREF", home / "appearance.txt"),
            (service, "APPEARANCE_FILE", home / "appearance.json"),
            (service, "WALLPAPER_FILE", home / "wallpaper.img"),
            (b, "load", lambda: {}),
            (b, "save", lambda data: None),
            (b, "autostart_get", lambda: False),
            (inherit, "read_system", lambda: ("", "", False, False)),
        ]:
            self.enterContext(patch.object(obj, key, value))
        self.events = []
        self.s = service.Service(self.events.append)
        self.s.data["nodes"] = [
            dict(name=name, server=f"test{i}.example", type="http", port=8888)
            for i, name in enumerate(["日本 1", "香港 1", "日本 2"])
        ]

    def test_port_restart_and_reclaim(self):
        for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
            with socket.socket(socket.AF_INET, kind) as other:
                # Reclaim requires both protocols to be free after closing other.
                other.bind(("127.0.0.1", b.freeport()))
                if kind == socket.SOCK_STREAM:
                    other.listen()
                port = other.getsockname()[1]
                snap = (f"127.0.0.1:{port}", "", False, False)
                self.s.data["portMode"] = "inherit"
                target, alt, original = self.s._plan_port("local", self.s.data, snap)
                self.assertEqual((target, original), (port, port))
                self.assertNotEqual(port, alt)
                self.s.ports.remember(original, alt)
                history = inherit.PortHistory()
                self.assertEqual(history.choose("inherit", 7890, set()), (port, alt))
                with self.assertRaises(ValueError):
                    history.choose("fixed", port, set())
            self.assertEqual(history.choose("inherit", 7890, set()), (port, port))
            self.assertNotEqual(self.s._plan_port("follow", self.s.data, snap)[1], port)
            self.assertEqual(history.choose("fixed", port, set()), (port, port))

    @unittest.skipUnless(cores.rust_binary() and not b.RUST_ONLY, "needs both cores")
    async def test_live_mihomo_restart_and_handoff(self):
        try:
            b.binary()
        except RuntimeError:
            self.skipTest("Mihomo unavailable")
        for key in ("sync_active_port", "on_service_stop"):
            self.enterContext(patch.object(service.apphost, key))
        self.enterContext(patch.object(b, "BACKUP", b.HOME / "test-backup.json"))
        self.enterContext(patch.object(b, "system_on", side_effect=AssertionError("unexpected system change")))
        original = b.freeport()
        other = cores.create("mihomo")
        await other.start(b.config([], 0, original, "DIRECT", ""))
        self.addAsyncCleanup(other.stop)
        self.addAsyncCleanup(self.s.shutdown)
        source = self.enterContext(patch.object(inherit, "read_system",
            return_value=(f"127.0.0.1:{original}", "*.example.org", False, False)))
        d = self.s.data
        d.update(engine="rust", nodes=[], lines="", portMode="inherit")
        await self.s.start("follow", d)
        alternate = self.s.port
        self.assertNotEqual(original, alternate)
        self.assertTrue(self.s.bypass_count)
        await self.s.start("local", d)
        self.assertEqual(alternate, self.s.port)
        await self.s.stop()
        self.s.ports = inherit.PortHistory()
        await self.s.start("local", d)
        self.assertEqual(alternate, self.s.port)
        with self.assertRaises(ValueError):
            await self.s.start("local", dict(d, portMode="fixed", port=original))
        self.assertEqual(self.s.port, alternate)
        await self.s.reclaim_port(1)
        self.assertIsNone(self.s.free_since)
        before = self.s.core
        r, w = await aio.open_connection("127.0.0.1", alternate)
        self.addCleanup(w.close)
        await other.stop()
        source.return_value = ("", "", False, False)
        await self.s.reclaim_port(5)
        await self.s.reclaim_port(7)
        self.assertIsNone(self.s.reclaimed)
        await self.s.reclaim_port(9)
        self.assertIsNotNone(self.s.reclaimed)
        self.assertIs(self.s.core, before)
        self.assertEqual(self.events[-1]["port"], original)
        self.assertEqual(self.events[-1]["backupPort"], alternate)
        r2, w2 = await aio.open_connection("127.0.0.1", original)
        for reader, writer in [(r, w), (r2, w2)]:
            writer.write(b"\x05\x01\x00")
            await writer.drain()
            self.assertEqual(await aio.wait_for(reader.readexactly(2), 2), b"\x05\x00")
            writer.close()
            await writer.wait_closed()
        await self.s.action(dict(cmd="settings", port=d["port"], portMode="inherit",
            target=d["target"], auto=False, automatic=False, retryPort=True))
        self.assertEqual(self.s.port, original)
        _, writer = await aio.open_connection("127.0.0.1", original)
        writer.close()
        await writer.wait_closed()

    async def test_reclaim_never_binds_a_configured_upstream(self):
        target = b.freeport()
        snap = (f"127.0.0.1:{target}", "", False, False)
        self.s.core = Probe()
        self.s.port = b.freeport()
        self.s.data.update(portMode="inherit")
        self.s.ports.remember(target, self.s.port)
        self.s.port_target = target
        self.s.snapshot = snap
        with patch.object(inherit, "read_system", return_value=snap):
            for now in range(0, 12, 2):
                await self.s.reclaim_port(now)
        self.assertIsNone(self.s.reclaimed)
        self.assertIsNone(self.s.free_since)

    async def test_import_split_and_preserve_bypass(self):
        snap = ("http=localhost:8881;https=127.0.0.1:8882;socks=localhost:8883", "*.example.org;<local>;*video-demo*", False, False)
        with patch.object(inherit, "read_system", return_value=snap):
            for _ in range(2):
                await self.s.action(dict(cmd="importSystem"))
        d = self.s.data
        self.assertEqual(len(d["nodes"]), 6)
        self.assertEqual(self.s.ports.original, 8882)
        self.assertEqual(d["selected"], 5)
        self.assertEqual(d["lines"].splitlines()[:5], ["DIRECT example.org", "DIRECT <local>",
            "DIRECT keyword:video-demo", "N3 port:80", "N4 port:443"])
        cfg, _, _ = self.s.config("local", d)
        self.assertIn("DST-PORT,443,N4", cfg["rules"])
        self.assertIn("DOMAIN-REGEX,^[^.]+$,DIRECT", cfg["rules"])
        self.assertIn("DOMAIN-KEYWORD,video-demo,DIRECT", cfg["rules"])
        self.s.system = True
        with self.assertRaises(ValueError):
            await self.s.action(dict(cmd="importSystem"))

    async def begin(self, **kwargs):
        probe = Probe()
        self.enterContext(patch.object(cores, "create", return_value=probe))
        await self.s.execute(dict(cmd="speed", **kwargs))
        await aio.wait_for(probe.started.wait(), 2)
        return probe, self.s.speed_task

    async def test_manual_switch_while_probe_waits(self):
        probe, task = await self.begin(indices=[2])
        with patch.object(cores, "create", return_value=Probe()), \
             patch.object(service.apphost, "sync_active_port"), \
             patch.object(service.apphost, "on_service_stop"), \
             patch.object(b, "BACKUP", b.HOME / "test-backup.json"):
            try:
                await aio.wait_for(self.s.execute(dict(cmd="select", i=1)), 2)
                self.assertTrue(self.s.testing)
                self.assertEqual(self.s.data["selected"], 1)
                probe.release.set()
                await task
                self.assertEqual(self.s.data["selected"], 1)
                self.assertEqual(self.s.delays, {2: 20})
            finally:
                await self.s.shutdown()

    @unittest.skipUnless(b.WINDOWS, "Windows ownership guard")
    async def test_takeover_confirmation_is_scoped_to_restored_owner(self):
        with patch.object(cores, "create", side_effect=lambda _: Probe()), \
             patch.object(service.apphost, "sync_active_port"), \
             patch.object(service.apphost, "on_service_stop"), \
             patch.object(b, "BACKUP", b.HOME / "test-backup.json"), \
             patch.object(b, "system_on") as apply, patch.object(b, "restore"), \
             patch.object(inherit, "read_system", return_value=("127.0.0.1:17890", "", False, False)) as read:
            try:
                await self.s.start("system", self.s.data, force=True)
                await self.s.start("system", self.s.data)
                self.assertTrue(apply.call_args.kwargs["force"])
                read.return_value = ("127.0.0.1:17891", "", False, False)
                apply.side_effect = b.ProxyOccupied("changed")
                await self.s.start("system", self.s.data)
                self.assertFalse(apply.call_args.kwargs["force"])
                self.assertEqual(self.s.mode, "local")
            finally:
                await self.s.shutdown()

    async def test_live_settings_during_scoped_probe(self):
        self.s.delays[1] = 120
        probe, task = await self.begin(region="JP", indices=[2, 1, 0, 2])
        self.assertEqual([n["server"] for n in probe.pool], ["test2.example", "test0.example"])
        await aio.wait_for(self.s.execute(dict(cmd="settings", port=8181, portMode="inherit",
            auto=True, automatic=False, speedRegion="HK", target=self.s.data["target"])), 1)
        self.assertTrue(self.s.testing)
        self.assertEqual(self.s.data["speedRegion"], "HK")
        self.assertEqual(self.s.data["portMode"], "inherit")
        probe.release.set()
        await task
        self.assertEqual(self.s.delays, {1: 120, 2: 20, 0: 21})
        self.assertEqual((self.s.speed_done, self.s.speed_total), (2, 2))
        self.assertTrue(probe.closed)

    async def test_immediate_cancel_before_dispatch(self):
        with patch.object(cores, "create") as create:
            await self.s.action(dict(cmd="speed", indices=[1]))
            await self.s.action(dict(cmd="speed", cancel=True))
            await aio.sleep(0)
            create.assert_not_called()
            self.assertFalse(self.s.testing)

    async def test_cancel_and_node_removal(self):
        for command in (dict(cmd="speed", cancel=True), dict(cmd="remove", i=1)):
            probe, task = await self.begin(indices=[1])
            await self.s.execute(command)
            await aio.wait_for(aio.gather(task, return_exceptions=True), 2)
            self.assertTrue(probe.closed)
            self.assertFalse(self.s.testing)
            self.assertFalse(self.s.delays)
        self.assertEqual(len(self.s.data["nodes"]), 2)
        with self.assertRaises(ValueError):
            await self.s.action(dict(cmd="speed", indices=[]))
