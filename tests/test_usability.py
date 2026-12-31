"""Local-only regression checks for coexistence and nonblocking node tests."""
import asyncio as aio
from pathlib import Path
import socket
import tempfile
import unittest
from unittest.mock import AsyncMock, patch
from urllib.error import HTTPError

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

    async def probe_delay(self, slot, target):
        await self.release.wait()
        return 20 + slot, ""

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

    def test_windows_conflict_avoids_sequential_dynamic_ports(self):
        history = inherit.PortHistory()
        history.last = 27710
        with patch.object(b, "WINDOWS", True), \
             patch.object(inherit, "_port_in_use", side_effect=lambda p: p == 7890), \
             patch.object(b, "freeport", return_value=16484):
            # Prefers predictable adjacent port 7891 over stale random high port 27710
            self.assertEqual(history.choose("auto", 7890, set()), (7890, 7891))
            self.assertEqual(history.choose("auto", 7890, set(), {7890}), (7890, 7890))
            with self.assertRaises(ValueError):
                history.choose("fixed", 7890, set())

    def test_port_history_only_reuses_our_listener(self):
        for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
            with socket.socket(socket.AF_INET, kind) as other:
                other.bind(("127.0.0.1", b.freeport()))
                if kind == socket.SOCK_STREAM:
                    other.listen()
                port = other.getsockname()[1]
                snap = (f"127.0.0.1:{port}", "", False, False)
                self.s.data["portMode"] = "inherit"
                target, alt, original = self.s._plan_port("local", self.s.data, snap)
                self.assertEqual(original, port)
                self.assertEqual(target, self.s.ports.last or 7890)
                self.assertNotEqual(port, alt)
                self.s.ports.remember(original, alt)
                history = inherit.PortHistory()
                self.assertEqual(history.choose("inherit", 7890, set()), (alt, alt))
                with self.assertRaises(ValueError):
                    history.choose("fixed", port, set())
            self.assertEqual(history.choose("inherit", 7890, set()), (alt, alt))
            self.assertNotEqual(self.s._plan_port("follow", self.s.data, snap)[1], port)
            self.assertEqual(history.choose("fixed", port, set()), (port, port))

    @unittest.skipUnless(cores.rust_binary() and not b.RUST_ONLY, "needs both cores")
    async def test_live_mihomo_restart_keeps_other_port_free(self):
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
        before = self.s.core
        r, w = await aio.open_connection("127.0.0.1", alternate)
        self.addCleanup(w.close)
        await other.stop()
        source.return_value = ("", "", False, False)
        self.assertIs(self.s.core, before)
        w.write(b"\x05\x01\x00")
        await w.drain()
        self.assertEqual(await aio.wait_for(r.readexactly(2), 2), b"\x05\x00")
        w.close()
        await w.wait_closed()
        await self.s.action(dict(cmd="settings", port=d["port"], portMode="inherit",
            target=d["target"], auto=False, automatic=False, retryPort=True))
        self.assertEqual(self.s.port, alternate)
        self.assertFalse(inherit._port_in_use(original))

    def test_crash_recovery_defers_to_an_active_port_owner(self):
        backup = b.HOME / "test-backup.json"
        backup.touch()
        with patch.object(b, "BACKUP", backup), patch.object(b, "restore") as restore, \
             patch.object(inherit, "read_system", return_value=("127.0.0.1:7890", "", False, False)), \
             patch.object(inherit, "_port_in_use", return_value=True) as busy:
            self.s._auto_recover_stale_backup()
            restore.assert_not_called()
            self.assertTrue(backup.exists())
            busy.return_value = False
            self.s._auto_recover_stale_backup()
            restore.assert_called_once()

    def test_idle_system_endpoints_are_reserved_even_when_not_listening(self):
        snap = ("http=localhost:8881;https=127.0.0.1:8882", "", False, False)
        self.s.ports.remember(8881, 8882)
        with patch.object(inherit, "_port_in_use", return_value=False):
            for strategy in ("auto", "inherit"):
                data = dict(self.s.data, port=8881, portMode=strategy)
                self.assertNotIn(self.s._plan_port("local", data, snap)[1], {8881, 8882})
            with self.assertRaises(ValueError):
                self.s._plan_port("local", dict(data, portMode="fixed"), snap)
            self.s.ports.remember(8881, 8883)
            self.s.data["nodes"][0].update(server="localhost", port=8883)
            self.assertNotEqual(self.s._plan_port("local", data, snap)[1], 8883)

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

    async def test_transient_probe_retries_same_slot_and_counts_once(self):
        probe = Probe()
        probe.probe_delay = AsyncMock(side_effect=[(None, "connect"), (1280, "")])
        self.s.probe_issues[2] = "timeout"
        with patch.object(cores, "create", return_value=probe):
            await self.s.speed(indices=[2])
        self.assertEqual([call.args for call in probe.probe_delay.await_args_list],
                         [(0, self.s.data["target"])] * 2)
        self.assertEqual(self.s.delays, {2: 1280})
        self.assertEqual(self.s.probe_issues, {})
        self.assertEqual(self.s.node_stats.summary(2)["total"], 1)
        self.assertEqual(self.s.speed_done, 1)

    async def test_probe_failures_and_unsupported_are_distinct(self):
        probe = Probe()
        probe.probe_delay = AsyncMock(side_effect=[(None, "timeout"), (None, "http_403")])
        self.s.data["engine"] = "rust"
        self.s.data["nodes"][1]["skip-cert-verify"] = True
        with patch.object(cores, "create", return_value=probe):
            await self.s.speed()
        self.assertEqual(probe.probe_delay.await_count, 2)
        self.assertEqual(self.s.probe_issues, {0: "timeout", 1: "unsupported", 2: "http_403"})
        self.assertEqual(self.s.speed_done, 3)
        self.assertIsNone(self.s.node_stats.summary(1))
        self.assertEqual(self.events[-1]["probeIssues"], self.s.probe_issues)
        self.assertEqual(len([m for m in self.events if m["event"] == "delay"]), 3)
        await self.s.commit(dict(self.s.data, target="https://probe.example/"))
        self.assertFalse(self.s.delays or self.s.probe_issues)

    async def test_controller_timeout_is_not_a_generic_failure(self):
        core = b.Core()
        for status, reason in [(504, "timeout"), (503, "failed")]:
            with patch.object(core, "call", side_effect=HTTPError("", status, "", {}, None)):
                self.assertEqual(await core.probe_delay(0, "https://probe.example/"), (None, reason))
        with patch.object(core, "call", return_value={"delay": 1400}):
            self.assertEqual(await core.delay(0, "https://probe.example/"), 1400)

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

    async def test_manual_consent_never_renews_on_restart(self):
        self.enterContext(patch.object(b, "WINDOWS", True))
        self.enterContext(patch.object(inherit, "_port_in_use", return_value=False))
        with patch.object(cores, "create", side_effect=lambda _: Probe()), \
             patch.object(service.apphost, "sync_active_port"), \
             patch.object(service.apphost, "on_service_stop"), \
             patch.object(b, "BACKUP", b.HOME / "test-backup.json"), \
             patch.object(b, "system_on") as apply, patch.object(b, "restore"), \
             patch.object(inherit, "read_system", return_value=("127.0.0.1:17890", "", False, False)) as read:
            try:
                command = dict(cmd="start", mode="system", force=True, expectedOwner=read.return_value[0])
                # Startup force refused when autoTakeover is off
                with self.assertRaises(ValueError):
                    await self.s.action(dict(command, startup=True))
                # Mismatched owner refused even on interactive force
                with self.assertRaises(ValueError):
                    await self.s.action(dict(command, expectedOwner="127.0.0.1:17891"))
                apply.assert_not_called()
                await self.s.action(command)
                self.assertTrue(apply.call_args.kwargs["force"])
                await self.s.start("system", self.s.data)
                self.assertFalse(apply.call_args.kwargs["force"])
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
