"""Unit tests for allowlist-guarded complete proxy takeover (port occupant detection & handoff)."""
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import bridge as b
import cores
import inherit
import migrate
import service
import takeover


class DummyCore:
    def __init__(self):
        self.cfg = None
        self.stopped = False
        self.proc = type("P", (), {"pid": 99999, "returncode": None})()

    async def start(self, cfg):
        self.cfg = cfg

    async def stop(self):
        self.stopped = True


class TakeoverTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        # These tests simulate Windows using synthetic PIDs. Never query the host OS.
        self.enterContext(patch.object(takeover, "_query_exe_name", return_value=""))
        self.enterContext(patch.object(cores, "platform_status", return_value={
            "windows": True, "admin": False, "driver": False, "process": False,
        }))

    def test_inspect_known_gui_and_core_order(self):
        snap = {
            100: (1, "explorer.exe"),
            200: (100, "FlClash.exe"),
            201: (200, "FlClashCore.exe"),
            202: (200, "mihomo.exe"),
        }
        with patch.object(b, "WINDOWS", True), \
             patch.object(takeover, "_win_port_pids", return_value={201}), \
             patch.object(takeover, "_win_process_snapshot", return_value=snap):
            info = takeover.inspect_port(7890)
        self.assertIsNotNone(info)
        self.assertTrue(info["stoppable"])
        self.assertEqual(info["app"], "FlClash")
        # Parent GUI must come FIRST so its watchdog cannot respawn the core.
        self.assertEqual(info["pids"][0], 200)
        self.assertIn(201, info["pids"])
        self.assertEqual(info["names"][0], "FlClash.exe")

    def test_inspect_finds_detached_companion_gui_for_core(self):
        # FlClashCore.exe launched detached (ppid=1) while FlClash.exe runs separately.
        snap = {
            100: (1, "explorer.exe"),
            200: (100, "FlClash.exe"),
            8828: (1, "FlClashCore.exe"),
        }
        with patch.object(b, "WINDOWS", True), \
             patch.object(takeover, "_win_port_pids", return_value={8828}), \
             patch.object(takeover, "_win_process_snapshot", return_value=snap):
            info = takeover.inspect_port(7890)
        self.assertTrue(info["stoppable"])
        self.assertEqual(info["app"], "FlClash")
        self.assertEqual(info["pids"], [200, 8828])
        self.assertEqual(info["names"], ["FlClash.exe", "FlClashCore.exe"])

    def test_inspect_rejects_unknown_process_and_excludes_own_tree(self):
        snap = {
            300: (1, "node.exe"),
            500: (1, "pythonw.exe"),
            501: (500, "harborwing-core.exe"),
        }
        with patch.object(b, "WINDOWS", True), \
             patch.object(takeover, "_win_port_pids", return_value={300}), \
             patch.object(takeover, "_win_process_snapshot", return_value=snap):
            info = takeover.inspect_port(7890)
        self.assertFalse(info["stoppable"])
        self.assertEqual(info["pids"], [])
        self.assertIn("node.exe", info["reason"])

        with patch.object(b, "WINDOWS", True), \
             patch.object(takeover, "_win_port_pids", return_value={501}), \
             patch.object(takeover, "_win_process_snapshot", return_value=snap):
            self.assertIsNone(takeover.inspect_port(7890, exclude_pids=(500,)))

    def test_takeover_refuses_a_changed_port_owner(self):
        info = {"port": 7890, "app": "Other Proxy", "stoppable": True}
        with patch.object(b, "WINDOWS", True), patch.object(takeover, "inspect_port", return_value=info), \
             patch.object(takeover, "_terminate_pid") as stop:
            with self.assertRaisesRegex(RuntimeError, "重新确认"):
                takeover.stop_occupant(7890, expected_app="Previous Proxy")
            stop.assert_not_called()

    def test_stop_occupant_handles_access_denied_cleanly(self):
        info = {"port": 7890, "app": "Clash Verge", "names": ["clash-verge.exe", "verge-mihomo.exe"],
                "pids": [400, 401], "stoppable": True, "reason": ""}
        with patch.object(b, "WINDOWS", True), \
             patch.object(takeover, "inspect_port", return_value=info), \
             patch.object(takeover, "_terminate_pid", return_value="denied"):
            with self.assertRaisesRegex(RuntimeError, "管理员权限"):
                takeover.stop_occupant(7890)

    def test_stop_occupant_kills_gui_before_core_and_waits_free(self):
        info = {"port": 7890, "app": "FlClash", "names": ["FlClash.exe", "FlClashCore.exe"],
                "pids": [200, 201], "stoppable": True, "reason": ""}
        killed = []
        port_checks = iter([True, False])

        def fake_kill(pid, wait_ms=1500):
            killed.append(pid)
            return "ok"

        with patch.object(b, "WINDOWS", True), \
             patch.object(takeover, "inspect_port", side_effect=[info, None]), \
             patch.object(takeover, "_terminate_pid", side_effect=fake_kill), \
             patch.object(inherit, "_port_in_use", side_effect=lambda p: next(port_checks, False)):
            res = takeover.stop_occupant(7890, timeout=1.0)
        self.assertEqual(killed, [200, 201])
        self.assertTrue(res["ok"])
        self.assertEqual(res["stopped"], ["FlClash.exe", "FlClashCore.exe"])

    async def test_service_takeover_imports_nodes_stops_old_and_claims_port(self):
        temp = Path(self.enterContext(tempfile.TemporaryDirectory()))
        events = []
        created_cores = []

        def make_core(_):
            c = DummyCore()
            created_cores.append(c)
            return c

        sample_yaml = (
            "proxies:\n"
            "  - {name: 剩余流量：120 GB, type: http, server: 198.51.100.9, port: 80}\n"
            "  - {name: HK-01, type: http, server: 198.51.100.1, port: 8080}\n"
        )
        cand = {"id": "c1", "app": "FlClash", "name": "Demo", "count": 2, "domain": "", "hasUrl": False}
        sec_map = {"c1": {"path": "demo.yaml", "url": "", "app": "FlClash", "name": "Demo"}}
        occ = {"port": 7890, "app": "FlClash", "names": ["FlClash.exe", "FlClashCore.exe"],
               "pids": [200, 201], "stoppable": True, "reason": ""}

        with patch.object(b, "WINDOWS", True), \
             patch.object(b, "HOME", temp), \
             patch.object(b, "BACKUP", temp / "recovery.json"), \
             patch.object(b, "load", lambda: {}), \
             patch.object(b, "save", lambda data: None), \
             patch.object(b, "autostart_get", lambda: False), \
             patch.object(b, "system_on") as sys_on, \
             patch.object(b, "restore"), \
             patch.object(cores, "create", side_effect=make_core), \
             patch.object(cores, "validate", lambda *a, **k: None), \
             patch.object(inherit, "read_system", return_value=("127.0.0.1:7890", "", False, False)), \
             patch.object(inherit, "_port_in_use", return_value=False), \
             patch.object(service.apphost, "sync_active_port"), \
             patch.object(service.apphost, "on_service_stop"), \
             patch.object(takeover, "inspect_port", return_value=occ), \
             patch.object(takeover, "stop_occupant", return_value={"ok": True, "port": 7890, "app": "FlClash", "stopped": ["FlClash.exe", "FlClashCore.exe"]}) as stop_occ, \
             patch.object(migrate, "scan_clients", return_value=([cand], sec_map)), \
             patch.object(migrate, "read_candidate", return_value=(sample_yaml, "")):
            s = service.Service(events.append)
            self.addAsyncCleanup(s.shutdown)
            s.data["nodes"] = []
            s.data["default"] = "DIRECT"
            with patch.object(s, "queue_speed"):
                await s.action({"cmd": "takeover", "port": 7890, "mode": "system", "importNodes": True})

            stop_occ.assert_called_once()
            self.assertEqual(s.port, 7890)
            self.assertEqual(s.port_target, 7890)
            self.assertEqual(s.mode, "system")
            self.assertEqual(len(s.data["nodes"]), 2)
            # Must skip the info banner node and select real node HK-01 (index 1).
            self.assertEqual(s.data["selected"], 1)
            self.assertEqual(s.data["default"], "PROXY")
            self.assertTrue(sys_on.call_args.kwargs["force"])
            self.assertTrue(sys_on.call_args.kwargs["clean_restore"])
            self.assertEqual(created_cores[-1].cfg["mixed-port"], 7890)

    async def test_service_takeover_when_no_other_proxy_is_running(self):
        temp = Path(self.enterContext(tempfile.TemporaryDirectory()))
        events = []
        sample_yaml = "proxies:\n  - {name: JP-01, type: http, server: 198.51.100.2, port: 8080}\n"
        cand = {"id": "c2", "app": "FlClash", "name": "Saved", "count": 1, "domain": "", "hasUrl": False}
        sec_map = {"c2": {"path": "saved.yaml", "url": "", "app": "FlClash", "name": "Saved"}}

        with patch.object(b, "WINDOWS", True), \
             patch.object(b, "HOME", temp), \
             patch.object(b, "BACKUP", temp / "recovery.json"), \
             patch.object(b, "load", lambda: {}), \
             patch.object(b, "save", lambda data: None), \
             patch.object(b, "autostart_get", lambda: False), \
             patch.object(b, "system_on") as sys_on, \
             patch.object(b, "restore"), \
             patch.object(cores, "create", side_effect=lambda _: DummyCore()), \
             patch.object(cores, "validate", lambda *a, **k: None), \
             patch.object(inherit, "read_system", return_value=("", "", False, False)), \
             patch.object(inherit, "_port_in_use", return_value=False), \
             patch.object(service.apphost, "sync_active_port"), \
             patch.object(service.apphost, "on_service_stop"), \
             patch.object(takeover, "inspect_port", return_value=None), \
             patch.object(takeover, "stop_occupant") as stop_occ, \
             patch.object(migrate, "scan_clients", return_value=([cand], sec_map)), \
             patch.object(migrate, "read_candidate", return_value=(sample_yaml, "")):
            s = service.Service(events.append)
            self.addAsyncCleanup(s.shutdown)
            s.data["nodes"] = []
            with patch.object(s, "queue_speed"):
                await s.action({"cmd": "takeover", "mode": "system", "importNodes": True, "startup": True})
            stop_occ.assert_not_called()
            self.assertEqual(s.port, 7890)
            self.assertEqual(s.mode, "system")
            self.assertEqual(len(s.data["nodes"]), 1)
            self.assertEqual(s.data["default"], "PROXY")
            self.assertTrue(sys_on.call_args.kwargs["clean_restore"])

    async def test_takeover_prunes_stale_loopback_inherited_node_and_reclaims_7890(self):
        temp = Path(self.enterContext(tempfile.TemporaryDirectory()))
        events = []
        created_cores = []

        def make_core(_):
            c = DummyCore()
            created_cores.append(c)
            return c

        sample_yaml = "proxies:\n  - {name: SG-01, type: http, server: 198.51.100.3, port: 8080}\n"
        cand = {"id": "c3", "app": "FlClash", "name": "RealSub", "count": 1, "domain": "", "hasUrl": False}
        sec_map = {"c3": {"path": "real.yaml", "url": "", "app": "FlClash", "name": "RealSub"}}

        with patch.object(b, "WINDOWS", True), \
             patch.object(b, "HOME", temp), \
             patch.object(b, "BACKUP", temp / "recovery.json"), \
             patch.object(b, "load", lambda: {}), \
             patch.object(b, "save", lambda data: None), \
             patch.object(b, "autostart_get", lambda: False), \
             patch.object(b, "system_on"), \
             patch.object(b, "restore"), \
             patch.object(cores, "create", side_effect=make_core), \
             patch.object(cores, "validate", lambda *a, **k: None), \
             patch.object(inherit, "read_system", return_value=("", "", False, False)), \
             patch.object(inherit, "_port_in_use", return_value=False), \
             patch.object(service.apphost, "sync_active_port"), \
             patch.object(service.apphost, "on_service_stop"), \
             patch.object(takeover, "inspect_port", return_value=None), \
             patch.object(migrate, "scan_clients", return_value=([cand], sec_map)), \
             patch.object(migrate, "read_candidate", return_value=(sample_yaml, "")):
            s = service.Service(events.append)
            self.addAsyncCleanup(s.shutdown)
            # Simulate user having previously clicked "导入原机代理" (saving 127.0.0.1:7890 as a node).
            s.data["nodes"] = [{"name": "系统继承 · 127.0.0.1:7890", "type": "http", "server": "127.0.0.1", "port": 7890}]
            s.data["selected"] = 0
            s.data["default"] = "PROXY"
            with patch.object(s, "queue_speed"):
                await s.action({"cmd": "takeover", "port": 7890, "mode": "system", "importNodes": True, "startup": True})
            # Stale 127.0.0.1:7890 loopback node must be removed, real node imported, and port 7890 bound directly.
            self.assertEqual(s.port, 7890)
            self.assertEqual(s.port_target, 7890)
            self.assertEqual([n["name"] for n in s.data["nodes"]], ["SG-01"])
            self.assertEqual(created_cores[-1].cfg["mixed-port"], 7890)

    def test_bypass_normalization_and_rule_compilation(self):
        cleaned = inherit.normalize_bypass_list("*zhihu.com; https://100ime-iat-api.xfyun.cn/v1\n172.16.*; <local>; *ZHIHU.COM")
        self.assertEqual(cleaned, ["*zhihu.com", "100ime-iat-api.xfyun.cn", "172.16.*", "<local>"])
        with self.assertRaises(ValueError):
            inherit.normalize_bypass_entry("bad domain with space")
        cfg = b.config(
            [{"name": "N", "type": "http", "server": "198.51.100.1", "port": 8080}],
            0, 7890, "PROXY", "BLOCK ads.example.org", bypass=cleaned,
        )
        self.assertIn("DOMAIN-SUFFIX,zhihu.com,DIRECT", cfg["rules"])
        self.assertIn("DOMAIN,100ime-iat-api.xfyun.cn,DIRECT", cfg["rules"])
        self.assertIn("IP-CIDR,172.16.0.0/16,DIRECT,no-resolve", cfg["rules"])
        self.assertIn("DOMAIN-REGEX,^[^.]+$,DIRECT", cfg["rules"])

    async def test_service_bypass_crud_and_language_persistence(self):
        temp = Path(self.enterContext(tempfile.TemporaryDirectory()))
        events = []
        with patch.object(b, "HOME", temp), \
             patch.object(b, "BACKUP", temp / "recovery.json"), \
             patch.object(b, "load", lambda: {}), \
             patch.object(b, "save", lambda data: None), \
             patch.object(b, "autostart_get", lambda: False), \
             patch.object(b, "update_system_bypass") as upd_bp, \
             patch.object(service, "PREF", temp / "appearance.txt"), \
             patch.object(service, "APPEARANCE_FILE", temp / "appearance.json"):
            s = service.Service(events.append)
            self.addAsyncCleanup(s.shutdown)
            s.system = True
            await s.action({"cmd": "bypass", "action": "add", "value": "*zhihu.com\n*jd.com"})
            self.assertEqual(s.data["bypass"][:2], ["*zhihu.com", "*jd.com"])
            upd_bp.assert_called()
            await s.action({"cmd": "bypass", "action": "remove", "index": 0})
            self.assertNotIn("*zhihu.com", s.data["bypass"])
            await s.action({"cmd": "bypass", "action": "preset_cn"})
            self.assertIn("*zhihu.com", s.data["bypass"])
            await s.action({"cmd": "bypass", "action": "reset"})
            self.assertEqual(s.data["bypass"], inherit.DEFAULT_BYPASS)

            # Language persistence
            await s.action({"cmd": "appearance", "lang": "en"})
            self.assertEqual(s.appearance["lang"], "en")
            s2 = service.Service(events.append)
            self.addAsyncCleanup(s2.shutdown)
            self.assertEqual(s2.appearance["lang"], "en")
            with self.assertRaises(ValueError):
                await s.action({"cmd": "appearance", "lang": "invalid"})
            s.system = False
            await s.shutdown()
            await s2.shutdown()

    async def test_service_takeover_recovers_previous_mode_on_denied(self):
        temp = Path(self.enterContext(tempfile.TemporaryDirectory()))
        events = []
        occ = {"port": 7890, "app": "Clash Verge", "names": ["verge-mihomo.exe"],
               "pids": [401], "stoppable": True, "reason": ""}

        with patch.object(b, "WINDOWS", True), \
             patch.object(b, "HOME", temp), \
             patch.object(b, "BACKUP", temp / "recovery.json"), \
             patch.object(b, "load", lambda: {}), \
             patch.object(b, "save", lambda data: None), \
             patch.object(b, "autostart_get", lambda: False), \
             patch.object(cores, "create", side_effect=lambda _: DummyCore()), \
             patch.object(cores, "validate", lambda *a, **k: None), \
             patch.object(inherit, "read_system", return_value=("", "", False, False)), \
             patch.object(inherit, "_port_in_use", return_value=False), \
             patch.object(service.apphost, "sync_active_port"), \
             patch.object(service.apphost, "on_service_stop"), \
             patch.object(takeover, "inspect_port", return_value=occ), \
             patch.object(takeover, "stop_occupant", side_effect=RuntimeError("需要管理员权限")):
            s = service.Service(events.append)
            self.addAsyncCleanup(s.shutdown)
            await s.start("local", s.data)
            with self.assertRaisesRegex(RuntimeError, "管理员权限"):
                await s.action({"cmd": "takeover", "port": 7890, "mode": "system"})
            # Previous local mode must be restored instead of leaving user stopped.
            self.assertIsNotNone(s.core)
            self.assertEqual(s.mode, "local")


if __name__ == "__main__":
    unittest.main()
