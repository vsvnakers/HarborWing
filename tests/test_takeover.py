"""Unit tests for allowlist-guarded complete proxy takeover (port occupant detection & handoff)."""
from pathlib import Path
import tempfile
import unittest
from unittest.mock import MagicMock, patch

import bridge as b
import cores
import inherit
import migrate
import service
import takeover
import wing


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

    def test_update_handoff_checks_the_runtime_image_on_the_process_handle(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        kernel = MagicMock()
        kernel.OpenProcess.return_value = 101
        images = iter([root / "other" / "mihomo.exe", root / "runtime" / "current" / "pythonw.exe",
                       root / "runtime" / "previous" / "pythonw.exe"])

        def image(handle, flags, buf, size):
            buf.value = str(next(images))
            return True

        kernel.QueryFullProcessImageNameW.side_effect = image
        with patch.object(b, "WINDOWS", True), patch.object(b, "HOME", root), \
             patch.object(wing.ct, "windll", create=True) as dll:
            dll.kernel32 = kernel
            wing._terminate_pids([100, 101], "current")
            kernel.TerminateProcess.assert_not_called()
            wing._terminate_pids([102], "current")
            kernel.TerminateProcess.assert_called_once()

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
        self.assertEqual(info["pids"], [200, 201])
        self.assertEqual(info["names"][0], "FlClash.exe")

    def test_inspect_does_not_target_detached_gui(self):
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
        self.assertEqual(info["pids"], [8828])
        self.assertEqual(info["names"], ["FlClashCore.exe"])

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
                takeover.stop_occupant(7890, expected_app=info["app"], expected_pids=info["pids"])

    def test_stop_occupant_kills_gui_before_core_and_waits_free(self):
        info = {"port": 7890, "app": "FlClash", "names": ["FlClash.exe", "FlClashCore.exe"],
                "pids": [200, 201], "stoppable": True, "reason": ""}
        killed = []
        port_checks = iter([True, False])

        def fake_kill(pid, expected_name, wait_ms=1500):
            killed.append(pid)
            return "ok"

        with patch.object(b, "WINDOWS", True), \
             patch.object(takeover, "inspect_port", side_effect=[info, None]), \
             patch.object(takeover, "_terminate_pid", side_effect=fake_kill), \
             patch.object(inherit, "_port_in_use", side_effect=lambda p: next(port_checks, False)):
            res = takeover.stop_occupant(7890, timeout=1.0, expected_app=info["app"], expected_pids=info["pids"])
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
            try:
                s.data["nodes"] = []
                s.data["default"] = "DIRECT"
                with patch.object(s, "queue_speed"):
                    s.manual_takeover = True
                    await s.action(dict(cmd="takeover", port=7890, mode="system", importNodes=True,
                                        expectedOwner="127.0.0.1:7890", expectedApp=occ["app"], expectedPids=occ["pids"]))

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
            finally:
                await s.shutdown()

    async def test_takeover_requires_session_access_and_unchanged_target(self):
        temp = Path(self.enterContext(tempfile.TemporaryDirectory()))
        occ = dict(app="Clash", pids=[202], stoppable=True, names=["Clash"])
        with patch.object(b, "WINDOWS", True), patch.object(b, "HOME", temp), \
             patch.object(b, "load", return_value={"manualTakeover": True}), \
             patch.object(inherit, "read_system", return_value=("", "", False, False)), \
             patch.object(takeover, "inspect_port", return_value=occ) as inspect, \
             patch.object(takeover, "stop_occupant") as stop, patch.object(migrate, "scan_clients") as scan:
            s = service.Service(lambda event: None)
            command = dict(cmd="takeover", port=7890, mode="system", importNodes=True,
                           expectedApp="Clash", expectedOwner="", expectedPids=[201])
            # Startup takeover refused when autoTakeover is off
            with self.assertRaises(ValueError):
                await s.action(dict(command, startup=True))
            # Mismatched PIDs refused even on interactive takeover
            with self.assertRaises(RuntimeError):
                await s.action(command)
            inspect.return_value = None
            with self.assertRaises(RuntimeError):
                await s.action(command)
            stop.assert_not_called()
            scan.assert_not_called()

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
             patch.object(takeover, "inspect_port", return_value=dict(stoppable=True, app="FlClash", pids=[301])), \
             patch.object(takeover, "stop_occupant", return_value=dict(stopped=["FlClash"], app="FlClash")), \
             patch.object(migrate, "scan_clients", return_value=([cand], sec_map)), \
             patch.object(migrate, "read_candidate", return_value=(sample_yaml, "")):
            s = service.Service(events.append)
            try:
                # Simulate user having previously clicked "导入原机代理" (saving 127.0.0.1:7890 as a node).
                s.data["nodes"] = [{"name": "系统继承 · 127.0.0.1:7890", "type": "http", "server": "127.0.0.1", "port": 7890}]
                s.data["selected"] = 0
                s.data["default"] = "PROXY"
                with patch.object(s, "queue_speed"):
                    s.manual_takeover = True
                    await s.action(dict(cmd="takeover", port=7890, mode="system", importNodes=True,
                                        expectedOwner="", expectedApp="FlClash", expectedPids=[301]))
                # Stale 127.0.0.1:7890 loopback node must be removed, real node imported, and port 7890 bound directly.
                self.assertEqual(s.port, 7890)
                self.assertEqual(s.port_target, 7890)
                self.assertEqual([n["name"] for n in s.data["nodes"]], ["SG-01"])
                self.assertEqual(created_cores[-1].cfg["mixed-port"], 7890)
            finally:
                await s.shutdown()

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

    async def test_language_round_trip_and_backup(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td)
            events=[]
            with patch.object(b, "HOME", root), patch.object(b, "load", lambda: {}), \
                 patch.object(b, "save", lambda data: None), patch.object(b, "autostart_get", lambda: False), \
                 patch.object(service, "PREF", root / "appearance.txt"), \
                 patch.object(service, "WALLPAPER_FILE", root / "wallpaper.bin"), \
                 patch.object(service, "APPEARANCE_FILE", root / "appearance.json"):
                svc=service.Service(events.append)
                try:
                    self.assertEqual(svc.appearance["lang"], "zh")
                    for lang in ("zh", "zh-Hant", "ja", "ko", "en"):
                        with self.subTest(lang=lang):
                            await svc.action(dict(cmd="appearance", lang=lang))
                            reopened=service.Service(events.append)
                            try:
                                self.assertEqual(reopened.appearance["lang"], lang)
                            finally:
                                await reopened.shutdown()
                            await svc.action(dict(cmd="exportBackup", includeNodes=False))
                            backup=next(m["content"] for m in reversed(events) if m.get("event")=="backupData")
                            await svc.action(dict(cmd="appearance", lang="en" if lang=="zh" else "zh"))
                            await svc.action(dict(cmd="importBackup", content=backup))
                            self.assertEqual(svc.appearance["lang"], lang)
                            await svc.action(dict(cmd="appearance", reset=True))
                            self.assertEqual(svc.appearance["lang"], lang)
                    with self.assertRaises(ValueError):
                        await svc.action(dict(cmd="appearance", lang="invalid"))
                    self.assertEqual(svc.appearance["lang"], "en")
                    await svc.action(dict(cmd="appearance", font="mono"))
                    self.assertEqual(svc.appearance["font"], "mono")
                    await svc.action(dict(cmd="exportBackup", includeNodes=False))
                    font_bak = next(m["content"] for m in reversed(events) if m.get("event") == "backupData")
                    await svc.action(dict(cmd="appearance", font="serif"))
                    await svc.action(dict(cmd="importBackup", content=font_bak))
                    self.assertEqual(svc.appearance["font"], "mono")
                    with self.assertRaises(ValueError):
                        await svc.action(dict(cmd="appearance", font="comic_sans"))
                    await svc.action(dict(cmd="appearance", reset=True))
                    self.assertEqual(svc.appearance["font"], "system")
                finally:
                    await svc.shutdown()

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
            s2 = None
            try:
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
                self.assertEqual(s2.appearance["lang"], "en")
                with self.assertRaises(ValueError):
                    await s.action({"cmd": "appearance", "lang": "invalid"})
            finally:
                s.system = False
                await s.shutdown()
                if s2 is not None:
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
             patch.object(takeover, "stop_occupant", side_effect=RuntimeError("端口 7890 在 3.5 秒内仍未释放")):
            s = service.Service(events.append)
            try:
                await s.start("local", s.data)
                with self.assertRaisesRegex(RuntimeError, "仍未释放"):
                    s.manual_takeover = True
                    await s.action(dict(cmd="takeover", port=7890, mode="system", expectedOwner="",
                                        expectedApp=occ["app"], expectedPids=occ["pids"]))
                # Previous local mode must be restored instead of leaving user stopped.
                self.assertIsNotNone(s.core)
                self.assertEqual(s.mode, "local")
            finally:
                await s.shutdown()

    async def test_takeover_falls_back_to_adjacent_port_when_occupant_is_elevated_service(self):
        temp = Path(self.enterContext(tempfile.TemporaryDirectory()))
        events = []
        occ = {"port": 7890, "app": "FlClash", "names": ["FlClashCore.exe"],
               "pids": [54672], "stoppable": True, "reason": ""}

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
             patch.object(inherit, "read_system", return_value=("127.0.0.1:7890", "", False, False)), \
             patch.object(inherit, "_port_in_use", side_effect=lambda p: p == 7890), \
             patch.object(service.apphost, "sync_active_port"), \
             patch.object(service.apphost, "on_service_stop"), \
             patch.object(takeover, "inspect_port", return_value=occ), \
             patch.object(takeover, "stop_occupant", side_effect=RuntimeError("原代理进程（FlClashCore.exe）以管理员权限运行")):
            s = service.Service(events.append)
            try:
                s.data["nodes"] = [{"name": "SG-01", "type": "http", "server": "198.51.100.1", "port": 8080}]
                s.data["default"] = "PROXY"
                await s.action(dict(cmd="takeover", port=7890, mode="system", expectedOwner="127.0.0.1:7890",
                                    expectedApp=occ["app"], expectedPids=occ["pids"]))
                self.assertEqual(s.mode, "system")
                self.assertEqual(s.port, 7891)
                self.assertTrue(sys_on.call_args.kwargs["force"])
                self.assertFalse(sys_on.call_args.kwargs["clean_restore"])
            finally:
                await s.shutdown()

    async def test_resume_handoff_and_client_url_and_profile_switching(self):
        import os
        temp = Path(self.enterContext(tempfile.TemporaryDirectory()))
        events = []
        with patch.object(b, "WINDOWS", True), \
             patch.object(b, "HOME", temp), \
             patch.object(b, "BACKUP", temp / "recovery.json"), \
             patch.object(b, "load", lambda: {}), \
             patch.object(b, "save", lambda data: None), \
             patch.object(b, "autostart_get", lambda: False), \
             patch.object(inherit, "_port_in_use", return_value=False), \
             patch.dict(os.environ, {"HARBORWING_RESUME_MODE": "system"}):
            s = service.Service(events.append)
            try:
                with patch.object(s, "execute") as exec_mock:
                    await s.startup()
                    exec_mock.assert_awaited_once_with({"cmd": "start", "mode": "system"})

                # Client scanner exposes original URL via explicit getClientUrl without leaking in scanClients
                fl = temp / "flclash"
                (fl / "profiles").mkdir(parents=True)
                (fl / "shared_preferences.json").write_text(
                    '{"flutter.config":"{\\"profiles\\":[{\\"id\\":\\"p1\\",\\"label\\":\\"MagicNet\\",\\"url\\":\\"https://sub.magic.example/api?t=secret123\\"}]}"}',
                    encoding="utf8",
                )
                (fl / "profiles" / "p1.yaml").write_text(
                    "proxies:\n  - {name: JP-01, type: http, server: 198.51.100.5, port: 8080}\n",
                    encoding="utf8",
                )
                pub, sec = migrate.scan_clients([("FlClash", fl, "flclash")])
                self.assertEqual(len(pub), 1)
                self.assertEqual(pub[0]["name"], "MagicNet")
                self.assertTrue(pub[0]["hasUrl"])
                self.assertNotIn("secret123", str(pub))
                s._client_candidates = sec
                await s.action({"cmd": "getClientUrl", "id": pub[0]["id"], "fill": True})
                url_evt = [e for e in events if e.get("event") == "clientUrl"][-1]
                self.assertEqual(url_evt["url"], "https://sub.magic.example/api?t=secret123")
                self.assertTrue(url_evt["fill"])

                # Importing scanned client creates a selectable profile card
                await s.action({"cmd": "importClient", "id": pub[0]["id"], "saveUrl": True})
                self.assertEqual(len(s.data["sources"]), 1)
                self.assertEqual(s.data["sources"][0]["name"], "MagicNet")
                self.assertEqual(s.data["activeSource"], s.data["sources"][0]["id"])
                self.assertEqual(s.mode, "system")
            finally:
                await s.shutdown()

    async def test_settings_auto_takeover_overrides_pac_and_other_port_proxy(self):
        temp = Path(self.enterContext(tempfile.TemporaryDirectory()))
        events = []
        created_cores = []
        occ_7897 = {"port": 7897, "app": "Clash Verge", "names": ["clash-verge.exe", "verge-mihomo.exe"],
                    "pids": [600, 601], "stoppable": True, "reason": ""}

        def make_core(_):
            c = DummyCore()
            created_cores.append(c)
            return c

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
             patch.object(inherit, "read_system", return_value=("127.0.0.1:7897", "", True, False)), \
             patch.object(inherit, "_port_in_use", return_value=False), \
             patch.object(service.apphost, "sync_active_port"), \
             patch.object(service.apphost, "on_service_stop"), \
             patch.object(takeover, "inspect_port", side_effect=lambda p, **k: occ_7897 if p == 7897 else None), \
             patch.object(takeover, "stop_occupant", return_value={"ok": True, "port": 7897, "app": "Clash Verge", "stopped": ["clash-verge.exe"]}) as stop_occ:
            s = service.Service(events.append)
            try:
                s.data["nodes"] = [{"name": "JP-01", "type": "http", "server": "198.51.100.1", "port": 8080}]
                s.data["default"] = "PROXY"
                # Toggle persisted autoTakeover via Settings
                await s.action(dict(cmd="settings", port=7890, target=s.data["target"], auto=False,
                                    automatic=False, autoFast=False, fallback=True, autoTakeover=True))
                self.assertTrue(s.data["autoTakeover"])
                # Starting system mode automatically stops Clash Verge on 7897, clears PAC, and claims 7890
                await s.action(dict(cmd="start", mode="system"))
                stop_occ.assert_called_once()
                self.assertEqual(s.port, 7890)
                self.assertEqual(s.mode, "system")
                self.assertTrue(sys_on.call_args.kwargs["force"])
                self.assertTrue(sys_on.call_args.kwargs["clear_pac"])
                self.assertTrue(sys_on.call_args.kwargs["clean_restore"])
            finally:
                await s.shutdown()

    async def test_startup_auto_heals_legacy_numeric_flclash_source_cards(self):
        import sqlite3
        temp = Path(self.enterContext(tempfile.TemporaryDirectory()))
        fl = temp / "flclash"
        fl.mkdir(parents=True)
        con = sqlite3.connect(str(fl / "database.sqlite"))
        try:
            con.execute(
                'CREATE TABLE profiles (id INTEGER PRIMARY KEY, label TEXT, url TEXT, last_update_date INTEGER, subscription_info TEXT)'
            )
            con.execute(
                'INSERT INTO profiles VALUES (?, ?, ?, ?, ?)',
                (
                    366901117264596992,
                    "DemoAirport.yaml",
                    "https://sub.demo-airport.example/api?token=abc",
                    1798700000,
                    '{"upload":1024,"download":2048,"total":1048576,"expire":0}',
                ),
            )
            con.commit()
        finally:
            con.close()

        saved = {}
        events = []
        legacy_node = {"name": "HK-01", "type": "http", "server": "198.51.100.8", "port": 8080}
        legacy_data = {
            "nodes": [legacy_node],
            "sources": [{
                "id": "sub-legacy01",
                "name": "366901117264596992",
                "url": "",
                "nodes": [legacy_node],
                "names": ["HK-01"],
                "auto": False,
                "updated": 0,
            }],
            "activeSource": "sub-legacy01",
            "startupMode": "manual",
        }
        with patch.object(b, "HOME", temp), \
             patch.object(b, "BACKUP", temp / "recovery.json"), \
             patch.object(b, "load", lambda: dict(legacy_data)), \
             patch.object(b, "save", lambda data: saved.update(data)), \
             patch.object(b, "autostart_get", lambda: False), \
             patch.object(migrate, "default_client_roots", return_value=[("FlClash", fl, "flclash")]):
            s = service.Service(events.append)
            try:
                await s.startup()
                self.assertEqual(s.data["sources"][0]["name"], "DemoAirport")
                self.assertEqual(s.data["sources"][0]["url"], "https://sub.demo-airport.example/api?token=abc")
                self.assertTrue(s.data["sources"][0]["auto"])
                self.assertEqual(s.data["sources"][0]["usage"]["total"], 1048576)
                self.assertEqual(saved["sources"][0]["name"], "DemoAirport")
                st = [e for e in events if e.get("event") == "state"][-1]
                self.assertEqual(st["sources"][0]["name"], "DemoAirport")
                self.assertEqual(st["sources"][0]["domain"], "sub.demo-airport.example")
                self.assertEqual(st["sources"][0]["preview"], "HK-01")
            finally:
                await s.shutdown()


if __name__ == "__main__":
    unittest.main()
