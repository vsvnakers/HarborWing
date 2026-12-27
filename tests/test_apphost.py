"""Sandboxed tests for per-app transparent shortcut hosting, env sync, and dev tool proxy sync."""
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import apphost
import bridge
import service


class AppHostTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.root = Path(self.td.name)
        self.patches = [
            patch.object(apphost, "STATE_FILE", self.root / "apphost.json"),
            patch.object(apphost, "LAUNCHERS_DIR", self.root / "launchers"),
            patch.object(apphost, "RUNTIME_PORT_FILE", self.root / "runtime-port.txt"),
            patch.object(apphost, "_desktop_dir", return_value=self.root / "desktop"),
            patch.object(apphost, "_broadcast_env_change", lambda: None),
        ]
        for p in self.patches:
            p.start()
        (self.root / "desktop").mkdir()

    def tearDown(self):
        for p in reversed(self.patches):
            p.stop()
        self.td.cleanup()

    def test_vbs_generation_and_real_shortcut_host_restore(self):
        dummy_exe = self.root / "Antigravity.exe"
        dummy_exe.write_bytes(b"MZ-fake-exe")
        if not apphost.WINDOWS:
            self.skipTest("Windows shortcut test")
        lnk = self.root / "desktop" / "Antigravity.lnk"
        apphost.write_shortcut(lnk, str(dummy_exe), "--existing-flag", str(self.root), f"{dummy_exe},0")

        app = apphost.add_app("Antigravity", str(lnk), auto_host=True)
        self.assertTrue(app["hosted"])
        self.assertTrue(app["chromium"])
        self.assertTrue(app["injectEnv"])
        self.assertEqual(app["exeName"], "Antigravity.exe")

        # Verify shortcut points to wscript.exe while preserving original icon
        hosted_lnk = apphost.read_shortcut(lnk)
        self.assertEqual(Path(hosted_lnk["target"]).name.lower(), "wscript.exe")
        self.assertIn("//B //NoLogo", hosted_lnk["args"])
        self.assertIn("Antigravity.exe", hosted_lnk["icon"])

        # Verify VBS script includes dynamic port check, env vars, and Chromium flag
        vbs = (self.root / "launchers" / f"{app['id']}.vbs").read_text(encoding="utf-16")
        self.assertIn("runtime-port.txt", vbs)
        self.assertIn('env("HTTP_PROXY")', vbs)
        self.assertIn("--proxy-server=", vbs)
        self.assertIn("--existing-flag", vbs)

        # Update options regenerates VBS
        apphost.update_app(app["id"], extra_args="--gpu-test", no_proxy="localhost,corp.internal")
        vbs2 = (self.root / "launchers" / f"{app['id']}.vbs").read_text(encoding="utf-16")
        self.assertIn("--gpu-test", vbs2)
        self.assertIn("corp.internal", vbs2)

        # Restore shortcut puts exact original target/args back and deletes VBS
        apphost.toggle_host(app["id"], False)
        restored = apphost.read_shortcut(lnk)
        self.assertEqual(Path(restored["target"]).resolve(), dummy_exe.resolve())
        self.assertEqual(restored["args"], "--existing-flag")
        self.assertFalse((self.root / "launchers" / f"{app['id']}.vbs").exists())

    def test_launch_now_dynamic_port_and_clean_when_stopped(self):
        dummy_exe = self.root / "Cursor.exe"
        dummy_exe.write_bytes(b"MZ")
        app = apphost.add_app("Cursor", str(dummy_exe), auto_host=False)

        with patch.object(apphost.subprocess, "Popen") as popen:
            apphost.set_runtime_port(7899)
            apphost.launch_now(app["id"])
            cmd = popen.call_args[0][0]
            env = popen.call_args[1]["env"]
            self.assertEqual(env["HTTP_PROXY"], "http://127.0.0.1:7899")
            self.assertEqual(env["ALL_PROXY"], "socks5h://127.0.0.1:7899")
            self.assertIn("--proxy-server=http://127.0.0.1:7899", cmd)

            # When HarborWing stops, runtime-port.txt is cleared and launch injects no dead proxy
            popen.reset_mock()
            apphost.clear_runtime_port()
            with patch.dict(os.environ, {}, clear=False):
                os.environ.pop("HTTP_PROXY", None)
                apphost.launch_now(app["id"])
                cmd2 = popen.call_args[0][0]
                env2 = popen.call_args[1]["env"]
                self.assertNotIn("HTTP_PROXY", env2)
                self.assertFalse(any("--proxy-server=" in a for a in cmd2))

    def test_user_env_sync_and_autoclear_on_stop(self):
        if not apphost.WINDOWS:
            self.skipTest("Windows registry test")
        fake_reg = {"NO_PROXY": ["existing.local", 1]}

        class FakeKey:
            def __enter__(self): return self
            def __exit__(self, *a): return False

        def fake_read(k, name): return fake_reg.get(name)
        def fake_write(k, name, val):
            if val is None: fake_reg.pop(name, None)
            else: fake_reg[name] = val

        with patch.object(apphost.winreg, "OpenKey", return_value=FakeKey()), \
             patch.object(bridge, "read", side_effect=fake_read), \
             patch.object(bridge, "write", side_effect=fake_write):
            apphost.set_user_env(True, 7890, no_proxy="localhost,127.0.0.1", auto_clear=True)
            self.assertEqual(fake_reg["HTTP_PROXY"][0], "http://127.0.0.1:7890")
            self.assertEqual(fake_reg["ALL_PROXY"][0], "socks5h://127.0.0.1:7890")

            # Active port sync updates env automatically
            apphost.sync_active_port(7895)
            self.assertEqual(fake_reg["HTTP_PROXY"][0], "http://127.0.0.1:7895")
            self.assertEqual(apphost.get_runtime_port(), 7895)

            # Service stop clears runtime port and restores original NO_PROXY!
            apphost.on_service_stop()
            self.assertFalse((self.root / "runtime-port.txt").exists())
            self.assertNotIn("HTTP_PROXY", fake_reg)
            self.assertEqual(fake_reg["NO_PROXY"][0], "existing.local")

    def test_npm_and_ide_settings_sync_and_restore(self):
        npmrc = self.root / ".npmrc"
        npmrc.write_text("registry=https://registry.npmjs.org/\n", encoding="utf8")
        ide_dir = self.root / "Antigravity" / "User"
        ide_dir.mkdir(parents=True)
        ide_cfg = ide_dir / "settings.json"
        ide_cfg.write_text(json.dumps({"editor.fontSize": 14, "http.proxy": "http://127.0.0.1:1080"}), encoding="utf8")

        with patch.object(apphost, "_npmrc_path", return_value=npmrc), \
             patch.object(apphost, "_ide_configs", return_value={"ide_antigravity": ("Antigravity IDE", ide_cfg)}):
            apphost.tool_sync("npm", True, 7890)
            txt = npmrc.read_text(encoding="utf8")
            self.assertIn("registry=https://registry.npmjs.org/", txt)
            self.assertIn("proxy=http://127.0.0.1:7890", txt)

            apphost.tool_sync("npm", False, 7890)
            txt2 = npmrc.read_text(encoding="utf8")
            self.assertIn("registry=https://registry.npmjs.org/", txt2)
            self.assertNotIn("proxy=", txt2)

            apphost.tool_sync("ide_antigravity", True, 7890)
            d1 = json.loads(ide_cfg.read_text(encoding="utf8"))
            self.assertEqual(d1["http.proxy"], "http://127.0.0.1:7890")
            self.assertEqual(d1["http.proxySupport"], "override")
            self.assertEqual(d1["editor.fontSize"], 14)

            # Restore restores original http.proxy and removes added http.proxySupport
            apphost.tool_sync("ide_antigravity", False, 7890)
            d2 = json.loads(ide_cfg.read_text(encoding="utf8"))
            self.assertEqual(d2["http.proxy"], "http://127.0.0.1:1080")
            self.assertNotIn("http.proxySupport", d2)

            # Malformed JSONC refuses cleanly without corrupting file
            ide_cfg.write_text("{ // comment\n \"a\": 1 }\n", encoding="utf8")
            with self.assertRaises(ValueError):
                apphost.tool_sync("ide_antigravity", True, 7890)
            self.assertIn("// comment", ide_cfg.read_text(encoding="utf8"))

    async def test_service_apphost_add_with_region_route_binding(self):
        dummy_exe = self.root / "Antigravity.exe"
        dummy_exe.write_bytes(b"MZ")
        with patch.object(bridge, "load", return_value={}), \
             patch.object(bridge, "save"), \
             patch.object(bridge, "autostart_get", return_value=False):
            svc = service.Service(lambda *_: None)
            svc.data["nodes"] = [{"name": "🇺🇸 美国-01", "type": "http", "server": "127.0.0.1", "port": 10001}]
            await svc.action(dict(
                cmd="appHost", action="add", name="Antigravity", path=str(dummy_exe),
                autoHost=False, routeExit="REGION:US",
            ))
            self.assertTrue(svc.data["lines"].startswith("REGION:US proc:Antigravity.exe"))
            pub = apphost.public_state()
            self.assertEqual(len(pub["apps"]), 1)
            self.assertEqual(pub["apps"][0]["exeName"], "Antigravity.exe")
            # Ensure no absolute host path leaked into public_state
            self.assertNotIn("exe", pub["apps"][0])
            self.assertNotIn("shortcut", pub["apps"][0])
