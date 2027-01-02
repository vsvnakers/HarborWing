"""Hermetic tests for v0.7.1 features: snapshots, rule lint, extensions, and temporary ops."""
import pathlib
import tempfile
import unittest
from unittest.mock import AsyncMock, patch

import bridge
import filters
import service
import snapshots


class V071FeatureTests(unittest.IsolatedAsyncioTestCase):
    def test_rule_lint_detects_invalid_duplicate_conflict_and_shadowed(self):
        text = "\n".join([
            "# comment",
            "DIRECT example.com",
            "DIRECT example.com",
            "BLOCK example.com",
            "PROXY sub.example.com",
            "BADACT foo.org",
        ])
        issues = filters.lint_rules(text)
        kinds = [(x["line"], x["kind"]) for x in issues]
        self.assertIn((3, "duplicate"), kinds)
        self.assertIn((4, "conflict"), kinds)
        self.assertIn((5, "shadowed"), kinds)
        self.assertIn((6, "invalid"), kinds)

    def test_encrypted_snapshots_capture_diff_and_delete(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = pathlib.Path(td)
            with patch.object(bridge, "HOME", tmp):
                d1 = {"default": "DIRECT", "lines": "BLOCK ads.example.org", "nodes": [], "port": 7890, "bypass": []}
                d2 = {"default": "PROXY", "lines": "DIRECT cn.example.com\nBLOCK ads.example.org", "nodes": [{"name": "HK1"}], "port": 7891, "bypass": []}
                s1 = snapshots.capture(d1, reason="initial")
                self.assertIsNotNone(s1)
                # Duplicate capture is skipped cleanly
                self.assertIsNone(snapshots.capture(d1, reason="dup"))
                s2 = snapshots.capture(d2, reason="updated")
                self.assertEqual(len(snapshots.list_public()), 2)
                diff = snapshots.diff_snapshot(s1["id"], d2)
                fields = {c["field"] for c in diff["changes"]}
                self.assertTrue({"default", "port", "rules", "nodes"}.issubset(fields))
                self.assertEqual(snapshots.get_data(s1["id"])["port"], 7890)
                self.assertTrue(snapshots.delete_snapshot(s2["id"]))
                self.assertEqual(len(snapshots.list_public()), 1)

    async def test_service_extensions_temp_ops_and_snapshot_rollback(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = pathlib.Path(td)
            events = []
            with patch.object(bridge, "HOME", tmp), \
                 patch.object(bridge, "BACKUP", tmp / "wininet.json"), \
                 patch.object(service, "PREF", tmp / "appearance.txt"), \
                 patch.object(service, "APPEARANCE_FILE", tmp / "appearance.json"), \
                 patch.object(service, "WALLPAPER_FILE", tmp / "wallpaper.img"), \
                 patch.object(bridge, "load", return_value={
                     "nodes": [
                         {"name": "HK01", "type": "http", "server": "198.51.100.1", "port": 8080},
                         {"name": "JP01", "type": "http", "server": "198.51.100.2", "port": 8080},
                     ],
                     "default": "DIRECT",
                     "lines": "BLOCK ads.example.org",
                 }), \
                 patch.object(bridge, "save"), \
                 patch.object(bridge, "autostart_get", return_value=False), \
                 patch.object(bridge, "autostart_approved", return_value=True):
                svc = service.Service(events.append)
                # Extensions toggle & reset
                await svc.action({"cmd": "extensions", "miniGlobe": True, "privacy": True})
                self.assertTrue(svc.data["extensions"]["miniGlobe"])
                self.assertTrue(svc.data["extensions"]["privacy"])
                await svc.action({"cmd": "extensions", "reset": True})
                self.assertFalse(svc.data["extensions"]["miniGlobe"])
                self.assertTrue(svc.data["extensions"]["globe"])

                # Temporary rule prepends into config() without touching permanent lines
                await svc.action({"cmd": "tempRule", "action": "DIRECT", "target": "temp.example.org", "minutes": 15})
                self.assertEqual(len(svc.temp_rules), 1)
                self.assertNotIn("temp.example.org", svc.data["lines"])
                cfg, _, _ = svc.config("local", svc.data)
                self.assertTrue(any("temp.example.org" in r and r.endswith(",DIRECT") for r in cfg["rules"]))
                await svc.action({"cmd": "cancelTempRule", "all": True})
                self.assertEqual(len(svc.temp_rules), 0)

                # Temporary node switch & revert
                await svc.action({"cmd": "tempNode", "index": 1, "minutes": 15})
                self.assertEqual(svc.data["selected"], 1)
                self.assertEqual(svc.temp_node["origIndex"], 0)
                await svc.action({"cmd": "cancelTempNode"})
                self.assertEqual(svc.data["selected"], 0)
                self.assertIsNone(svc.temp_node)

                # Temporary pause & cancel
                svc.mode = "local"
                with patch.object(svc, "stop", new_callable=AsyncMock):
                    await svc.action({"cmd": "tempPause", "minutes": 5})
                    self.assertIsNotNone(svc.temp_pause)
                    self.assertEqual(svc.temp_pause["minutes"], 5)
                await svc.action({"cmd": "cancelTempPause"})
                self.assertIsNone(svc.temp_pause)

                # Snapshot create & restore
                await svc.action({"cmd": "snapshot", "action": "create", "reason": "manual"})
                snaps = snapshots.list_public()
                self.assertGreaterEqual(len(snaps), 1)
                svc.data["default"] = "PROXY"
                await svc.action({"cmd": "snapshot", "action": "restore", "id": snaps[0]["id"]})
                self.assertEqual(svc.data["default"], "DIRECT")

    async def test_backward_compat_legacy_profile_backup_and_panel_assets(self):
        import json
        import panel
        with tempfile.TemporaryDirectory() as td:
            tmp = pathlib.Path(td)
            events = []
            # Minimal v0.6.1/v0.6.4 legacy profile missing extensions, advanced, autostartSilent, lastActiveMode, channels
            legacy_profile = {
                "nodes": [{"name": "Legacy-HK", "type": "http", "server": "198.51.100.9", "port": 8080}],
                "selected": 0,
                "port": 7890,
                "default": "DIRECT",
                "lines": "BLOCK ads.example.org",
            }
            with patch.object(bridge, "HOME", tmp), \
                 patch.object(bridge, "BACKUP", tmp / "wininet.json"), \
                 patch.object(service, "PREF", tmp / "appearance.txt"), \
                 patch.object(service, "APPEARANCE_FILE", tmp / "appearance.json"), \
                 patch.object(service, "WALLPAPER_FILE", tmp / "wallpaper.img"), \
                 patch.object(bridge, "load", return_value=legacy_profile), \
                 patch.object(bridge, "save"), \
                 patch.object(bridge, "autostart_get", return_value=False), \
                 patch.object(bridge, "autostart_approved", return_value=True):
                svc = service.Service(events.append)
                self.assertEqual(svc.data["nodes"][0]["name"], "Legacy-HK")
                self.assertEqual(svc.data["extensions"]["globe"], True)
                self.assertEqual(svc.data["extensions"]["miniGlobe"], False)
                self.assertEqual(svc.data["extensions"]["floatBar"], False)
                self.assertTrue(svc.data["autostartSilent"])
                self.assertEqual(svc.data["lastActiveMode"], "")
                self.assertTrue(len(svc.data["channels"]) >= 10)

                # Import a legacy v0.6.3/v0.6.5 backup JSON without extensions/advanced/autostartSilent
                legacy_backup = json.dumps({
                    "format": "harborwing-backup-v1",
                    "default": "PROXY",
                    "lines": "DIRECT legacy.example.com",
                    "settings": {"port": 7892, "portMode": "auto"},
                    "nodes": [{"name": "OldNode", "type": "http", "server": "198.51.100.10", "port": 8080}],
                })
                await svc.action({"cmd": "importBackup", "content": legacy_backup})
                self.assertEqual(svc.data["default"], "PROXY")
                self.assertEqual(svc.data["port"], 7892)
                self.assertEqual(svc.data["nodes"][0]["name"], "OldNode")

                # Export stays harborwing-backup-v1 so older versions can still import it
                await svc.action({"cmd": "exportBackup", "includeNodes": True})
                exported = [e for e in events if e.get("event") == "backupData"][-1]
                parsed = json.loads(exported["content"])
                self.assertEqual(parsed["format"], "harborwing-backup-v1")
                self.assertIn("extensions", parsed)

        # Panel (Browser Console / Web EXE) serves globe.js and permits new commands
        self.assertIn("/globe.js", panel.FILES)
        self.assertTrue(panel.FILES["/globe.js"].is_file())
        for cmd in ("extensions", "homeLayout", "scene", "snapshot", "tempPause", "tempRule", "tempNode", "pruneNodes", "advanced", "exportBackup", "importBackup"):
            self.assertIn(cmd, panel.COMMANDS)

    async def test_node_history_sub_guard_prune_and_headless_tray_pause(self):
        import health
        stats = health.NodeStats()
        stats.record(0, 88)
        stats.record(0, -1)
        stats.record(0, 120)
        summ = stats.summary(0)
        self.assertEqual(summ["history"], [88, -1, 120])
        self.assertEqual(summ["ok"], 2)
        self.assertEqual(summ["total"], 3)

        with tempfile.TemporaryDirectory() as td:
            tmp = pathlib.Path(td)
            events = []
            initial_nodes = [
                {"name": "剩余流量：100GB", "type": "http", "server": "198.51.100.1", "port": 8080},
                {"name": "HK01", "type": "http", "server": "198.51.100.2", "port": 8080},
                {"name": "HK01-Dup", "type": "http", "server": "198.51.100.2", "port": 8080},
                {"name": "JP-Dead", "type": "http", "server": "198.51.100.3", "port": 8080},
                {"name": "SG-Good", "type": "http", "server": "198.51.100.4", "port": 8080},
            ]
            with patch.object(bridge, "HOME", tmp), \
                 patch.object(bridge, "BACKUP", tmp / "wininet.json"), \
                 patch.object(service, "PREF", tmp / "appearance.txt"), \
                 patch.object(service, "APPEARANCE_FILE", tmp / "appearance.json"), \
                 patch.object(service, "WALLPAPER_FILE", tmp / "wallpaper.img"), \
                 patch.object(bridge, "load", return_value={
                     "nodes": list(initial_nodes),
                     "selected": 4,
                     "default": "PROXY",
                     "lines": "N4 pinned.example.com",
                     "sources": [{"id": "sub-1", "name": "TestSub", "url": "https://sub.example.com/list", "nodes": list(initial_nodes), "names": [x["name"] for x in initial_nodes], "auto": True, "updated": 1}],
                     "activeSource": "sub-1",
                 }), \
                 patch.object(bridge, "save"), \
                 patch.object(bridge, "autostart_get", return_value=False), \
                 patch.object(bridge, "autostart_approved", return_value=True):
                svc = service.Service(events.append)
                # 1. Empty refresh must preserve existing working nodes
                with self.assertRaises(ValueError):
                    await svc.merge(svc.data, {"cmd": "refresh", "i": 0, "offlineText": ""})
                self.assertEqual(len(svc.data["nodes"]), 5)

                # 2. Prune info + duplicate + timed-out nodes and remap selected/lines + snapshot
                svc.delays = {1: 65, 3: -1, 4: 95}
                await svc.action({"cmd": "pruneNodes", "removeDuplicates": True, "removeFailed": True, "removeInfo": True})
                self.assertEqual([n["name"] for n in svc.data["nodes"]], ["HK01", "SG-Good"])
                self.assertEqual(svc.data["selected"], 1)
                self.assertIn("N1 pinned.example.com", svc.data["lines"])
                self.assertGreaterEqual(len(snapshots.list_public()), 1)

                # 3. Headless trayAction tempPause & cancelTempPause
                svc.mode = "local"
                with patch.object(svc, "stop", new_callable=AsyncMock):
                    await svc.action({"cmd": "trayAction", "action": "tempPause", "minutes": 5})
                    self.assertIsNotNone(svc.temp_pause)
                    self.assertEqual(svc.temp_pause["minutes"], 5)
                await svc.action({"cmd": "trayAction", "action": "cancelTempPause"})
                self.assertIsNone(svc.temp_pause)

                # 4. Scenes preview/apply/clear, homeLayout, auto-theme appearance, and preview line highlight
                await svc.action({"cmd": "scene", "action": "preview", "id": "game"})
                prev_ev = [e for e in events if e.get("event") == "scenePreview"][-1]
                self.assertEqual(prev_ev["id"], "game")
                self.assertTrue(len(prev_ev["changes"]) >= 1)
                await svc.action({"cmd": "scene", "action": "apply", "id": "game"})
                self.assertEqual(svc.data["activeScene"], "game")
                self.assertTrue(svc.data["autoFast"])
                await svc.action({"cmd": "scene", "action": "apply", "id": "eco"})
                self.assertEqual(svc.data["activeScene"], "eco")
                self.assertFalse(svc.data["auto"])
                self.assertTrue(svc.appearance["reduceMotion"])
                await svc.action({"cmd": "scene", "action": "clear"})
                self.assertEqual(svc.data["activeScene"], "")

                await svc.action({"cmd": "homeLayout", "layout": {"order": ["widgets", "traffic", "miniGlobe", "recent"], "widgets": {"aiQuick": True, "healthMini": True}}})
                self.assertEqual(svc.data["homeLayout"]["order"][0], "widgets")
                self.assertTrue(svc.data["homeLayout"]["widgets"]["aiQuick"])
                await svc.action({"cmd": "homeLayout", "reset": True})
                self.assertEqual(svc.data["homeLayout"]["order"][0], "traffic")

                await svc.action({"cmd": "appearance", "themeSchedule": "auto", "themeLightHour": 8, "themeDarkHour": 20, "reduceMotion": False})
                self.assertEqual(svc.appearance["themeSchedule"], "auto")
                self.assertEqual(svc.theme, "auto")
                self.assertEqual(svc.appearance["themeLightHour"], 8)
                self.assertEqual(svc.appearance["themeDarkHour"], 20)
                self.assertFalse(svc.appearance["reduceMotion"])
                # Explicit manual dark/light theme overrides and turns off scheduled auto-theme
                await svc.action({"cmd": "theme", "value": "dark"})
                self.assertEqual(svc.theme, "dark")
                self.assertEqual(svc.appearance["themeSchedule"], "off")

                await svc.action({"cmd": "preview", "lines": "BLOCK ads.example.org\nDIRECT match.example.com", "host": "match.example.com", "default": "PROXY"})
                pr_ev = [e for e in events if e.get("event") == "preview"][-1]
                self.assertEqual(pr_ev["line"], 2)

                # 5. Advanced sniffer, probe, and subscription pipeline
                await svc.action({"cmd": "advanced", "section": "sniffer", "data": {
                    "enabled": True, "sniffHttp": True, "sniffTls": True, "sniffQuic": False,
                    "blockQuic": True, "skipDomains": "Mijia Cloud\n+.push.apple.com"
                }})
                cfg_mihomo = bridge.config(svc.data["nodes"], 0, 7890, "PROXY", svc.data["lines"], strict_exits=False, advanced=svc.data["advanced"])
                self.assertTrue(cfg_mihomo["sniffer"]["enable"])
                self.assertIn("AND,((NETWORK,UDP),(DST-PORT,443)),REJECT", cfg_mihomo["rules"])
                cfg_rust = bridge.config(svc.data["nodes"], 0, 7890, "PROXY", svc.data["lines"], strict_exits=True, advanced=svc.data["advanced"])
                self.assertNotIn("AND,((NETWORK,UDP),(DST-PORT,443)),REJECT", cfg_rust["rules"])

                await svc.action({"cmd": "advanced", "section": "probe", "data": {
                    "enabled": True, "concurrency": 12, "timeoutMs": 2500, "autoFastDeltaMs": 20, "failThreshold": 3, "cooldownSec": 60
                }})
                self.assertEqual(svc.data["advanced"]["probe"]["concurrency"], 12)
                self.assertEqual(svc.data["advanced"]["probe"]["failThreshold"], 3)

                await svc.action({"cmd": "advanced", "section": "subscription", "data": {
                    "enabled": True, "userAgent": "flclash", "refreshHours": 12,
                    "excludeKeywords": "x5\n到期", "stripPrefixes": "【高速】"
                }})
                self.assertEqual(svc.data["advanced"]["subscription"]["refreshHours"], 12)
                # Refresh interval honors 12h (10h ago not due; 13h ago due)
                svc.data["sources"][0]["updated"] = 1000
                self.assertEqual(svc.refresh_due(now=1000 + 10 * 3600), [])
                self.assertEqual(len(svc.refresh_due(now=1000 + 13 * 3600)), 1)
                # Exclude keywords and strip prefixes apply cleanly on import
                raw_sub = "\n".join([
                    "http://198.51.100.11:8080#【高速】HK01",
                    "http://198.51.100.12:8080#JP-x5倍率",
                    "http://198.51.100.13:8080#到期提醒",
                ])
                await svc.merge(svc.data, {"cmd": "import", "offlineText": raw_sub, "profileName": "CleanSub"})
                self.assertEqual([n["name"] for n in svc.data["nodes"]], ["HK01"])


if __name__ == "__main__":
    unittest.main()
