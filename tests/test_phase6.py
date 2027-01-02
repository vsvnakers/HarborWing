"""Phase 6 tests: system proxy inheritance, GeoIP/GeoSite DB, remote rule-sets,
real Windows process routing, and weak-network / disconnect-reconnect resilience."""
import asyncio as aio
import os
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import MagicMock, patch

import bridge as b
import cores
import filters
import geodata
import inherit
import service


class Phase6UnitTests(unittest.IsolatedAsyncioTestCase):
    def test_verified_dat_update_and_rollback(self):
        import hashlib
        data = b"\x0a\x09\x0a\x02CN\x12\x03\x12\x01x"
        digest = hashlib.sha256(data).hexdigest()
        with tempfile.TemporaryDirectory() as td, patch.object(geodata, "GEO_DIR", Path(td)), \
             patch.dict(os.environ, {"HARBORWING_IP_DAT": "", "HARBORWING_SITE_DAT": ""}), \
             patch.object(geodata, "_fetch_bytes", return_value=data), \
             patch.object(geodata, "_fetch_text", return_value=digest) as get_sum:
            self.assertEqual(geodata.update_dat(), {"geoip": 1, "geosite": 1})
            original = Path(td) / "geoip.dat"
            original.write_bytes(b"previous")
            get_sum.side_effect = [digest, "invalid"]
            with self.assertRaises(ValueError):
                geodata.update_dat()
            self.assertEqual(original.read_bytes(), b"previous")
            self.assertEqual(geodata.dat_tags("geosite"), {"cn"})

    def test_tcp_allocator_inside_udp_exclusion(self):
        tcp, udp = MagicMock(), MagicMock()
        tcp.__enter__.return_value = tcp
        udp.__enter__.return_value = udp
        tcp.getsockname.side_effect = [("127.0.0.1", 51000), ("127.0.0.1", 13579)]
        udp.bind.side_effect = [OSError(10013, "excluded"), None]
        with patch.object(b.socket, "socket", side_effect=[tcp, udp, tcp, udp]), \
             patch.object(b.secrets, "randbelow", return_value=3579):
            self.assertEqual(b.freeport(), 13579)
        tcp.bind.assert_called_with(("127.0.0.1", 13579))
        udp.bind.assert_called_with(("127.0.0.1", 13579))

    def test_udp_conflict_and_redirect(self):
        import socket
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
            self.assertNotEqual(port, inherit.available_port(port))
        with self.assertRaises(ValueError):
            geodata._HttpsRedirect().redirect_request(None, None, 302, "", {}, "http://example.org")

    def test_system_bypass_wildcards_and_google_protection(self):
        spec = "*news.example;*shop.example;*video-demo*;*stream-demo*;172.16.*;172.2*;192.168.*;<local>"
        rules = inherit.bypass_rules(spec)
        self.assertIn("DOMAIN-SUFFIX,news.example,DIRECT", rules)
        self.assertIn("DOMAIN-SUFFIX,shop.example,DIRECT", rules)
        self.assertIn("DOMAIN-KEYWORD,video-demo,DIRECT", rules)
        self.assertIn("DOMAIN-KEYWORD,stream-demo,DIRECT", rules)
        self.assertIn("IP-CIDR,172.16.0.0/16,DIRECT,no-resolve", rules)
        self.assertIn("IP-CIDR,172.20.0.0/14,DIRECT,no-resolve", rules)
        self.assertIn("IP-CIDR,172.28.0.0/15,DIRECT,no-resolve", rules)
        # Critical: 172.2* must NOT swallow Google public range 172.217.0.0/16!
        self.assertFalse(any("172.208." in r or "172.200." in r or "172.224." in r for r in rules))

    async def test_import_system_proxy_and_bypass_into_service(self):
        snap = ("127.0.0.1:17890", "*news.example;192.168.*;*video-demo*", False, False)
        with patch.object(b, "load", return_value={}), \
             patch.object(b, "save"), \
             patch.object(b, "autostart_get", return_value=False), \
             patch.object(inherit, "read_system", return_value=snap):
            svc = service.Service(lambda *_: None)
            await svc.action(dict(cmd="importSystem"))
            self.assertEqual(len(svc.data["nodes"]), 1)
            self.assertEqual(svc.data["nodes"][0]["port"], 17890)
            self.assertEqual(svc.data["default"], "PROXY")
            self.assertIn("DIRECT news.example", svc.data["lines"])
            self.assertIn("DIRECT 192.168.0.0/16", svc.data["lines"])
            # Idempotent on second import
            await svc.action(dict(cmd="importSystem"))
            self.assertEqual(len(svc.data["nodes"]), 1)

    @patch.object(inherit, "read_system", lambda: ("", "", False, False))
    async def test_geodata_and_remote_ruleset_lifecycle(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            with patch.object(geodata, "GEO_DIR", root / "geo"), \
                 patch.object(geodata, "GEO_META", root / "geo" / "meta.json"), \
                 patch.object(geodata, "RULESETS_DIR", root / "rulesets"):
                c1 = geodata.import_geo_text("geoip_cn", "# cn\n- '114.114.114.0/24'\n240e::/20\n")
                c2 = geodata.import_geo_text("geosite_cn", "payload:\n  - '+.custom-cn.test'\ndomain:intra-cn.test\n")
                c3 = geodata.import_geo_text("geosite_ads", "DOMAIN-SUFFIX,tracker-x.test,REJECT\n")
                c4 = geodata.import_geo_text("geosite_proxy", "payload:\n  - '+.google.com'\n")
                c5 = geodata.import_geo_text("geosite_gfw", "- DOMAIN-SUFFIX,blocked-only.test\n")
                self.assertEqual((c1, c2, c3, c4, c5), (2, 2, 1, 1, 1))
                env = geodata.geo_env()
                self.assertEqual(set(env), {
                    "HARBORWING_GEOIP_CN", "HARBORWING_GEOSITE_CN", "HARBORWING_GEOSITE_ADS",
                    "HARBORWING_GEOSITE_PROXY", "HARBORWING_GEOSITE_GFW",
                })
                st = {x["key"]: x for x in geodata.geo_status()}
                self.assertTrue(all(st[k]["installed"] for k in (
                    "geoip_cn", "geosite_cn", "geosite_ads", "geosite_proxy", "geosite_gfw")))

                # Remote rule-set add, compile, toggle, remove
                fake_payload = "payload:\n  - '+.rs-direct.test'\n  - '198.51.100.0/24'\n"
                with patch.object(geodata, "_fetch_text", return_value=fake_payload), \
                     patch.object(b, "load", return_value={}), \
                     patch.object(b, "save"), \
                     patch.object(b, "autostart_get", return_value=False):
                    svc = service.Service(lambda *_: None)
                    await svc.action(dict(cmd="ruleSource", action="add", name="测试规则集",
                                          url="https://rules.example.org/cn.yaml", exit="DIRECT", auto=True))
                    self.assertEqual(len(svc.data["ruleSources"]), 1)
                    rid = svc.data["ruleSources"][0]["id"]
                    cfg = b.config([], 0, b.freeport(), "DIRECT", "", rule_sources=svc.data["ruleSources"])
                    self.assertIn("DOMAIN-SUFFIX,rs-direct.test,DIRECT", cfg["rules"])
                    self.assertIn("IP-CIDR,198.51.100.0/24,DIRECT,no-resolve", cfg["rules"])

                    await svc.action(dict(cmd="ruleSource", action="toggle", id=rid))
                    self.assertFalse(svc.data["ruleSources"][0]["enabled"])
                    await svc.action(dict(cmd="ruleSource", action="remove", id=rid))
                    self.assertEqual(len(svc.data["ruleSources"]), 0)

    def test_extended_geosite_tags_validate_and_preview(self):
        actions = {"PROXY": "N0", "DIRECT": "DIRECT", "BLOCK": "REJECT"}
        for tag in ("gfw", "proxy", "direct"):
            self.assertEqual(filters.normalize("geosite:" + tag), "geosite:" + tag)
            self.assertIn("GEOSITE," + tag + ",REJECT", filters.compile_rules("BLOCK geosite:" + tag, actions))
        self.assertEqual(filters.preview("BLOCK geosite:gfw", "www.youtube.com", "DIRECT")[1], "BLOCK")
        self.assertEqual(filters.preview("BLOCK geosite:proxy", "github.com", "DIRECT")[1], "BLOCK")
        self.assertEqual(filters.preview("DIRECT geosite:direct", "www.example.cn", "BLOCK")[1], "DIRECT")
        self.assertEqual(filters.preview("BLOCK geosite:gfw", "www.baidu.com", "DIRECT")[1], "DIRECT")

    @patch.object(inherit, "read_system", lambda: ("", "", False, False))
    @patch.object(time, "time_ns", lambda: 123456789)
    async def test_rule_source_24h_auto_refresh_schedule_and_execution(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            with patch.object(geodata, "RULESETS_DIR", root / "rulesets"):
                with patch.object(geodata, "_fetch_text", return_value="payload:\n  - '+.old-rules.test'\n"), \
                     patch.object(b, "load", return_value={}), \
                     patch.object(b, "save"), \
                     patch.object(b, "autostart_get", return_value=False):
                    svc = service.Service(lambda *_: None)
                    await svc.action(dict(cmd="ruleSource", action="add", name="自动更新规则集",
                                          url="https://rules.example.org/a.yaml", exit="DIRECT", auto=True))
                    rid = svc.data["ruleSources"][0]["id"]
                    # Fresh cache: not due yet.
                    self.assertEqual(svc.refresh_due(), [])
                    # Disabled or auto-off providers are skipped even when stale.
                    svc.data["ruleSources"][0]["updated"] = int(time.time()) - 25 * 3600
                    svc.data["ruleSources"][0]["enabled"] = False
                    self.assertEqual(svc.refresh_due(), [])
                    svc.data["ruleSources"][0]["enabled"] = True
                    svc.data["ruleSources"][0]["auto"] = False
                    self.assertEqual(svc.refresh_due(), [])
                    # 23h59m still fresh; 24h+ triggers the exact background refresh command.
                    svc.data["ruleSources"][0]["auto"] = True
                    svc.data["ruleSources"][0]["updated"] = int(time.time()) - 24 * 3600 + 120
                    self.assertEqual(svc.refresh_due(), [])
                    svc.data["ruleSources"][0]["updated"] = int(time.time()) - 24 * 3600 - 60
                    due = svc.refresh_due()
                    self.assertEqual(due, [dict(cmd="ruleSource", action="refresh", id=rid)])
                    # Execute the scheduled command and confirm cache + timestamp update end-to-end.
                    with patch.object(geodata, "_fetch_text", return_value="payload:\n  - '+.fresh-rules.test'\n"):
                        await svc.execute(due[0])
                    cached = svc.data["ruleSources"][0]["cacheId"]
                    self.assertNotEqual(cached, rid)
                    self.assertIn("fresh-rules.test", geodata.load_ruleset_cache(cached))
                    self.assertFalse(geodata.load_ruleset_cache(rid))
                    with patch.object(geodata, "_fetch_text", return_value="+.fresh-rules.test"), \
                         patch.object(svc, "commit", wraps=svc.commit) as commit:
                        await svc.action(due[0])
                        self.assertFalse(commit.await_args.kwargs["reload"])
                        self.assertEqual(svc.data["ruleSources"][0]["cacheId"], cached)
                    with patch.object(geodata, "_fetch_text", return_value="+.failed.test"), \
                         patch.object(b, "save", side_effect=OSError("disk full")), self.assertRaises(OSError):
                        await svc.action(due[0])
                    self.assertIn("fresh-rules.test", geodata.load_ruleset_cache(cached))
                    self.assertEqual(len(list(geodata.RULESETS_DIR.glob("*.txt"))), 1)
                    self.assertGreater(svc.data["ruleSources"][0]["updated"], int(time.time()) - 60)
                    self.assertEqual(svc.refresh_due(), [])


    @unittest.skipUnless(b.WINDOWS, "WinINet registry")
    def test_system_proxy_ownership_guard_and_restore_conflict(self):
        initial = {"ProxyServer": ["127.0.0.1:7890", 1], "ProxyEnable": [1, 4]}
        db = dict(initial)
        with tempfile.TemporaryDirectory() as tmp, \
             patch.object(b, "HOME", Path(tmp)), \
             patch.object(b, "BACKUP", Path(tmp) / "wininet.json"), \
             patch.object(b.winreg, "OpenKey", MagicMock()), \
             patch.object(b, "read", lambda k, n: db.get(n)), \
             patch.object(b, "write", lambda k, n, v: db.update({n: v})), \
             patch.object(b, "refresh"):
            # Another proxy owns WinINET: never overwrite it.
            with self.assertRaises(RuntimeError):
                b.system_on(17890)
            self.assertEqual(db, initial)
            self.assertFalse(b.BACKUP.exists())
            # After the other proxy releases system proxy, HarborWing may take over and restore.
            db["ProxyEnable"] = [0, 4]
            b.system_on(17890)
            self.assertEqual(db["ProxyServer"][0], "127.0.0.1:17890")
            # If another program edits the proxy while we run, restore must not clobber it.
            db["ProxyServer"] = ["127.0.0.1:7891", 1]
            with self.assertRaises(RuntimeError):
                b.restore()
            self.assertEqual(db["ProxyServer"][0], "127.0.0.1:7891")
            self.assertTrue((Path(tmp) / "wininet-conflict.json").exists())
            db["ProxyEnable"] = [0, 4]
            b.system_on(17891)
            db["ProxyEnable"] = [0, 4]
            with self.assertRaises(RuntimeError):
                b.restore()
            self.assertEqual(db["ProxyServer"][0], "127.0.0.1:17891")
            self.assertFalse(b.BACKUP.exists())


class Phase6LiveRustTests(unittest.IsolatedAsyncioTestCase):
    async def test_dat_rules(self):
        if not cores.rust_binary():
            self.skipTest("Rust core binary not built")
        with tempfile.TemporaryDirectory() as td, patch.object(geodata, "GEO_DIR", Path(td)):
            def message(key, value):
                return bytes((key, len(value))) + value

            def database(entry):
                return message(10, message(10, b"ZZ") + message(18, entry))

            (Path(td) / "geoip.dat").write_bytes(database(message(10, bytes([192, 0, 2, 0])) + b"\x10\x18"))
            (Path(td) / "geosite.dat").write_bytes(database(b"\x08\x02" + message(18, b"dat.test")))
            with patch.dict(os.environ, {key: str(Path(td) / name)
                                         for key, name in geodata.DAT_FILES.values()}):
                mix = b.freeport()
                cfg = b.config([], 0, mix, "DIRECT", "BLOCK geoip:zz\nBLOCK geosite:zz")
                core = cores.RustCore()
                try:
                    await core.start(cfg)
                    for host in ("192.0.2.99", "sub.dat.test"):
                        r, w = await aio.open_connection("127.0.0.1", mix)
                        w.write(f"CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\n\r\n".encode())
                        await w.drain()
                        resp = await aio.wait_for(r.read(256), 5)
                        w.close()
                        await w.wait_closed()
                        self.assertIn(b"403", resp)
                finally:
                    await core.stop()

    async def test_live_external_geo_database_loading(self):
        if not cores.rust_binary():
            self.skipTest("Rust core binary not built")
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            with patch.object(geodata, "GEO_DIR", root / "geo"), \
                 patch.object(geodata, "GEO_META", root / "geo" / "meta.json"):
                geodata.import_geo_text("geosite_ads", "custom-ad-only-in-ext.test\n")
                geodata.import_geo_text("geosite_gfw", "gfw-blocked-only-in-ext.test\n")
                geodata.import_geo_text("geosite_proxy", "proxy-routed-only-in-ext.test\n")
                mix = b.freeport()
                cfg = b.config([], 0, mix, "DIRECT",
                               "BLOCK geosite:ads\nBLOCK geosite:gfw\nBLOCK geosite:proxy")
                core = cores.RustCore()
                self.addAsyncCleanup(core.stop)
                await core.start(cfg)
                for host in ("custom-ad-only-in-ext.test", "gfw-blocked-only-in-ext.test",
                             "proxy-routed-only-in-ext.test"):
                    r, w = await aio.open_connection("127.0.0.1", mix)
                    w.write(f"CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\n\r\n".encode())
                    await w.drain()
                    resp = await aio.wait_for(r.read(256), 5)
                    w.close(); await w.wait_closed()
                    self.assertIn(b"403", resp, host)

    async def test_live_windows_process_routing(self):
        if not cores.rust_binary() or not cores.process_tables_available():
            self.skipTest("Process table or Rust core unavailable")
        my_exe = Path(os.sys.executable).resolve().name if os.sys.platform == "darwin" else Path(os.sys.executable).name
        mix = b.freeport()
        cfg = b.config([], 0, mix, "DIRECT", f"BLOCK proc:{my_exe}")
        core = cores.RustCore()
        self.addAsyncCleanup(core.stop)
        await core.start(cfg)
        r, w = await aio.open_connection("127.0.0.1", mix)
        w.write(b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
        await w.drain()
        resp = await aio.wait_for(r.read(256), 5)
        w.close(); await w.wait_closed()
        self.assertIn(b"403", resp)

    async def test_weak_network_jitter_and_upstream_disconnect_reconnect(self):
        """Simulate weak-network jitter + hard upstream outage + reconnect recovery."""
        if not cores.rust_binary():
            self.skipTest("Rust core binary not built")
        online = True

        async def flaky_upstream(r, w):
            try:
                head = await r.readuntil(b"\r\n\r\n")
                if not online:
                    w.close()
                    return
                await aio.sleep(0.03)  # simulated weak-network jitter
                w.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                await w.drain()
                data = await aio.wait_for(r.read(4096), 4)
                # Drip-feed response in small jittered chunks
                for i in range(0, len(data), 16):
                    await aio.sleep(0.005)
                    w.write(data[i:i + 16])
                    await w.drain()
            except Exception:
                pass
            finally:
                w.close()

        srv = await aio.start_server(flaky_upstream, "127.0.0.1", 0)
        self.addAsyncCleanup(srv.wait_closed)
        self.addCleanup(srv.close)
        up_port = srv.sockets[0].getsockname()[1]

        mix = b.freeport()
        pool = [{"name": "Flaky-Node", "type": "http", "server": "127.0.0.1", "port": up_port}]
        cfg = b.config(pool, 0, mix, "PROXY", "")
        core = cores.RustCore()
        self.addAsyncCleanup(core.stop)
        await core.start(cfg)

        async def roundtrip(payload):
            r, w = await aio.open_connection("127.0.0.1", mix)
            w.write(b"CONNECT target.test:443 HTTP/1.1\r\nHost: target.test:443\r\n\r\n")
            await w.drain()
            head = await aio.wait_for(r.readuntil(b"\r\n\r\n"), 5)
            if b"200" not in head:
                w.close(); await w.wait_closed()
                return None
            w.write(payload)
            await w.drain()
            out = await aio.wait_for(r.readexactly(len(payload)), 5)
            w.close(); await w.wait_closed()
            return out

        # 1. Healthy under weak-network jitter
        self.assertEqual(await roundtrip(b"BEFORE-OUTAGE-1234567890"), b"BEFORE-OUTAGE-1234567890")

        # 2. Hard upstream outage -> returns 502 cleanly without crashing core
        online = False
        self.assertIsNone(await roundtrip(b"DURING-OUTAGE"))

        # 3. Upstream comes back -> core seamlessly reconnects and zero connections leak
        online = True
        self.assertEqual(await roundtrip(b"AFTER-RECONNECT-9876543210"), b"AFTER-RECONNECT-9876543210")
        await aio.sleep(0.15)
        snap = await core.request("connections")
        self.assertEqual(len(snap["connections"]), 0)

    async def test_live_port_conflict_auto_avoid_and_direct_proxy(self):
        if not cores.rust_binary():
            self.skipTest("Rust core binary not built")

        async def target(r, w):
            try:
                await r.readuntil(b"\r\n\r\n")
                w.write(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\nConnection: close\r\n\r\ndirect-ok!")
                await w.drain()
            finally:
                w.close()

        target_srv = await aio.start_server(target, "127.0.0.1", 0)
        self.addAsyncCleanup(target_srv.wait_closed)
        self.addCleanup(target_srv.close)
        target_port = target_srv.sockets[0].getsockname()[1]

        async def foreign_proxy(r, w):
            try:
                await r.readuntil(b"\r\n\r\n")
                w.write(b"HTTP/1.1 200 OK\r\n\r\n")
                await w.drain()
                await r.read()
            finally:
                w.close()

        foreign = await aio.start_server(foreign_proxy, "127.0.0.1", 0)
        self.addAsyncCleanup(foreign.wait_closed)
        self.addCleanup(foreign.close)
        occupied = foreign.sockets[0].getsockname()[1]

        events = []
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            with patch.object(b, "HOME", root), patch.object(b, "STATE", root / "profile.bin"), \
                 patch.object(b, "BACKUP", root / "wininet.json"), \
                 patch.object(b, "load", return_value={}), patch.object(b, "save"), \
                 patch.object(b, "autostart_get", return_value=False), \
                 patch.object(b, "system_on") as system_on, \
                 patch.object(service.apphost, "sync_active_port"), \
                 patch.object(service.apphost, "on_service_stop"):
                svc = service.Service(events.append)
                try:
                    svc.data.update(port=occupied, engine="rust", lines="", default="DIRECT")
                    await svc.start("local", svc.data)
                    self.assertNotEqual(svc.port, occupied)
                    system_on.assert_not_called()
                    svc.state()
                    state = [e for e in events if e.get("event") == "state"][-1]
                    self.assertTrue(state["portShifted"])
                    self.assertEqual(state["port"], svc.port)
                    self.assertEqual(state["preferredPort"], occupied)
                    r, w = await aio.open_connection("127.0.0.1", svc.port)
                    w.write(f"GET http://127.0.0.1:{target_port}/x HTTP/1.1\r\n"
                            f"Host: 127.0.0.1:{target_port}\r\nConnection: close\r\n\r\n".encode())
                    await w.drain()
                    resp = await aio.wait_for(r.read(4096), 5)
                    w.close()
                    await w.wait_closed()
                    self.assertIn(b"200", resp)
                    self.assertIn(b"direct-ok!", resp)
                    system_on.side_effect = b.ProxyOccupied("PAC")
                    await svc.start("system", svc.data)
                    self.assertEqual(svc.mode, "local")
                    self.assertFalse(svc.system)
                    self.assertTrue(svc.core)
                    self.assertNotEqual(svc.port, occupied)
                finally:
                    await svc.stop()

    async def test_live_process_route_to_selected_node(self):
        if not cores.rust_binary() or not cores.process_tables_available():
            self.skipTest("Process table or Rust core unavailable")
        hits = []

        async def node(r, w):
            try:
                head = await r.readuntil(b"\r\n\r\n")
                hits.append(head.splitlines()[0])
                w.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                await w.drain()
                data = await aio.wait_for(r.read(4096), 4)
                w.write(data)
                await w.drain()
            except Exception:
                pass
            finally:
                w.close()

        node_srv = await aio.start_server(node, "127.0.0.1", 0)
        self.addAsyncCleanup(node_srv.wait_closed)
        self.addCleanup(node_srv.close)
        node_port = node_srv.sockets[0].getsockname()[1]
        my_exe = Path(os.sys.executable).resolve().name if os.sys.platform == "darwin" else Path(os.sys.executable).name
        mix = b.freeport()
        pool = [{"name": "Proc-Node", "type": "http", "server": "127.0.0.1", "port": node_port}]
        cfg = b.config(pool, 0, mix, "DIRECT", f"PROXY proc:{my_exe}")
        core = cores.RustCore()
        self.addAsyncCleanup(core.stop)
        await core.start(cfg)
        r, w = await aio.open_connection("127.0.0.1", mix)
        try:
            w.write(b"CONNECT target.test:443 HTTP/1.1\r\nHost: target.test:443\r\n\r\n")
            await w.drain()
            self.assertIn(b"200", await aio.wait_for(r.readuntil(b"\r\n\r\n"), 5))
            w.write(b"process-proxy-ok")
            await w.drain()
            self.assertEqual(await aio.wait_for(r.readexactly(16), 5), b"process-proxy-ok")
            await aio.sleep(0.05)
            snap = await core.request("connections")
            row = snap["connections"][0]
            self.assertEqual(row["rule"], "PROCESS-NAME")
            self.assertEqual(row["metadata"]["process"].lower(), my_exe.lower())
            self.assertTrue(hits)
        finally:
            w.close()
            await w.wait_closed()

    async def test_mihomo_starts_offline_with_all_rule_presets(self):
        try:
            b.binary()
        except RuntimeError:
            self.skipTest("Mihomo binary not available")
        import diagnose
        pool = [{"name": "JP-Demo", "type": "http", "server": "127.0.0.1", "port": 1}]
        with tempfile.TemporaryDirectory() as td:
            empty_geo = Path(td) / "geo"
            with patch.object(geodata, "GEO_DIR", empty_geo), \
                 patch.dict(os.environ, {"HARBORWING_IP_DAT": "", "HARBORWING_SITE_DAT": ""}, clear=False):
                for key, tpl in diagnose.RULE_PRESETS.items():
                    port = b.freeport()
                    cfg = b.config(pool, 0, port, tpl["default"], tpl["lines"])
                    core = b.Core()
                    try:
                        await core.start(cfg)
                        self.assertIsNone(core.proc.returncode, f"preset {key} exited early")
                    finally:
                        await core.stop()

    @unittest.skipUnless(b.WINDOWS, "WinINet registry and Windows SO_EXCLUSIVEADDRUSE")
    def test_system_proxy_force_takeover_and_wildcard_port_detection(self):
        initial = {"ProxyServer": ["127.0.0.1:7890", 1], "ProxyEnable": [1, 4]}
        db = dict(initial)
        with tempfile.TemporaryDirectory() as tmp, \
             patch.object(b, "HOME", Path(tmp)), \
             patch.object(b, "BACKUP", Path(tmp) / "wininet.json"), \
             patch.object(b.winreg, "OpenKey", MagicMock()), \
             patch.object(b, "read", lambda k, n: db.get(n)), \
             patch.object(b, "write", lambda k, n, v: db.update({n: v})), \
             patch.object(b, "refresh"):
            with self.assertRaises(b.ProxyOccupied):
                b.system_on(17992, force=False)
            with self.assertRaises(b.ProxyOccupied):
                b.system_on(17992, force=True, expected_owner="127.0.0.1:7891")
            b.system_on(17992, force=True, expected_owner="127.0.0.1:7890")
            self.assertEqual(db["ProxyServer"][0], "127.0.0.1:17992")
            b.restore()
            self.assertEqual(db, initial)
            # PAC remains blocked even when force=True
            db["AutoConfigURL"] = ["http://127.0.0.1/pac.js", 1]
            with self.assertRaises(b.ProxyOccupied):
                b.system_on(17992, force=True)
        # Wildcard 0.0.0.0 listener with SO_REUSEADDR must still be detected as in-use
        import socket
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.bind(("0.0.0.0", 0))
            s.listen(1)
            port = s.getsockname()[1]
            self.assertTrue(inherit._port_in_use(port))
        finally:
            s.close()

    @unittest.skipUnless(b.WINDOWS, "Windows exclusive bind")
    def test_port_selection_without_windows_tables(self):
        import socket
        with patch.object(inherit, "_win_port_in_table", return_value=None):
            for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
                with self.subTest(kind=kind), socket.socket(socket.AF_INET, kind) as other:
                    # A port allocated for UDP alone can already be in use by TCP, or vice versa.
                    port = inherit.available_port(b.freeport())
                    other.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                    other.bind(("0.0.0.0", port))
                    if kind == socket.SOCK_STREAM:
                        other.listen(1)
                    self.assertNotEqual(inherit.available_port(port), port)
                    self.assertEqual(inherit.available_port(port, owned={port}), port)
                self.assertEqual(inherit.available_port(port), port)

    async def test_migrate_scan_and_import_other_clients(self):
        import json, migrate
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            # Synthetic Clash Verge Rev directory
            verge = root / "verge"
            (verge / "profiles").mkdir(parents=True)
            (verge / "profiles.yaml").write_text(
                "items:\n  - uid: p1\n    name: MyVergeSub\n    file: p1.yaml\n    url: https://sub.example.org/api/v1?token=mock-xyz\n",
                encoding="utf8",
            )
            (verge / "profiles" / "p1.yaml").write_text(
                "proxies:\n  - {name: JP-Verge, type: http, server: jp.example.net, port: 8080}\n",
                encoding="utf8",
            )
            # Synthetic FlClash directory
            fl = root / "flclash"
            (fl / "profiles").mkdir(parents=True)
            (fl / "shared_preferences.json").write_text(
                json.dumps({"flutter.config": json.dumps({"profiles": [{"id": "1001", "label": "MyFlSub", "url": "https://fl.example.org/sub?k=hidden"}]})}),
                encoding="utf8",
            )
            (fl / "profiles" / "1001.yaml").write_text(
                "proxies:\n  - {name: SG-Fl, type: socks5, server: sg.example.net, port: 1080}\n",
                encoding="utf8",
            )
            # Synthetic FlClash SQLite database (newer FlClash format)
            fl_db = root / "flclash_sql"
            (fl_db / "profiles").mkdir(parents=True)
            import sqlite3
            con = sqlite3.connect(fl_db / "database.sqlite")
            con.execute("CREATE TABLE profiles (id INTEGER PRIMARY KEY, label TEXT, url TEXT, last_update_date INTEGER, subscription_info TEXT)")
            con.execute(
                "INSERT INTO profiles VALUES (?, ?, ?, ?, ?)",
                (386873958009409536, "SqlSub.net", "https://sql.example.org/sub?token=secret999", 1798700000,
                 json.dumps({"upload": 100, "download": 400, "total": 1000, "expire": 1893456000})),
            )
            con.commit()
            con.close()
            (fl_db / "profiles" / "386873958009409536.yaml").write_text(
                "proxies:\n  - {name: US-Sql, type: http, server: us.example.net, port: 8080}\n",
                encoding="utf8",
            )
            items, secret_map = migrate.scan_clients([
                ("Clash Verge Rev", verge, "verge"),
                ("FlClash", fl, "flclash"),
                ("FlClash", fl_db, "flclash"),
            ])
            self.assertEqual(len(items), 3)
            # Zero secret URLs or local paths may appear in public scan output
            dumped = json.dumps(items, ensure_ascii=False)
            self.assertNotIn("mock-xyz", dumped)
            self.assertNotIn("hidden", dumped)
            self.assertNotIn("secret999", dumped)
            self.assertNotIn(str(root), dumped)
            self.assertEqual({x["app"] for x in items}, {"Clash Verge Rev", "FlClash"})
            self.assertEqual({x["domain"] for x in items}, {"sub.example.org", "fl.example.org", "sql.example.org"})
            sql_item = next(x for x in items if x["domain"] == "sql.example.org")
            self.assertEqual(sql_item["name"], "SqlSub.net")
            self.assertTrue(sql_item["hasUrl"])
            self.assertEqual(sql_item["usage"]["total"], 1000)

            # End-to-end Service scanClients + importClient (offline + saveUrl)
            events = []
            with patch.object(b, "load", return_value={}), patch.object(b, "save"), \
                 patch.object(b, "autostart_get", return_value=False), \
                 patch.object(migrate, "scan_clients", return_value=(items, secret_map)):
                svc = service.Service(events.append)
                await svc.action({"cmd": "scanClients"})
                scan_evt = [e for e in events if e.get("event") == "clientScan"][-1]
                self.assertEqual(len(scan_evt["items"]), 3)
                cid = items[0]["id"]
                await svc.action({"cmd": "importClient", "id": cid, "saveUrl": True})
                self.assertEqual(len(svc.data["nodes"]), 1)
                self.assertEqual(len(svc.data["sources"]), 1)
                self.assertTrue(svc.data["sources"][0]["url"].startswith("https://"))
