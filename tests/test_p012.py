import asyncio
import json
import unittest
from unittest import mock

import nodes
import service
import updater


class TestP012Features(unittest.TestCase):
    def test_ai_policy_candidates_and_keepalive(self):
        import filters, health, bridge
        pool = [dict(name=name, type="http", server="192.0.2.1", port=8080)
                for name in ("HKG JP", "澳門 US", "US 剩余流量", "SG", "JP", "US", "unknown")]
        pool[3]["disabled"] = True
        delays = dict(enumerate((1, 2, 3, 4, 30, 55, 5)))
        stats = health.NodeStats()
        stats.record(4, -1)
        self.assertEqual(filters.normalize_action("region:ai"), "REGION:AI")
        self.assertEqual(filters.resolve_region("AI", pool, delays), 4)
        self.assertEqual(filters.resolve_region("AI", pool, delays, stats), 5)
        self.assertIn("US", filters.describe_action("REGION:AI", pool, delays=delays, stats=stats))
        self.assertEqual(filters.resolve_exit("REGION:AI", {}, pool[:4], strict=False), "REJECT")
        for strict, expected in ((False, "N5"), (True, "AI:N5")):
            cfg = bridge.config(pool, 5, 7890, "PROXY", "REGION:AI ai.test", delays=delays,
                                stats=stats, strict_exits=strict, dynamic_group=health.GROUP)
            health.enable(cfg, 5, "https://example.org", explicit_group=True)
            self.assertEqual(cfg["rules"], ["DOMAIN-SUFFIX,ai.test," + expected, "MATCH,HarborWing"])
            self.assertEqual((cfg["keep-alive-idle"], cfg["keep-alive-interval"]), (15, 15))
            if strict:
                self.assertEqual(cfg["ai-eligible"], [False]*4 + [True, True, False])

    def test_ai_loopback_with_live_selector(self):
        import bridge, cores, health

        async def exercise(engine):
            seen = []
            async def proxy(reader, writer):
                try:
                    header = await reader.readuntil(b"\r\n\r\n")
                    if header.startswith(b"CONNECT "):
                        writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                        await writer.drain()
                        await reader.readuntil(b"\r\n\r\n")
                    seen.append(writer.get_extra_info("sockname")[1])
                    writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                    await writer.drain()
                finally:
                    writer.close()

            async with await asyncio.start_server(proxy, "127.0.0.1", 0) as jp, \
                       await asyncio.start_server(proxy, "127.0.0.1", 0) as hk:
                pool = [dict(name=name, type="http", server="127.0.0.1", port=s.sockets[0].getsockname()[1])
                        for name, s in (("JP", jp), ("HKG", hk))]
                with mock.patch("service.b.load", return_value={}):
                    svc = service.Service(lambda _: None)
                svc.data.update(engine=engine, nodes=pool, selected=0, automatic=True, port=bridge.freeport(),
                                default="PROXY", lines="REGION:AI ai.test")
                cfg, _, _ = svc.config("local", svc.data)
                if engine == "rust":
                    cfg["fallback"] = True
                core = cores.create(engine)
                try:
                    await core.start(cfg)
                    await asyncio.to_thread(health.select, core, 1)
                    for host in ("ai.test", "ordinary.test"):
                        reader, writer = await asyncio.open_connection("127.0.0.1", cfg["mixed-port"])
                        try:
                            writer.write(f"GET http://{host}/ HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode())
                            await writer.drain()
                            self.assertIn(b"200", await asyncio.wait_for(reader.readline(), 5))
                        finally:
                            writer.close()
                            await writer.wait_closed()
                    self.assertEqual(seen, [n["port"] for n in pool])
                finally:
                    await core.stop()

        engines = ["rust"] if cores.rust_binary() else []
        try:
            bridge.binary()
            engines.append("mihomo")
        except RuntimeError:
            pass
        if not engines:
            self.skipTest("no local engine")
        for engine in engines:
            with self.subTest(engine=engine):
                asyncio.run(exercise(engine))

    def test_ai_clinic_respects_effective_exit_and_repair(self):
        import clinic
        with mock.patch("service.b.load", return_value={}), mock.patch("service.b.save"):
            svc = service.Service(lambda _: None)
            svc.data.update(default="PROXY", lines="", selected=0,
                            nodes=[dict(name=n, type="http", server="192.0.2.1", port=8080)
                                   for n in ("HK 01", "Tokyo")])
            svc.mode = "local"
            svc.core = mock.Mock()
            for host in ("chatgpt.com", "gemini.google.com", "daily-cloudcode-pa.googleapis.com", "claude.ai"):
                report = asyncio.run(clinic.diagnose_url(svc, host))
                self.assertEqual(report["verdict"]["code"], "ai_region_hk")
                self.assertEqual(report["verdict"]["actions"][0]["kind"], "ai_smart")
            target = clinic.parse_target("chatgpt.com")
            for action in ("DIRECT", "BLOCK", "N1", "REGION:AI"):
                self.assertIsNone(clinic._ai_verdict(svc, target, dict(action=action)))
            self.assertIsNone(clinic._ai_verdict(svc, clinic.parse_target("notchatgpt.com"), dict(action="PROXY")))
            svc.core = None
            next(c for c in svc.data["channels"] if c["id"] == "gemini").update(enabled=True, exit="N0")
            asyncio.run(svc.action(dict(cmd="channel", action="aiSmart", id="ai")))
            for host in ("chatgpt.com", "gemini.google.com"):
                self.assertEqual(clinic._classify_route(svc, clinic.parse_target(host))["action"], "REGION:AI")

    def test_userinfo_header_parsing(self):
        info = nodes.parse_userinfo("upload=1048576; download=2097152; total=10737418240; expire=1893456000")
        self.assertEqual(info["upload"], 1048576)
        self.assertEqual(info["download"], 2097152)
        self.assertEqual(info["total"], 10737418240)
        self.assertEqual(info["expire"], 1893456000)
        self.assertIsNone(nodes.parse_userinfo("invalid"))
        self.assertIsNone(nodes.parse_userinfo(""))

    def test_userinfo_fallback_from_names(self):
        info = nodes.infer_userinfo_from_names([
            {"name": "剩余流量：88.5 GB"},
            {"name": "套餐到期：2027-06-30"},
        ])
        self.assertEqual(info["remainText"], "88.5 GB")
        self.assertEqual(info["expireText"], "2027-06-30")
        self.assertIsNone(nodes.infer_userinfo_from_names([{"name": "香港 01"}]))

    def test_updater_atom_and_semver(self):
        self.assertGreater(updater.parse_version("v0.6.3"), updater.parse_version("v0.6.3-beta.2"))
        self.assertGreater(updater.parse_version("v0.6.3-beta.2"), updater.parse_version("v0.6.3-beta.1"))
        self.assertGreater(updater.parse_version("v0.6.3-beta.1"), updater.parse_version("v0.6.2"))
        xml = """<?xml version="1.0" encoding="UTF-8"?>
        <feed xmlns="http://www.w3.org/2005/Atom">
          <entry>
            <id>tag:github.com,2008:Repository/1/v0.6.3-beta.2</id>
            <link rel="alternate" href="https://github.com/vsvnakers/HarborWing/releases/tag/v0.6.3-beta.2"/>
            <title>HarborWing v0.6.3-beta.2</title>
            <updated>2026-12-30T10:00:00Z</updated>
          </entry>
          <entry>
            <id>tag:github.com,2008:Repository/1/v0.6.2</id>
            <link rel="alternate" href="https://github.com/vsvnakers/HarborWing/releases/tag/v0.6.2"/>
            <title>HarborWing v0.6.2</title>
            <updated>2026-12-29T05:00:00Z</updated>
          </entry>
        </feed>"""
        items = updater.parse_releases_atom(xml)
        summary = updater.summarize_updates(items, cur="0.6.2")
        self.assertEqual(summary["latestStable"], "v0.6.2")
        self.assertEqual(summary["latestBeta"], "v0.6.3-beta.2")
        self.assertFalse(summary["hasStableUpdate"])
        self.assertTrue(summary["hasBetaUpdate"])

        summary_old = updater.summarize_updates(items, cur="0.6.1")
        self.assertTrue(summary_old["hasStableUpdate"])
        with self.assertRaises(ValueError):
            updater.open_release_url("https://evil.example.com/phish")

    def test_service_pin_backup_and_resume(self):
        events = []
        with mock.patch("service.b.load", return_value={}), \
             mock.patch("service.b.save"), \
             mock.patch("service.b.autostart_get", return_value=False):
            svc = service.Service(events.append)
            svc.data["nodes"] = [
                {"name": "HK 01", "type": "http", "server": "198.51.100.1", "port": 8080},
                {"name": "JP 02", "type": "http", "server": "198.51.100.2", "port": 8080},
            ]
            svc._issues = [None, None]
            svc._checked_nodes = list(svc.data["nodes"])
            # Pin node 1
            asyncio.run(svc.execute({"cmd": "pin", "i": 1}))
            st = [e for e in events if e.get("event") == "state"][-1]
            self.assertFalse(st["nodes"][0]["pinned"])
            self.assertTrue(st["nodes"][1]["pinned"])
            self.assertNotIn("pinned", svc.data["nodes"][1])

            # Export backup
            asyncio.run(svc.execute({"cmd": "exportBackup", "includeNodes": True}))
            bk = [e for e in events if e.get("event") == "backupData"][-1]
            parsed = json.loads(bk["content"])
            self.assertEqual(parsed["format"], "harborwing-backup-v1")
            self.assertEqual(len(parsed["nodes"]), 2)
            self.assertEqual(len(parsed["pins"]), 1)

            # Mutate then restore backup
            svc.data["nodes"] = []
            svc.data["pins"] = []
            svc.data["bypass"] = []
            asyncio.run(svc.execute({"cmd": "importBackup", "content": bk["content"]}))
            self.assertEqual(len(svc.data["nodes"]), 2)
            self.assertEqual(len(svc.data["pins"]), 1)
            self.assertTrue(len(svc.data["bypass"]) > 0)

            # Reject bad backup
            events.clear()
            asyncio.run(svc.execute({"cmd": "importBackup", "content": '{"format":"wrong"}'}))
            errs = [e for e in events if e.get("event") == "notice" and e.get("kind") == "error"]
            self.assertTrue(errs)

            # Resume debounce safe when idle
            asyncio.run(svc.execute({"cmd": "resume"}))

    def test_large_clash_yaml_and_vless_compat(self):
        import base64, cores
        pbk = base64.urlsafe_b64encode(b"\x11" * 32).decode().rstrip("=")
        # >1 MiB rules block + anchors in proxy-groups + int short-id + uTLS fingerprint + xtls-rprx-vision-udp443
        big_rules = "\n".join(f"  - DOMAIN-SUFFIX,r{i}.example.org,DIRECT" for i in range(32000))
        yaml_doc = (
            "proxies:\n"
            f"  - name: L1-US-01\n"
            f"    type: vless\n"
            f"    server: 198.51.100.10\n"
            f"    port: 443\n"
            f"    uuid: 11111111-2222-3333-4444-555555555555\n"
            f"    tls: true\n"
            f"    flow: xtls-rprx-vision-udp443\n"
            f"    fingerprint: chrome\n"
            f"    packet-encoding: xudp\n"
            f"    reality-opts:\n"
            f"      public-key: {pbk}\n"
            f"      short-id: 12345678\n"
            f"      spider-x: /\n"
            "proxy-groups:\n"
            "  - &grp\n"
            "    name: AUTO\n"
            "    type: select\n"
            "    proxies: [L1-US-01]\n"
            "  - *grp\n"
            "rules:\n" + big_rules + "\n"
        )
        self.assertGreater(len(yaml_doc.encode()), 1024 * 1024)
        parsed, _ = nodes.parse_report(yaml_doc)
        self.assertEqual(len(parsed), 1)
        self.assertEqual(parsed[0]["client-fingerprint"], "chrome")
        self.assertNotIn("fingerprint", parsed[0])
        self.assertEqual(parsed[0]["reality-opts"]["short-id"], "12345678")
        self.assertEqual(cores.node_issue(parsed[0]), "")

        # HTML error page gives explicit reason
        with self.assertRaisesRegex(ValueError, "网页内容"):
            nodes.parse_report("<!DOCTYPE html><html><body>Cloudflare</body></html>")

        # skip-cert-verify gives explicit reason by default, succeeds when explicitly opted in
        trojan_insecure = "proxies:\n  - {name: A, type: trojan, server: example.org, port: 443, password: x, skip-cert-verify: true}\n"
        with self.assertRaisesRegex(ValueError, "证书跳过校验"):
            nodes.parse_report(trojan_insecure)
        ok_insec, _ = nodes.parse_report(trojan_insecure, allow_insecure=True)
        self.assertEqual(len(ok_insec), 1)
        self.assertTrue(ok_insec[0]["skip-cert-verify"])
        self.assertTrue(cores.node_issue(ok_insec[0]))  # Rust still strictly rejects skip-cert-verify

    def test_universal_protocol_and_url_compat(self):
        import base64, gzip
        # Clash deep-link URL extraction
        self.assertEqual(
            nodes.extract_subscribe_url("clash://install-config?url=https%3A%2F%2Fsub.example.org%2Fapi%3Ftoken%3Dabc"),
            "https://sub.example.org/api?token=abc",
        )
        # Gzip decoding
        gz = gzip.compress("proxies:\n  - {name: GZ, type: http, server: 198.51.100.1, port: 8080}\n".encode("utf-8"))
        self.assertIn("GZ", nodes._decode_response_bytes(gz, "gzip"))
        # VMess with empty aid + string port, TUIC, AnyTLS, Hysteria v1, VLESS xhttp + duplicate param
        vm = base64.urlsafe_b64encode(json.dumps({
            "v": "2", "ps": "VM-EmptyAid", "add": "198.51.100.2", "port": "443",
            "id": "11111111-2222-3333-4444-555555555555", "aid": "", "net": "ws", "tls": "tls", "alpn": "h2,http/1.1"
        }).encode()).decode()
        lines = "\n".join([
            f"VMESS://{vm}",
            "TUIC://11111111-2222-3333-4444-555555555555:pw@198.51.100.3:443?congestion_control=bbr&alpn=h3&sni=t.example.org#TUIC-1",
            "anytls://secretpw@198.51.100.4:443?sni=a.example.org&fp=chrome#AnyTLS-1",
            "hysteria://198.51.100.5:443?auth=hy1pw&upmbps=50&downmbps=100&peer=h.example.org#HY1-1",
            "vless://11111111-2222-3333-4444-555555555555@198.51.100.6:443?security=tls&type=xhttp&mode=auto&path=%2Fx&sni=x.example.org&sni=x.example.org#VLESS-XHTTP",
        ])
        parsed, counts = nodes.parse_report(lines)
        self.assertEqual([p["type"] for p in parsed], ["vmess", "tuic", "anytls", "hysteria", "vless"])
        self.assertEqual(parsed[0]["alterId"], 0)
        self.assertEqual(parsed[0]["alpn"], ["h2", "http/1.1"])
        self.assertEqual(parsed[4]["network"], "xhttp")
        self.assertEqual(parsed[4]["xhttp-opts"]["path"], "/x")
        # proxy-providers only gives clear guidance
        with self.assertRaisesRegex(ValueError, "proxy-providers"):
            nodes.parse_report("proxy-providers:\n  p1:\n    type: http\n    url: https://example.org/p.yaml\n")
        # Info-banner node skipped on initial default selection
        events = []
        with mock.patch("service.b.load", return_value={}), \
             mock.patch("service.b.save"), \
             mock.patch("service.b.autostart_get", return_value=False):
            svc = service.Service(events.append)
            txt = (
                "proxies:\n"
                "  - {name: '剩余流量：100 GB', type: http, server: 198.51.100.1, port: 80}\n"
                "  - {name: '香港 01', type: http, server: 198.51.100.2, port: 80}\n"
            )
            asyncio.run(svc.execute({"cmd": "import", "text": txt}))
            self.assertEqual(svc.data["selected"], 1)

    def test_rust_switch_skips_unused_incompatible_nodes(self):
        import cores
        events = []
        with mock.patch("service.b.load", return_value={}), \
             mock.patch("service.b.save"), \
             mock.patch("service.b.autostart_get", return_value=False):
            svc = service.Service(events.append)
            svc.data["engine"] = "mihomo"
            svc.data["default"] = "PROXY"
            svc.data["nodes"] = [
                {"name": "Incompat-XHTTP", "type": "vless", "server": "198.51.100.1", "port": 443,
                 "uuid": "11111111-2222-3333-4444-555555555555", "tls": True, "network": "xhttp", "xhttp-opts": {"path": "/x"}},
                {"name": "Compat-HTTP", "type": "http", "server": "198.51.100.2", "port": 8080},
                {"name": "Compat-HTTP-2", "type": "http", "server": "198.51.100.3", "port": 8080},
            ]
            svc.data["selected"] = 0
            svc.data["automatic"] = True
            svc.data["lines"] = ""
            # Switch engine to rust (not running -> validates config & auto-selects first compatible node)
            asyncio.run(svc.execute({"cmd": "engine", "engine": "rust"}))
            self.assertEqual(svc.data["engine"], "rust")
            self.assertEqual(svc.data["selected"], 1)
            cfg, _, _ = svc.config("local", svc.data)
            self.assertEqual(cfg["proxies"][0]["type"], "disabled")
            self.assertEqual(cfg["proxies"][1]["type"], "http")
            self.assertNotIn("N0", cfg["proxy-groups"][0]["proxies"])
            cores.validate_nodes(cfg["proxies"])
            # Selecting incompatible node while on Rust produces clean error
            events.clear()
            asyncio.run(svc.execute({"cmd": "select", "i": 0}))
            self.assertEqual(svc.data["selected"], 1)
            self.assertTrue(any(e.get("event") == "notice" and e.get("kind") == "error" for e in events))
            # All 3 original nodes remain intact when switching back to Mihomo
            asyncio.run(svc.execute({"cmd": "engine", "engine": "mihomo"}))
            self.assertEqual(len(svc.data["nodes"]), 3)
            self.assertEqual(svc.data["nodes"][0]["network"], "xhttp")

    def test_rust_vmess_legacy_alterid_live_interop(self):
        import socket, struct, uuid, bridge, cores
        if not cores.rust_binary():
            self.skipTest("Rust core binary not built")
        try:
            bridge.binary()
        except Exception:
            self.skipTest("Mihomo binary not available")

        async def run():
            async def tcp_handler(r, w):
                try:
                    while data := await r.read(16384):
                        w.write(data)
                        await w.drain()
                finally:
                    w.close()
            echo_srv = await asyncio.start_server(tcp_handler, "127.0.0.1", 0)
            echo_port = echo_srv.sockets[0].getsockname()[1]

            class UdpEcho(asyncio.DatagramProtocol):
                def connection_made(self, tr): self.tr = tr
                def datagram_received(self, data, addr): self.tr.sendto(data, addr)
            udp_tr, _ = await asyncio.get_running_loop().create_datagram_endpoint(UdpEcho, local_addr=("127.0.0.1", 0))
            udp_port = udp_tr.get_extra_info("sockname")[1]

            in_port = bridge.freeport()
            uid = str(uuid.uuid4())
            srv = bridge.Core()
            scfg = bridge.config([], 0, 0, "DIRECT", "")
            scfg["listeners"] = [{
                "name": "vm-legacy", "type": "vmess", "port": in_port, "listen": "127.0.0.1", "udp": True,
                "users": [{"username": "local", "uuid": uid, "alterId": 1}],
            }]
            await srv.start(scfg)
            try:
                node = {
                    "name": "VM-Legacy", "type": "vmess", "server": "127.0.0.1", "port": in_port,
                    "uuid": uid, "alterId": 1, "cipher": "aes-128-gcm", "udp": True,
                }
                self.assertEqual(cores.node_issue(node), "")
                rust = cores.create("rust")
                listen = bridge.freeport()
                await rust.start(bridge.config([node], 0, listen, "PROXY", ""))
                try:
                    r, w = await asyncio.open_connection("127.0.0.1", listen)
                    w.write(f"CONNECT 127.0.0.1:{echo_port} HTTP/1.1\r\nHost: 127.0.0.1:{echo_port}\r\n\r\n".encode())
                    await w.drain()
                    self.assertIn(b"200", await r.readuntil(b"\r\n\r\n"))
                    payload = bytes(i % 251 for i in range(32768))
                    w.write(payload)
                    await w.drain()
                    self.assertEqual(await asyncio.wait_for(r.readexactly(len(payload)), 8), payload)
                    w.close()

                    sr, sw = await asyncio.open_connection("127.0.0.1", listen)
                    sw.write(b"\x05\x01\x00")
                    await sw.drain()
                    self.assertEqual(await sr.readexactly(2), b"\x05\x00")
                    sw.write(b"\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00")
                    await sw.drain()
                    rep = await sr.readexactly(10)
                    self.assertEqual(rep[1], 0)
                    relay_port = struct.unpack("!H", rep[8:10])[0]
                    us = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                    us.settimeout(5)
                    pkt = b"\x00\x00\x00\x01" + socket.inet_aton("127.0.0.1") + struct.pack("!H", udp_port) + b"legacy-vmess-udp"
                    us.sendto(pkt, ("127.0.0.1", relay_port))
                    ans, _ = await asyncio.to_thread(us.recvfrom, 4096)
                    self.assertEqual(ans[10:], b"legacy-vmess-udp")
                    us.close(); sw.close()
                finally:
                    await rust.stop()
            finally:
                await srv.stop()
                echo_srv.close(); udp_tr.close()

        asyncio.run(run())

    def test_channel_traffic_tracker_and_describe(self):
        import filters
        import processes

        chs = list(filters.DEFAULT_CHANNELS) + [
            {"id": "yt", "name": "YouTube", "preset": "", "domains": "youtube.com\ngooglevideo.com", "exit": "REGION:US", "enabled": True}
        ]
        matchers = filters.compile_channel_matchers(chs)
        self.assertEqual(filters.match_channel_ids("generativelanguage.googleapis.com", matchers), ("gemini", "ai", "google"))
        self.assertEqual(filters.match_channel_ids("daily-cloudcode-pa.googleapis.com", matchers), ("gemini", "ai", "google"))
        self.assertEqual(filters.match_channel_ids("alkalimakersuite-pa.clients6.google.com", matchers), ("gemini", "ai", "google"))
        self.assertEqual(filters.match_channel_ids("robinfrontend-pa.googleapis.com", matchers), ("gemini", "ai", "google"))
        self.assertEqual(filters.match_channel_ids("api.openai.com", matchers), ("chatgpt", "ai"))
        self.assertEqual(filters.match_channel_ids("claude.ai", matchers), ("claude", "ai"))
        self.assertEqual(filters.match_channel_ids("rr1---sn.googlevideo.com", matchers), ("youtube", "yt"))
        self.assertEqual(filters.match_channel_ids("example.org", matchers), ())

        tracker = processes.ChannelTracker()
        names = {"N0": "HK-01", "N1": "US-01"}

        # Tick 1: active Gemini + ChatGPT connections
        s1, cc1 = tracker.update(
            conns=[
                {"id": "1", "metadata": {"host": "gemini.google.com"}, "chains": ["N1"], "upload": 100, "download": 400},
                {"id": "2", "metadata": {"host": "chatgpt.com"}, "chains": ["N0"], "upload": 50, "download": 200},
            ],
            closed=[],
            channels=chs,
            names=names,
            now=100.0,
        )
        self.assertEqual(cc1["1"], ["gemini", "ai", "google"])
        self.assertEqual(cc1["2"], ["chatgpt", "ai"])
        self.assertEqual(s1["gemini"]["down"], 400)
        self.assertEqual(s1["gemini"]["count"], 1)
        self.assertEqual(s1["gemini"]["exits"], ["US-01"])
        self.assertEqual(s1["ai"]["down"], 600)
        self.assertEqual(s1["ai"]["count"], 2)

        # Tick 2 (1s later): conn 1 closes with extra 600B down in closed drain; conn 2 continues (+300B); short conn 3 opens & closes in closed drain
        s2, _ = tracker.update(
            conns=[
                {"id": "2", "metadata": {"host": "chatgpt.com"}, "chains": ["N0"], "upload": 150, "download": 500},
            ],
            closed=[
                {"id": "1", "host": "gemini.google.com", "chains": ["N1"], "upload": 150, "download": 1000},
                {"id": "3", "host": "claude.ai", "chains": ["N1"], "upload": 80, "download": 320},
            ],
            channels=chs,
            names=names,
            now=101.0,
        )
        self.assertEqual(s2["gemini"]["down"], 1000)
        self.assertEqual(s2["gemini"]["downRate"], 600.0)
        self.assertEqual(s2["gemini"]["count"], 0)
        self.assertEqual(s2["chatgpt"]["down"], 500)
        self.assertEqual(s2["chatgpt"]["downRate"], 300.0)
        self.assertEqual(s2["claude"]["down"], 320)
        self.assertEqual(s2["claude"]["downRate"], 320.0)
        self.assertEqual(s2["ai"]["down"], 1820)
        self.assertEqual(s2["ai"]["downRate"], 1220.0)

        # Describe integration check
        class FakeCore:
            def call(self, op):
                return {
                    "uploadTotal": 250,
                    "downloadTotal": 900,
                    "connections": [
                        {"id": "10", "metadata": {"host": "api.anthropic.com", "destinationPort": 443, "network": "tcp", "process": "app.exe"},
                         "chains": ["N1"], "rule": "DOMAIN-SUFFIX", "upload": 250, "download": 900}
                    ],
                    "closed": [],
                }
        snap = processes.describe(FakeCore(), 7890, names, channels=chs, tracker=processes.ChannelTracker())
        self.assertIn("channels", snap)
        self.assertEqual(snap["channels"]["claude"]["down"], 900)
        self.assertEqual(snap["rows"][0]["channels"], ["claude", "ai"])

    def test_tun_ipv6_leak_prevention_and_autostart_launcher(self):
        import os
        import tempfile
        from pathlib import Path
        import bridge

        cfg_std = bridge.config([], 0, 7890, "DIRECT", "", tun=False)
        self.assertFalse(cfg_std["ipv6"])

        cfg_tun = bridge.config([], 0, 7890, "DIRECT", "", tun=True)
        self.assertTrue(cfg_tun["ipv6"])
        self.assertFalse(cfg_tun["dns"]["ipv6"])
        self.assertIn("any:53", cfg_tun["tun"]["dns-hijack"])

        with tempfile.TemporaryDirectory() as tmp:
            fake_exe = Path(tmp) / "HarborWing-Desktop.exe"
            fake_exe.write_bytes(b"MZ")
            with mock.patch.dict(os.environ, {"HARBORWING_LAUNCHER": str(fake_exe)}):
                self.assertEqual(bridge._autostart_cmd(), f'"{fake_exe.resolve()}"')

        bridge.raise_fd_limit()

    def test_game_bypass_preset_and_priority(self):
        import bridge
        import inherit

        self.assertIn("*wegame.com", inherit.GAME_CN_BYPASS)
        self.assertIn("*riotgames.com", inherit.GAME_CN_BYPASS)
        self.assertIn("*anticheatexpert.com", inherit.GAME_CN_BYPASS)
        self.assertIn("*playvalorant.com", inherit.GAME_CN_BYPASS)
        cfg = bridge.config(
            [{"name": "US", "type": "http", "server": "198.51.100.1", "port": 8080}],
            0, 7890, "PROXY", "BLOCK ads.example.org", bypass=inherit.GAME_CN_BYPASS,
        )
        self.assertIn("DOMAIN-SUFFIX,wegame.com,DIRECT", cfg["rules"])
        self.assertIn("DOMAIN-SUFFIX,riotgames.com,DIRECT", cfg["rules"])
        self.assertIn("DOMAIN-SUFFIX,anticheatexpert.com,DIRECT", cfg["rules"])
        self.assertLess(cfg["rules"].index("DOMAIN-SUFFIX,ads.example.org,REJECT"),
                        cfg["rules"].index("DOMAIN-SUFFIX,wegame.com,DIRECT"))

    def test_stale_backup_auto_recovers_without_blocking_start(self):
        import tempfile
        from pathlib import Path
        import bridge

        with tempfile.TemporaryDirectory() as tmp:
            bak = Path(tmp) / "backup.json"
            bak.write_text("{corrupt", encoding="utf8")
            events = []
            with mock.patch.object(bridge, "HOME", Path(tmp)), \
                 mock.patch.object(bridge, "STATE", Path(tmp) / "profile.bin"), \
                 mock.patch.object(bridge, "BACKUP", bak), \
                 mock.patch.object(service.inherit, "read_system", return_value=("", "", False, False)) as system, \
                 mock.patch.object(bridge, "autostart_get", return_value=False):
                svc = service.Service(events.append)
                # Leave the backup untouched while another local proxy is listening.
                system.return_value = ("127.0.0.1:7890", "", False, False)
                with mock.patch.object(service.inherit, "_port_in_use", return_value=True), \
                     mock.patch.object(bridge, "restore") as restore:
                    svc._auto_recover_stale_backup()
                    restore.assert_not_called()
                    self.assertTrue(bak.exists())
                system.return_value = ("", "", False, False)
                # 1. Corrupt backup is cleaned up automatically
                svc._auto_recover_stale_backup()
                self.assertFalse(bak.exists())

                # 2. Valid leftover backup calls restore() and clears cleanly
                bak.write_text('[{"ProxyEnable":[0,4]},{"ProxyEnable":[1,4]}]', encoding="utf8")
                with mock.patch.object(bridge, "restore", side_effect=lambda: bak.unlink()) as m_rest:
                    svc._auto_recover_stale_backup()
                    m_rest.assert_called_once()
                    self.assertFalse(bak.exists())

                # 3. Conflict RuntimeError is logged cleanly without raising
                bak.write_text('[{"ProxyEnable":[0,4]},{"ProxyEnable":[1,4]}]', encoding="utf8")
                def conflict():
                    bak.unlink()
                    raise RuntimeError("系统代理已被其他程序修改")
                with mock.patch.object(bridge, "restore", side_effect=conflict):
                    svc._auto_recover_stale_backup()
                    self.assertFalse(bak.exists())
                    self.assertTrue(any(e.get("event") == "notice" and e.get("kind") == "error" for e in events))

    def test_detect_rule_preset_tracks_active_preset(self):
        import diagnose
        for key, tpl in diagnose.RULE_PRESETS.items():
            self.assertEqual(diagnose.detect_rule_preset(tpl["lines"], tpl["default"], has_nodes=True), key)
        self.assertEqual(diagnose.detect_rule_preset("DIRECT example.com", "PROXY", has_nodes=True), "")
        self.assertEqual(
            diagnose.detect_rule_preset(diagnose.RULE_PRESETS["cn_smart"]["lines"], "DIRECT", has_nodes=False),
            "cn_smart",
        )
        events = []
        with mock.patch("service.b.load", return_value={}), \
             mock.patch("service.b.save"), \
             mock.patch("service.b.autostart_get", return_value=False):
            svc = service.Service(events.append)
            svc.data["nodes"] = [{"name": "N", "type": "http", "server": "198.51.100.1", "port": 80}]
            asyncio.run(svc.execute({"cmd": "rulePreset", "preset": "ai_light"}))
            states = [e for e in events if e.get("event") == "state"]
            self.assertTrue(states)
            self.assertEqual(states[-1]["activePreset"], "ai_light")

    def test_subscription_formats_system_proxy_fetch_and_rust_hints(self):
        import base64, json, cores, diagnose
        # 1. URL extraction: sub:// base64 + wrapped text
        raw_url = "https://sub.example.org/api/v1?token=abc"
        sub_link = "sub://" + base64.urlsafe_b64encode(raw_url.encode()).decode().rstrip("=")
        self.assertEqual(nodes.extract_subscribe_url(sub_link), raw_url)
        self.assertEqual(nodes.extract_subscribe_url(f"订阅地址：{raw_url}（点击导入）"), raw_url)

        # 2. SIP008 JSON + sing-box JSON parsing
        sip008 = json.dumps({"servers": [
            {"remarks": "JP-SS", "server": "198.51.100.1", "server_port": 8388,
             "method": "aes-256-gcm", "password": "pw1"}
        ]})
        parsed_sip, _ = nodes.parse_report(sip008)
        self.assertEqual(len(parsed_sip), 1)
        self.assertEqual(parsed_sip[0]["type"], "ss")
        self.assertEqual(cores.node_issue(parsed_sip[0]), "")

        sb = json.dumps({"outbounds": [
            {"type": "direct", "tag": "direct"},
            {"type": "trojan", "tag": "SG-Trojan", "server": "198.51.100.2", "server_port": 443,
             "password": "pw2", "tls": {"enabled": True, "server_name": "s.example.org", "utls": {"fingerprint": "chrome"}},
             "transport": {"type": "ws", "path": "ws", "headers": {"Host": "s.example.org"}}}
        ]})
        parsed_sb, _ = nodes.parse_report(sb)
        self.assertEqual(len(parsed_sb), 1)
        self.assertEqual(parsed_sb[0]["ws-opts"]["path"], "/ws")
        self.assertEqual(parsed_sb[0]["client-fingerprint"], "chrome")
        self.assertEqual(cores.node_issue(parsed_sb[0]), "")

        # 3. Harmless Clash Meta hints accepted on SS / Trojan / Hysteria2 in Rust core
        for nd in (
            {"name": "SS", "type": "ss", "server": "198.51.100.1", "port": 443, "cipher": "aes-256-gcm", "password": "p", "tfo": True},
            {"name": "TJ", "type": "trojan", "server": "198.51.100.2", "port": 443, "password": "p", "client-fingerprint": "chrome", "tfo": False},
            {"name": "HY", "type": "hysteria2", "server": "198.51.100.3", "port": 443, "password": "p", "fast-open": True},
        ):
            self.assertEqual(cores.node_issue(nd), "", f"Unexpected issue for {nd['name']}")

        # 4. System-proxy-on subscription import falls back cleanly to active proxy & initializes cn_smart
        events = []
        calls = []
        def fake_fetch(addr, px):
            calls.append(px)
            if not px:
                raise OSError("direct blocked")
            return "http://user:pw@198.51.100.9:8080#Node-1"
        with mock.patch("service.b.load", return_value={}), \
             mock.patch("service.b.save"), \
             mock.patch("service.b.autostart_get", return_value=False), \
             mock.patch.object(service.nodes, "fetch", side_effect=fake_fetch):
            svc = service.Service(events.append)
            svc.system = True
            svc.mode = "system"
            svc.core = object()
            svc.port = 17890
            with mock.patch.object(svc, "commit", new=mock.AsyncMock()) as m_commit:
                asyncio.run(svc.merge(svc.data, {"cmd": "import", "url": raw_url, "remember": True}))
                m_commit.assert_awaited_once()
            self.assertEqual(calls, [{}, {"https": "http://127.0.0.1:17890"}])
            self.assertEqual(diagnose.detect_rule_preset(svc.data["lines"], svc.data["default"], True), "cn_smart")

    def test_expanded_strategy_groups_priority_and_migration(self):
        import filters
        ids = [c["id"] for c in filters.DEFAULT_CHANNELS]
        for expected in ("chatgpt", "gemini", "claude", "copilot", "youtube", "netflix",
                         "tiktok", "telegram", "twitter", "whatsapp", "bilibili", "douyin",
                         "steam", "github", "microsoft", "apple", "google", "download"):
            self.assertIn(expected, ids)
        # Specific channels precede broad parent platforms
        self.assertLess(ids.index("gemini"), ids.index("google"))
        self.assertLess(ids.index("youtube"), ids.index("google"))
        self.assertLess(ids.index("copilot"), ids.index("microsoft"))

        # Legacy 4-channel saved profile automatically gains all new presets without losing settings
        legacy = [
            {"id": "gemini", "name": "Gemini", "preset": "gemini", "domains": "", "exit": "N0", "enabled": True},
            {"id": "custom-1", "name": "MySite", "preset": "", "domains": "mysite.example", "exit": "DIRECT", "enabled": True},
        ]
        events = []
        with mock.patch("service.b.load", return_value={"channels": legacy}), \
             mock.patch("service.b.save"), \
             mock.patch("service.b.autostart_get", return_value=False):
            svc = service.Service(events.append)
            merged_ids = [c["id"] for c in svc.data["channels"]]
            self.assertIn("custom-1", merged_ids)
            self.assertIn("netflix", merged_ids)
            self.assertIn("bilibili", merged_ids)
            self.assertIn("steam", merged_ids)
            gem = next(c for c in svc.data["channels"] if c["id"] == "gemini")
            self.assertTrue(gem["enabled"])
            self.assertEqual(gem["exit"], "N0")

    def test_clinic_verdicts_and_incident_formatting(self):
        import clinic

        parsed = clinic.parse_target("example.org/path")
        self.assertEqual((parsed["scheme"], parsed["host"], parsed["port"]), ("https", "example.org", 443))
        with self.assertRaises(ValueError):
            clinic.parse_target("http://127.0.0.1:8080")

        events = []
        with mock.patch("service.b.load", return_value={}), \
             mock.patch("service.b.save"), \
             mock.patch("service.b.autostart_get", return_value=False):
            svc = service.Service(events.append)
            svc.data["nodes"] = [
                {"name": "香港 01", "type": "http", "server": "198.51.100.1", "port": 8080},
                {"name": "日本 02", "type": "http", "server": "198.51.100.2", "port": 8080},
            ]
            svc.data["selected"] = 0
            svc.core = mock.MagicMock()
            svc.core.delay = mock.AsyncMock(return_value=142)
            svc.port = 17890
            svc.mode = "system"

            ok_net = {"id": "local_net", "ok": True, "status": "ok", "ms": 18, "title": "", "detail": ""}
            bad_net = {"id": "local_net", "ok": False, "status": "error", "ms": 0, "title": "", "detail": ""}
            ok_dns = {"id": "dns", "ok": True, "status": "ok", "ms": 10, "ips": ["93.184.216.34"], "poisoned": False, "title": "", "detail": ""}
            ok_dir = {"id": "direct", "ok": True, "status": "ok", "ms": 35, "title": "", "detail": "ok"}
            bad_dir = {"id": "direct", "ok": False, "status": "reset", "ms": 40, "title": "", "detail": "连接被重置"}
            ok_px = {"id": "proxy", "ok": True, "status": "ok", "ms": 120, "title": "", "detail": "ok"}
            bad_px = {"id": "proxy", "ok": False, "status": "reset", "ms": 95, "title": "", "detail": "连接被重置"}
            rt_proxy = {"id": "routing", "ok": True, "status": "ok", "action": "PROXY", "bypassHit": "", "title": "", "detail": ""}
            rt_direct = {"id": "routing", "ok": True, "status": "ok", "action": "DIRECT", "bypassHit": "", "title": "", "detail": ""}
            rt_block = {"id": "routing", "ok": False, "status": "warn", "action": "BLOCK", "bypassHit": "", "title": "", "detail": ""}
            rt_bypass = {"id": "routing", "ok": True, "status": "warn", "action": "DIRECT", "bypassHit": "*example.org", "title": "", "detail": ""}
            alt_jp = [{"index": 1, "name": "日本 02", "region": "JP", "ok": True, "ms": 140}]

            # 1. Local Wi-Fi offline
            v = clinic._build_verdict(svc, parsed, bad_net, rt_proxy, ok_dns, bad_dir, None, [])
            self.assertEqual(v["code"], "wifi_offline")
            # 2. Rule blocked
            v = clinic._build_verdict(svc, parsed, ok_net, rt_block, ok_dns, bad_dir, None, [])
            self.assertEqual(v["code"], "rule_blocked")
            # 3. Bypass override blocking access
            v = clinic._build_verdict(svc, parsed, ok_net, rt_bypass, ok_dns, bad_dir, None, alt_jp)
            self.assertEqual(v["code"], "bypass_override")
            # 4. Direct reset rescued by proxy
            v = clinic._build_verdict(svc, parsed, ok_net, rt_direct, ok_dns, bad_dir, bad_px, alt_jp)
            self.assertEqual(v["code"], "direct_reset_use_proxy")
            # 5. Active node region restricted / reset while backup JP node works
            v = clinic._build_verdict(svc, parsed, ok_net, rt_proxy, ok_dns, bad_dir, bad_px, alt_jp)
            self.assertEqual(v["code"], "region_restricted")
            self.assertTrue(any(a["kind"] == "switch_node" for a in v["actions"]))
            # 6. Direct works while proxy fails (CN site / anti-cheat)
            v = clinic._build_verdict(svc, parsed, ok_net, rt_proxy, ok_dns, ok_dir, bad_px, [])
            self.assertEqual(v["code"], "proxy_failed_direct_ok")
            # 7. All paths fail -> site down
            v = clinic._build_verdict(svc, parsed, ok_net, rt_proxy, ok_dns, bad_dir, bad_px,
                                      [{"index": 1, "name": "日本 02", "region": "JP", "ok": False, "ms": -1}])
            self.assertEqual(v["code"], "site_down")
            # 8. Healthy
            v = clinic._build_verdict(svc, parsed, ok_net, rt_proxy, ok_dns, bad_dir, ok_px, [])
            self.assertEqual(v["code"], "healthy")

            # 9. Full diagnose_url flow via mocked probes (DIRECT route includes active node in candidates)
            svc.data["default"] = "DIRECT"
            with mock.patch.object(clinic, "probe_local_network", new=mock.AsyncMock(return_value=ok_net)), \
                 mock.patch.object(clinic, "probe_dns", new=mock.AsyncMock(return_value=ok_dns)), \
                 mock.patch.object(clinic, "probe_direct", new=mock.AsyncMock(return_value=bad_dir)), \
                 mock.patch.object(clinic, "probe_via_local_proxy", new=mock.AsyncMock(return_value=bad_px)):
                report = asyncio.run(clinic.diagnose_url(svc, "https://blocked.example"))
            self.assertEqual(report["verdict"]["code"], "direct_reset_use_proxy")
            self.assertTrue(any(s["id"] == "alternatives" and s["ok"] for s in report["steps"]))

            # 10. Incident formatter translates N0/N1 to human names
            formatted = clinic.format_incidents(
                [{"ts": 100, "host": "x.example", "port": 443, "rule": "MATCH", "exit": "DIRECT",
                  "stage": "tls_handshake", "reason": "direct_reset", "recovered": True, "recoveredBy": "N1", "elapsedMs": 85}],
                {"N0": "香港 01", "N1": "日本 02"},
            )
            self.assertEqual(formatted[0]["recoveredBy"], "日本 02")
            self.assertIn("直连握手被重置", formatted[0]["reasonText"])

    def test_cn_office_protection_wildcard_rules_and_non_destructive_guard(self):
        import clinic, diagnose, filters, inherit

        # 1. DingTalk / Feishu / SAP CN / WPS / CN banking covered in Mihomo offline fallback & CN bypass preset
        for dom in ("dingtalk.com", "dingtalkapps.com", "feishu.cn", "larkoffice.com", "wps.cn", "sapsf.cn", "cmbchina.com",
                    "douyinliving.com", "douyincdn.com", "amemv.com", "zijieapi.com", "bytefcdnrd.com", "zjcdn.com",
                    "bilivideo.com", "msstatic.com", "douyucdn.cn", "wscdns.com", "ovscdns.com"):
            self.assertIn(dom, filters._BUILTIN_CN_DOMAINS)
        self.assertIn("*dingtalk.com", inherit.COMMON_CN_BYPASS)
        self.assertIn("*sapsf.cn", inherit.COMMON_CN_BYPASS)
        self.assertIn("*douyinliving.com", inherit.COMMON_CN_BYPASS)
        self.assertIn("*zjcdn.com", inherit.COMMON_CN_BYPASS)
        douyin_ch = next(c for c in filters.DEFAULT_CHANNELS if c["id"] == "douyin")
        self.assertEqual(douyin_ch["exit"], "DIRECT")

        # 2. Wildcard *foo* normalized cleanly in Address Routing and matched in Clinic bypass
        self.assertEqual(filters.normalize("*performancemanage*"), "keyword:performancemanage")
        self.assertEqual(filters.normalize("*dingtalk"), "keyword:dingtalk")
        self.assertEqual(filters.normalize("*dingtalk.com"), "dingtalk.com")
        self.assertEqual(clinic._matches_bypass("performancemanager15.sapsf.cn", ["*performancemanage*"]), "*performancemanage*")
        self.assertEqual(clinic._matches_bypass("login.dingtalk.com", ["*dingtalk*"]), "*dingtalk*")

        # 3. Legacy profile (default=PROXY without geosite:cn/geoip:cn) triggers cnDirectRisk and fixes non-destructively
        events = []
        with mock.patch("service.b.load", return_value={}), \
             mock.patch("service.b.save"), \
             mock.patch("service.b.autostart_get", return_value=False):
            svc = service.Service(events.append)
            svc.data["nodes"] = [{"name": "US-01", "type": "http", "server": "198.51.100.1", "port": 8080}]
            svc.data["default"] = "PROXY"
            svc.data["lines"] = "DIRECT zhihu.com\nDIRECT =100ime-iat-api.xfyun.cn"
            svc.state()
            st1 = [e for e in events if e.get("event") == "state"][-1]
            self.assertTrue(st1["cnDirectRisk"])

            asyncio.run(svc.execute({"cmd": "rulePreset", "preset": "ensure_cn"}))
            st2 = [e for e in events if e.get("event") == "state"][-1]
            self.assertFalse(st2["cnDirectRisk"])
            self.assertIn("DIRECT zhihu.com", svc.data["lines"])
            self.assertIn("DIRECT =100ime-iat-api.xfyun.cn", svc.data["lines"])
            self.assertIn("DIRECT geosite:cn", svc.data["lines"])
            self.assertIn("DIRECT geoip:cn", svc.data["lines"])

            # Intentional global_clean does not nag
            asyncio.run(svc.execute({"cmd": "rulePreset", "preset": "global_clean"}))
            st3 = [e for e in events if e.get("event") == "state"][-1]
            self.assertEqual(st3["activePreset"], "global_clean")
            self.assertFalse(st3["cnDirectRisk"])

    def test_cloud_drive_direct_protection_and_rate_split(self):
        import filters
        import inherit
        import processes
        import traffic_history

        cd = next((c for c in filters.DEFAULT_CHANNELS if c["id"] == "cloud_drive"), None)
        self.assertIsNotNone(cd)
        self.assertTrue(cd["enabled"])
        self.assertEqual(cd["exit"], "DIRECT")

        actions = {"PROXY": "PROXY", "DIRECT": "DIRECT", "BLOCK": "REJECT"}
        rules = filters.compile_channels(filters.DEFAULT_CHANNELS, actions, [])
        self.assertIn("PROCESS-NAME,QuarkCloudDrive.exe,DIRECT", rules)
        self.assertIn("PROCESS-NAME,baidunetdisk.exe,DIRECT", rules)
        self.assertIn("PROCESS-NAME,aDrive.exe,DIRECT", rules)
        self.assertIn("PROCESS-NAME,Thunder.exe,DIRECT", rules)
        self.assertIn("PROCESS-NAME,qbittorrent.exe,DIRECT", rules)
        self.assertIn("DOMAIN-SUFFIX,alicloudccp.com,DIRECT", rules)
        self.assertIn("DOMAIN-SUFFIX,baidupcs.com,DIRECT", rules)

        # User override fallback: switch cloud_drive exit to PROXY or disable
        proxy_ch = [dict(cd, exit="PROXY")]
        proxy_rules = filters.compile_channels(proxy_ch, actions, [{"name": "HK"}])
        self.assertIn("PROCESS-NAME,QuarkCloudDrive.exe,PROXY", proxy_rules)
        self.assertIn("DOMAIN-SUFFIX,alicloudccp.com,PROXY", proxy_rules)
        self.assertEqual(filters.compile_channels([dict(cd, enabled=False)], actions, []), [])

        # System bypass & built-in CN list include cloud drive CDNs
        for host in ("alicloudccp.com", "myquark.cn", "baidupcs.com", "115cdn.com", "xycdn.com"):
            self.assertIn(host, filters._BUILTIN_CN_DOMAINS)
        self.assertIn("*alicloudccp.com", inherit.COMMON_CN_BYPASS)
        self.assertIn("*baidupcs.com", inherit.COMMON_CN_BYPASS)

        # Traffic history classifies both cloud-drive domains and PCDN IP flows by process name
        self.assertEqual(traffic_history.classify("dl.alicloudccp.com", ""), "cloud_drive")
        self.assertEqual(traffic_history.classify("203.0.113.45", "QuarkCloudDrive.exe"), "cloud_drive")
        self.assertEqual(traffic_history.classify("203.0.113.45", "baidunetdisk.exe"), "cloud_drive")

        # processes.describe splits proxy vs direct totals from exitTotals and matches process channels
        class FakeCore:
            def call(self, op):
                return {
                    "uploadTotal": 300,
                    "downloadTotal": 5000,
                    "exitTotals": {"DIRECT": [100, 4200], "N0": [200, 800], "REJECT": [0, 0]},
                    "connections": [
                        {
                            "id": "pcdn-1",
                            "metadata": {"host": "", "destinationIP": "203.0.113.45", "destinationPort": 443,
                                         "network": "tcp", "process": "QuarkCloudDrive.exe"},
                            "chains": ["DIRECT"], "rule": "PROCESS-NAME", "upload": 100, "download": 4200,
                        }
                    ],
                    "closed": [],
                }

        snap = processes.describe(FakeCore(), 7890, {"N0": "HK-01"},
                                  channels=filters.DEFAULT_CHANNELS, tracker=processes.ChannelTracker())
        self.assertEqual(snap["directUp"], 100)
        self.assertEqual(snap["directDown"], 4200)
        self.assertEqual(snap["proxyUp"], 200)
        self.assertEqual(snap["proxyDown"], 800)
        self.assertEqual(snap["channels"]["cloud_drive"]["down"], 4200)
        self.assertEqual(snap["rows"][0]["channels"], ["cloud_drive"])

    def test_advanced_config_opt_in_and_safe_override(self):
        import copy
        import bridge
        import service

        node = [{"name": "US-01", "type": "http", "server": "198.51.100.1", "port": 8080}]
        # 1. Default (all sections disabled) produces byte-for-byte identical config
        base_cfg = bridge.config(node, 0, 7890, "PROXY", "DIRECT example.org")
        same_cfg = bridge.config(node, 0, 7890, "PROXY", "DIRECT example.org", advanced=bridge.DEFAULT_ADVANCED)
        self.assertEqual(base_cfg, same_cfg)

        # 2. Enabling all 5 sections applies cleanly
        adv = copy.deepcopy(bridge.DEFAULT_ADVANCED)
        adv["network"].update(enabled=True, allowLan=True, ipv6=True, tcpConcurrent=True, findProcessMode="strict", keepAliveIdle=30, keepAliveInterval=20, logLevel="info")
        adv["dns"].update(enabled=True, enhancedMode="fake-ip", fakeIpRange="198.18.0.1/16", nameservers="223.5.5.5\n119.29.29.29", fallback="https://dns.google/dns-query", fakeIpFilter="+.corp.local")
        adv["ntp"].update(enabled=True, server="ntp.aliyun.com", port=123, interval=45, writeToSystem=False)
        adv["extraRules"].update(enabled=True, prepend="DOMAIN-SUFFIX,pre.example,DIRECT", append="PROCESS-NAME,tool.exe,PROXY")
        adv["override"].update(enabled=True, content="unified-delay: true\nhosts:\n  demo.local: 127.0.0.1\n")

        cfg = bridge.config(node, 0, 7890, "PROXY", "DIRECT example.org", advanced=adv)
        self.assertTrue(cfg["allow-lan"])
        self.assertEqual(cfg["bind-address"], "*")
        self.assertTrue(cfg["ipv6"])
        self.assertTrue(cfg["tcp-concurrent"])
        self.assertEqual(cfg["find-process-mode"], "strict")
        self.assertEqual(cfg["keep-alive-idle"], 30)
        self.assertEqual(cfg["log-level"], "info")
        self.assertEqual(cfg["dns"]["nameserver"], ["223.5.5.5", "119.29.29.29"])
        self.assertIn("+.corp.local", cfg["dns"]["fake-ip-filter"])
        self.assertEqual(cfg["ntp"]["server"], "ntp.aliyun.com")
        self.assertEqual(cfg["rules"][0], "DOMAIN-SUFFIX,pre.example,DIRECT")
        self.assertEqual(cfg["rules"][-2], "PROCESS-NAME,tool.exe,N0")
        self.assertEqual(cfg["rules"][-1], "MATCH,N0")
        self.assertTrue(cfg["unified-delay"])
        self.assertEqual(cfg["hosts"]["demo.local"], "127.0.0.1")

        # 3. Protected keys in override are rejected
        bad_adv = copy.deepcopy(bridge.DEFAULT_ADVANCED)
        bad_adv["override"].update(enabled=True, content="secret: leaked\n")
        with self.assertRaises(ValueError):
            bridge.normalize_advanced(bad_adv, strict=True)

        # 4. Service command persists, validates, and resets
        events = []
        with mock.patch("service.b.load", return_value={}), \
             mock.patch("service.b.save"), \
             mock.patch("service.b.autostart_get", return_value=False):
            svc = service.Service(events.append)
            asyncio.run(svc.execute({"cmd": "advanced", "section": "ntp", "data": {"enabled": True, "server": "time.cloudflare.com", "port": 123, "interval": 60}}))
            self.assertTrue(svc.data["advanced"]["ntp"]["enabled"])
            self.assertEqual(svc.data["advanced"]["ntp"]["server"], "time.cloudflare.com")
            asyncio.run(svc.execute({"cmd": "advanced", "reset": True}))
            self.assertFalse(svc.data["advanced"]["ntp"]["enabled"])


if __name__ == "__main__":
    unittest.main()
