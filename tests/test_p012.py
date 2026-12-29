import asyncio
import json
import unittest
from unittest import mock

import nodes
import service
import updater


class TestP012Features(unittest.TestCase):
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


if __name__ == "__main__":
    unittest.main()
