"""Local-only replacement checks for the single-core preview."""
import asyncio
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import bridge
import cores
import filters
import nodes
import panel
import service
from phase2_lab import client, dns_config, query


class ConfigTests(unittest.TestCase):
    def test_static_providers(self):
        lines=filters.import_ruleset("""payload:
  - '+.example.org'
  - 'example.net'
  - 'IP-CIDR,192.0.2.42/24,no-resolve'
  - 'PROCESS-NAME,My App.exe'
  - 'DOMAIN-KEYWORD,video'
  - 'NETWORK,udp'
  - 'DST-PORT,443'
  - '+.example.org'
""","BLOCK")
        text="\n".join(lines)
        self.assertEqual(len(lines),7)
        self.assertEqual(filters.preview(text,"proc:my app.exe","DIRECT")[:2],(4,"BLOCK"))
        self.assertEqual(filters.preview(text,"a.example.net","DIRECT")[1],"DIRECT")
        self.assertEqual(filters.preview(text,"a.example.org","DIRECT")[1],"BLOCK")
        self.assertEqual(filters.preview(text,"myvideo.example","DIRECT")[1],"BLOCK")
        self.assertIn("PROCESS-NAME,My App.exe,REJECT",bridge.config([],0,9021,"DIRECT",text)["rules"])
        for bad in ("DOMAIN,example.org,DIRECT","a.example\nMATCH,REJECT","payload: [&a abc, *a]",
                    "https://bad.example/a","IP-CIDR,::1/128","DST-PORT,70000"):
            with self.assertRaises(ValueError): filters.import_ruleset(bad,"DIRECT")

    def test_report_and_credentials(self):
        text="hy2://example:word@localhost:443"
        parsed,counts=nodes.parse_report("\n".join([text,text,"snell://node:443","hy2://user@localhost:443?insecure=1"]))
        self.assertEqual(parsed[0]["password"],"example:word")
        self.assertEqual(counts,{"重复":1,"协议不支持":1,"证书跳过校验":1,"选项或格式不兼容":0})
        self.assertNotIn("word",str(counts))

    def test_aliases_and_ipv6(self):
        parsed,skipped=nodes.parse("""- {type: hy2, server: "2001:db8::4", port: 443, auth: example, alpn: h3}
- {type: shadowsocks, server: local.example, port: 443, method: aes-128-gcm, password: example}
- {type: https, server: local.example, port: 8443}
- {type: socks, server: "127.0.0.1", port: 1080}
""")
        self.assertEqual(skipped,0)
        self.assertTrue(parsed[2]["tls"])
        cores.validate_nodes(parsed)
        for bad in ("hy2://x@localhost:443?insecure=1","vless://x@localhost:443?security=tls&security=none",
                    'proxies: [{type: ss, method: aes-128-gcm, cipher: xx, server: test, port: 80, password: x}]'):
            with self.assertRaises(ValueError): nodes.parse(bad)


class LocalIntegration(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        root=Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.multiple(bridge,HOME=root,STATE=root/"profile.bin",BACKUP=root/"recover.json"))
        self.enterContext(patch.object(service,"PREF",root/"theme"))

    async def test_process_preflight_preserves_running_proxy(self):
        app=service.Service(lambda _:None)
        app.data.update(engine="rust",port=bridge.freeport(),lines="BLOCK proc:My App.exe")
        with patch.object(cores,"process_tables_available",return_value=False),patch.object(app,"stop") as stop:
            with self.assertRaisesRegex(RuntimeError,"进程表"):
                await app.start("local",app.data)
            stop.assert_not_called()
        await app.shutdown()

    async def test_private_rule_preview(self):
        web=panel.Panel()
        result=await web.api(dict(cmd="ruleSet",text="+.example.org",action="BLOCK"))
        self.assertEqual(result["events"][-1]["lines"],["BLOCK example.org"])
        self.assertEqual((await web.api(dict(cmd="poll")))["events"],[])
        self.assertNotIn("BLOCK example.org",web.service.data["lines"])
        await web.service.shutdown()

    async def test_doh_settings(self):
        app=service.Service(lambda _:None)
        app.data["engine"]="rust"
        for url in ("http://localhost/query","https://user:pass@localhost/query","https://localhost/query?token=test"):
            with self.assertRaises(ValueError):
                await app.action(dict(cmd="resolver",mode="redir-host",port=5300,doh=url))
        url="https://dns.example/dns-query"
        await app.action(dict(cmd="resolver",mode="redir-host",port=5300,doh=url))
        self.assertEqual(bridge.load()["doh"],url)
        await app.shutdown()

    async def test_doh_no_cleartext_fallback(self):
        seen=asyncio.Event()
        async def reject(reader,writer):
            try:
                if await reader.readexactly(1)==b"\x16": seen.set()
            finally:
                writer.close()
        async with await asyncio.start_server(reject,"127.0.0.1",0) as server:
            dest=server.sockets[0].getsockname()[1]
            port=bridge.freeport()
            up=f"https://127.0.0.1:{dest}/dns-query"
            async with client("rust",[],dns_config(port,"redir-host",[up])) as (_,core):
                reply=await query(port,"localhost")
                self.assertTrue(seen.is_set())
                self.assertEqual(reply[3]&15,2)
                self.assertEqual((await core.metrics())["dns"]["upstreamErrors"],1)
