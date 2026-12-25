import asyncio as aio
import base64
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch,MagicMock
import bridge as b
import nodes

class Inputs(unittest.TestCase):
    def test_formats(self):
        raw="http://test:pw@127.0.0.1:8080#A\nsocks5://127.0.0.1:1080#B"
        self.assertEqual(nodes.parse(raw),nodes.parse(base64.b64encode(raw.encode()).decode()))
        self.assertEqual(nodes.parse(raw)[0][1]["type"],"socks5")
        self.assertEqual(nodes.parse("proxies:\n  - {name: A, type: http, server: localhost, port: 8000}\nrules: [MATCH,DIRECT]")[0][0]["name"],"A")
        self.assertEqual(nodes.parse("trojan://x@example.org:443#A")[0][0]["password"],"x")
        self.assertEqual(nodes.parse("vless://x@example.org:443?security=tls&type=ws")[0][0]["network"],"ws")
        for text in ["bad","http://host:0","proxies: [!!python/object:bad {}]","proxies: [&a {}, *a]"]:
            with self.assertRaises(Exception): nodes.parse(text)

    @unittest.skipUnless(b.WINDOWS,"DPAPI")
    def test_private(self):
        data=b"private"
        ciphertext=b.protect(data)
        self.assertNotIn(data,ciphertext)
        self.assertEqual(b.protect(ciphertext,False),data)

    @unittest.skipUnless(b.WINDOWS,"WinINet")
    def test_registry_simulation(self):
        initial={"ProxyServer":["localhost:1000",1],"ProxyEnable":[0,4]}
        db=initial.copy()
        with tempfile.TemporaryDirectory() as tmp, patch.object(b,"HOME",Path(tmp)),patch.object(b,"BACKUP",Path(tmp)/"backup"),patch.object(b.winreg,"OpenKey",MagicMock()),patch.object(b,"read",lambda k,n:db.get(n)),patch.object(b,"write",lambda k,n,v:db.update({n:v})),patch.object(b,"refresh"):
            b.system_on(8765)
            self.assertEqual(db["ProxyEnable"][0],1)
            b.restore()
            self.assertEqual(db,initial)
            b.system_on(8765)
            db["ProxyServer"]=["other",1]
            with self.assertRaises(RuntimeError): b.restore()
            self.assertEqual(db["ProxyServer"][0],"other")

    def test_tun_offline(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg=b.config(nodes.parse("127.0.0.1:8070")[0],0,8765,"PROXY","BLOCK ads.example.org",True)
            p=Path(tmp)/"cfg.json"
            p.write_text(json.dumps(cfg))
            result=subprocess.run([b.binary(),"-d",tmp,"-f",str(p),"-t"],capture_output=True,timeout=10)
            self.assertEqual(result.returncode,0,result.stdout)

class Integration(unittest.IsolatedAsyncioTestCase):
    async def test_real_core(self):
        hits=[]
        async def upstream(r,w):
            header=await r.readuntil(b"\r\n\r\n")
            hits.append(header.splitlines()[0])
            if header.startswith(b"CONNECT"):
                w.write(b"HTTP/1.1 200 OK\r\n\r\n")
                await w.drain()
                hits.append((await r.readuntil(b"\r\n\r\n")).splitlines()[0])
            await aio.sleep(.04)
            w.write(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
            await w.drain()
            w.close()
        srv=await aio.start_server(upstream,"127.0.0.1",0)
        self.addAsyncCleanup(srv.wait_closed)
        self.addCleanup(srv.close)
        port=srv.sockets[0].getsockname()[1]
        pool=nodes.parse(f"127.0.0.1:{port}")[0]
        listen=b.freeport()
        c=b.Core()
        self.addAsyncCleanup(c.stop)
        await c.start(b.config(pool,0,listen,"PROXY","BLOCK ads.test"))
        r,w=await aio.open_connection("127.0.0.1",listen)
        w.write(b"GET http://192.0.2.1/abc HTTP/1.1\r\nHost: 192.0.2.1\r\nConnection: close\r\n\r\n")
        response=await aio.wait_for(r.read(1024),4)
        w.close()
        await w.wait_closed()
        self.assertIn(b"204",response,hits)
        self.assertTrue(hits)
        d=await c.delay(0,"http://192.0.2.1/speed")
        self.assertGreater(d or 0,0,hits)

class WindowsFollow(unittest.TestCase):
    def test_manual(self):
        from inherit import follow
        cfg,_=follow(8765,("127.0.0.1:8765","<local>;*.corp.test;10.*",False,False))
        self.assertNotEqual(cfg["mixed-port"],8765)
        self.assertIn("DOMAIN-SUFFIX,corp.test,DIRECT",cfg["rules"])
        self.assertIn("IP-CIDR,10.0.0.0/8,DIRECT,no-resolve",cfg["rules"])
        self.assertEqual(cfg["rules"][-1],"MATCH,N0")

    def test_specific(self):
        from inherit import follow
        cfg,_=follow(8765,("http=localhost:8010;https=localhost:8011","",False,False))
        self.assertEqual(cfg["rules"],["DST-PORT,80,N0","DST-PORT,443,N1","MATCH,DIRECT"])
        self.assertEqual(follow(8765,("","",False,False))[0]["rules"],["MATCH,DIRECT"])
        for settings in [("","",True,False),("","",False,True)]:
            with self.assertRaises(RuntimeError): follow(8765,settings)

    def test_occupied(self):
        from inherit import follow
        import socket
        with socket.socket() as sock:
            sock.bind(("127.0.0.1",0))
            sock.listen()
            port=sock.getsockname()[1]
            self.assertNotEqual(follow(port,("","",False,False))[0]["mixed-port"],port)
