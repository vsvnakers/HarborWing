"""Loopback contract for both forwarding engines. No external nodes or registry writes."""
import asyncio as aio
import contextlib
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import bridge
import cores
import health
import inherit
import nodes
import processes
import service


@unittest.skipUnless(cores.rust_binary(), "build native/core first")
class RustProxy(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.servers = []
        self.seen = []
        self.port = await self.serve(self.echo)
        self.core = cores.RustCore()
        self.addAsyncCleanup(self.core.stop)

    async def serve(self, fn):
        async def handler(reader, writer):
            try:
                await aio.wait_for(fn(reader,writer), 10)
            except (ConnectionError,aio.IncompleteReadError):
                pass
            finally:
                writer.close()
        server = await aio.start_server(handler, "127.0.0.1", 0)
        self.servers.append(server)
        self.addCleanup(server.close)
        return server.sockets[0].getsockname()[1]

    async def echo(self, reader, writer):
        while data := await reader.read(65536):
            writer.write(data)
            await writer.drain()

    async def start(self, rules="", pool=(), default="DIRECT", group=False):
        self.local = bridge.freeport()
        cfg = bridge.config(pool,0,self.local,default,rules)
        if group:
            health.enable(cfg,0,service.DEFAULT)
        await self.core.start(cfg)

    @contextlib.asynccontextmanager
    async def socket(self):
        async with aio.timeout(6):
            r,w = await aio.open_connection("127.0.0.1",self.local)
            try:
                yield r,w
            finally:
                w.close()
                with contextlib.suppress(ConnectionError):
                    await w.wait_closed()

    async def connect(self,r,w,host="127.0.0.1",data=b"",code=b"200"):
        w.write(f"CONNECT {host}:{self.port} HTTP/1.1\r\nHost: {host}:{self.port}\r\n\r\n".encode()+data)
        await w.drain()
        response=await r.readuntil(b"\r\n\r\n")
        self.assertIn(code,response.splitlines()[0])

    async def test_contract(self):
        for engine in ("rust","mihomo"):
            with self.subTest(engine=engine):
                self.core = cores.create(engine)
                try:
                    await self.start()
                    async with self.socket() as (r,w):
                        await self.connect(r,w)
                        w.write(b"hello")
                        self.assertEqual(await r.readexactly(5),b"hello")
                        stat=await aio.to_thread(processes.describe,self.core,self.local,{})
                        self.assertEqual(stat["count"],1)
                        self.assertIn("DIRECT",stat["rows"][0]["out"])
                finally:
                    await self.core.stop()

    async def test_concurrent_and_half_close(self):
        await self.start()
        async def one(n):
            data=bytes([n])*65537
            async with self.socket() as (r,w):
                await self.connect(r,w,data=data)
                w.write_eof()
                self.assertEqual(await r.read(),data)
        await aio.gather(*(one(n) for n in range(24)))
        stat=await self.core.request("connections")
        self.assertEqual(stat["uploadTotal"],24*65537)
        self.assertEqual(stat["downloadTotal"],24*65537)

    async def test_socks(self):
        await self.start()
        async with self.socket() as (r,w):
            w.write(b"\x05\x01\x00\x05\x01\x00\x01\x7f\x00\x00\x01"+self.port.to_bytes(2,"big")+b"data")
            self.assertEqual(await r.readexactly(2),b"\x05\x00")
            self.assertEqual((await r.readexactly(10))[:2],b"\x05\x00")
            self.assertEqual(await r.readexactly(4),b"data")
        async with self.socket() as (r,w):
            w.write(b"\x05\x01\x00\x05\x02\x00")
            self.assertEqual((await r.readexactly(12))[3],7)

    async def test_http(self):
        async def origin(r,w):
            self.seen.append(await r.readuntil(b"\r\n\r\n")+await r.readexactly(4))
            w.write(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
        port=await self.serve(origin)
        await self.start()
        async with self.socket() as (r,w):
            w.write(f"POST http://127.0.0.1:{port}/path?q=1 HTTP/1.1\r\nHost: other\r\nProxy-Authorization: hidden\r\nContent-Length: 4\r\n\r\nbody".encode())
            self.assertTrue((await r.read()).endswith(b"ok"))
        self.assertNotIn(b"hidden",self.seen[0])
        self.assertIn(b"POST /path?q=1 HTTP/1.1",self.seen[0])
        self.assertTrue(self.seen[0].endswith(b"body"))

    async def test_reject_and_no_silent_fallback(self):
        await self.start("BLOCK example.org\nBLOCK 127.0.0.0/8")
        for host in ("www.example.org","127.0.0.1"):
            async with self.socket() as (r,w):
                await self.connect(r,w,host,code=b"403")
        await self.core.stop()
        pool=nodes.parse(f"http://127.0.0.1:{bridge.freeport()}")[0]
        await self.start(pool=pool,default="PROXY")
        async with self.socket() as (r,w):
            await self.connect(r,w,code=b"502")

    async def test_authenticated_upstreams_and_switch(self):
        async def http(r,w):
            self.seen.append(await r.readuntil(b"\r\n\r\n"))
            w.write(b"HTTP/1.1 200 OK\r\n\r\nfirst")
            await self.echo(r,w)
        async def socks(r,w):
            self.seen.append(await r.readexactly(3))
            w.write(b"\x05\x02")
            self.seen.append(await r.readexactly(5))
            w.write(b"\x01\x00")
            self.seen.append(await r.readexactly(5+len("node.example")+2))
            w.write(b"\x05\x00\x00\x01"+bytes(6)+b"second")
            await self.echo(r,w)
        a,b=await self.serve(http),await self.serve(socks)
        pool=nodes.parse(f"http://u:p@127.0.0.1:{a}\nsocks5://u:p@127.0.0.1:{b}")[0]
        await self.start(pool=pool,default="PROXY",group=True)
        async with self.socket() as (r,w):
            await self.connect(r,w,"node.example")
            self.assertEqual(await r.readexactly(5),b"first")
            await aio.to_thread(health.select,self.core,1)
            async with self.socket() as (r2,w2):
                await self.connect(r2,w2,"node.example")
                self.assertEqual(await r2.readexactly(6),b"second")
                w.write(b"old")
                self.assertEqual(await r.readexactly(3),b"old")
        self.assertIn(b"Proxy-Authorization: Basic dTpw",self.seen[0])
        self.assertEqual(self.seen[1:3],[b"\x05\x01\x02",b"\x01\x01u\x01p"])
        self.assertIn(b"node.example",self.seen[3])

    async def test_follow_and_bypass(self):
        async def upstream(reader, writer):
            self.seen.append(await reader.readuntil(b"\r\n\r\n"))
            writer.write(b"HTTP/1.1 200 OK\r\n\r\nupstream")
        upstream_port = await self.serve(upstream)
        cfg,_=inherit.follow(upstream_port,(f"127.0.0.1:{upstream_port}","127.0.0.1;<local>",False,False))
        self.local=cfg["mixed-port"]
        self.assertNotEqual(self.local,upstream_port)
        await self.core.start(cfg)
        async with self.socket() as (r,w):
            await self.connect(r,w,"remote.example")
            self.assertEqual(await r.readexactly(8),b"upstream")
        async with self.socket() as (r,w):
            await self.connect(r,w,data=b"direct")
            self.assertEqual(await r.readexactly(6),b"direct")
        self.assertEqual(len(self.seen),1)
        self.assertIn(b"remote.example",self.seen[0])

    async def test_failed_tls_probe(self):
        async def upstream(reader,writer):
            await reader.readuntil(b"\r\n\r\n")
            writer.write(b"HTTP/1.1 200 OK\r\n\r\n")
            self.seen.append(await reader.readexactly(1))
            writer.write(b"not a TLS response")
        port=await self.serve(upstream)
        await self.start(pool=nodes.parse(f"http://127.0.0.1:{port}")[0])
        self.assertIsNone(await self.core.delay(0,"https://probe.example/"))
        self.assertEqual(self.seen,[bytes([22])])
        self.assertEqual(await self.core.probe_delay(0,"https://probe.example/"),(None,"tls"))
        self.assertEqual(await self.core.probe_delay(0,"http://probe.example/"),(None,"target"))
        self.assertEqual(self.seen,[bytes([22])]*2)

    async def test_malformed_or_recursive(self):
        await self.start()
        async with self.socket() as (r,w):
            w.write(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
            self.assertIn(b"400",await r.read())
        self.port=self.local
        async with self.socket() as (r,w):
            await self.connect(r,w,code=b"502")

    async def test_failed_switch_restores_running_engine(self):
        with tempfile.TemporaryDirectory() as tmp, patch.multiple(
            bridge,STATE=Path(tmp)/"profile.bin",HOME=Path(tmp),BACKUP=Path(tmp)/"backup"):
            s=service.Service(lambda m:None)
            s.data["port"]=bridge.freeport()
            try:
                await s.start("local",s.data)
                with patch.object(cores.RustCore,"start",side_effect=RuntimeError("simulated failure")):
                    with self.assertRaises(RuntimeError):
                        await s.action(dict(cmd="engine",engine="rust"))
                self.assertIsInstance(s.core,bridge.Core)
                self.assertEqual(s.data["engine"],"mihomo")
                self.assertEqual(s.port,s.data["port"])
                self.assertIsNone(s.core.proc.returncode)
            finally:
                await s.shutdown()

    async def test_engine_change(self):
        with tempfile.TemporaryDirectory() as tmp, patch.multiple(
            bridge,STATE=Path(tmp)/"profile.bin",HOME=Path(tmp),BACKUP=Path(tmp)/"backup"), \
            patch.object(inherit,"read_system",return_value=("","",False,False)):
            s=service.Service(lambda m:None)
            s.data["port"]=bridge.freeport()
            try:
                await s.start("follow",s.data)
                self.assertIsInstance(s.core,bridge.Core)
                await s.action(dict(cmd="engine",engine="rust"))
                self.assertIsInstance(s.core,cores.RustCore)
                self.assertEqual(bridge.load()["engine"],"rust")
                with patch.object(cores,"wintun_binary",return_value=None), self.assertRaises((ValueError, RuntimeError)):
                    await s.action(dict(cmd="start",mode="tun"))
                self.assertIsInstance(s.core,cores.RustCore)
                await s.action(dict(cmd="engine",engine="mihomo"))
                self.assertIsInstance(s.core,bridge.Core)
                s.data["nodes"]=[dict(type="tuic",name="A",server="example.org",port=443,password="test")]
                with self.assertRaises(ValueError):
                    await s.start("local",dict(s.data,engine="rust"))
                self.assertIsInstance(s.core,bridge.Core)
            finally:
                await s.shutdown()
