import asyncio as aio
import unittest
from engine import Engine, Policy

END = b"\r\n\r\n"

class Checks(unittest.IsolatedAsyncioTestCase):
    def test_rules(self):
        p=Policy.parse("DIRECT","","BLOCK ads.test\nDIRECT test")
        self.assertEqual(p.route("x.ADS.test."),"BLOCK")
        self.assertEqual(p.route("badads.test"),"DIRECT")
        with self.assertRaises(ValueError):
            Policy.parse("PROXY","","")
        with self.assertRaises(ValueError):
            Policy.parse("DIRECT","","BLOC test")

    async def listen(self, callback):
        s=await aio.start_server(callback,"127.0.0.1",0,limit=16384)
        self.addAsyncCleanup(s.wait_closed)
        self.addCleanup(s.close)
        return s.sockets[0].getsockname()[1]

    async def request(self, request, node=""):
        policy=Policy.parse("PROXY" if node else "DIRECT",node,"BLOCK ads.test")
        self.engine=Engine(policy,lambda _:None)
        port=await self.listen(self.engine.handle)
        r,w=await aio.open_connection("127.0.0.1",port)
        self.addAsyncCleanup(w.wait_closed)
        self.addCleanup(w.close)
        w.write(request+END)
        return r,w,await aio.wait_for(r.readuntil(END),3)

    async def test_denials(self):
        for req,status in [(b"GET / HTTP/1.1",405),(b"CONNECT ads.test:443 HTTP/1.1",403),
                           (b"CONNECT example.org:25 HTTP/1.1",403),(b"CONNECT 127.0.0.1:443 HTTP/1.1",502),
                           (b"CONNECT @:443 HTTP/1.1",400)]:
            _,_,reply=await self.request(req)
            self.assertEqual(int(reply.split()[1]),status)

    async def test_tunnel(self):
        async def echo(r,w):
            self.header=await r.readuntil(END)
            w.write(b"HTTP/1.1 200 OK"+END)
            w.write(await r.readexactly(5))
            await w.drain()
            w.close()
        port=await self.listen(echo)
        r,w,reply=await self.request(b"CONNECT example.org:443 HTTP/1.1",f"127.0.0.1:{port}")
        self.assertIn(b"200",reply)
        self.assertIn(b"Host: example.org:443",self.header)
        w.write(b"hello")
        self.assertEqual(await aio.wait_for(r.readexactly(5),3),b"hello")
        self.assertEqual((self.engine.up,self.engine.down),(5,5))

    async def test_upstream_failure(self):
        async def reject(r,w):
            await r.readuntil(END)
            w.write(b"HTTP/1.1 407 Authentication Required"+END)
            w.close()
        port=await self.listen(reject)
        _,_,reply=await self.request(b"CONNECT example.org:443 HTTP/1.1",f"127.0.0.1:{port}")
        self.assertIn(b"502",reply)
