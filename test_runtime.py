import asyncio
import unittest
from unittest.mock import patch,AsyncMock
import bridge
import health
import monitor
import nodes

class MonitorTests(unittest.TestCase):
    def test_timing(self):
        h=monitor.History()
        self.assertEqual(h.add(0,5,100),(0,0))
        self.assertEqual(h.add(2,25,200),(10,50))
        self.assertEqual(h.add(63,0,0),(0,0))
        self.assertEqual(len(h.points),1)

    def test_groups(self):
        c=dict(metadata=dict(processPath=r"C:\Apps\demo.exe",host="demo.test",network="tcp"),
               chains=["N2","HarborWing"],upload=5,download=7)
        row=monitor.rows([c,c,{}],True,"demo.test")[0]
        self.assertEqual((row[0],row[-2],row[-1]),("demo.exe",10,14))
        self.assertEqual(monitor.rows([{}])[0][0],"未识别")

class GuardTests(unittest.IsolatedAsyncioTestCase):
    async def test_threshold_and_hold(self):
        class Core:
            async def delay(self,index,target): return [None,40,25][index]
        guard=health.Guard(Core(),0,3,"https://example.org")
        with patch.object(health,"select") as switch:
            await guard.check(0)
            switch.assert_not_called()
            await guard.check(guard.next_at+1)
            self.assertEqual(guard.active,2)
            switch.assert_called_once_with(guard.core,2)
            guard.core.delay=AsyncMock(return_value=None)
            await guard.check(guard.next_at+1)
            await guard.check(guard.next_at+1)
            self.assertEqual(switch.call_count,1)
            guard.cooldown=0
            await guard.check(guard.next_at+1)
            self.assertEqual(switch.call_count,1)
            self.assertEqual(guard.active,2)

    async def test_live_selector(self):
        hits=[]
        async def reply(reader,writer):
            try:
                header=await reader.readuntil(b"\r\n\r\n")
                if header.startswith(b"CONNECT"):
                    writer.write(b"HTTP/1.1 200 OK\r\n\r\n")
                    await writer.drain()
                    header=await reader.readuntil(b"\r\n\r\n")
                hits.append(header.splitlines()[0])
                await asyncio.sleep(.03)
                writer.write(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                await writer.drain()
            finally: writer.close()
        async def fail(r,w): w.close()
        addresses=[]
        for handler in (fail,reply):
            server=await asyncio.start_server(handler,"127.0.0.1",0)
            self.addAsyncCleanup(server.wait_closed)
            self.addCleanup(server.close)
            addresses.append(f"127.0.0.1:{server.sockets[0].getsockname()[1]}")
        pool=nodes.parse("\n".join(addresses))[0]
        port=bridge.freeport()
        cfg=bridge.config(pool,0,port,"PROXY","BLOCK ads.test\nPROXY 192.0.2.0/24")
        health.enable(cfg,0,"https://example.org")
        self.assertIn("IP-CIDR,192.0.2.0/24,HarborWing,no-resolve",cfg["rules"])
        self.assertEqual(cfg["rules"][0],"DOMAIN-SUFFIX,ads.test,REJECT")
        core=bridge.Core()
        self.addAsyncCleanup(core.stop)
        await core.start(cfg)
        guard=health.Guard(core,0,2,"http://192.0.2.1/probe")
        await guard.check(0)
        self.assertEqual(guard.active,0)
        await guard.check(guard.next_at+1)
        self.assertEqual(guard.active,1)
        r,w=await asyncio.open_connection("127.0.0.1",port)
        w.write(b"GET http://192.0.2.1/after HTTP/1.1\r\nHost: 192.0.2.1\r\nConnection: close\r\n\r\n")
        self.assertIn(b"204",await asyncio.wait_for(r.read(1024),5))
        w.close()
        await w.wait_closed()
        self.assertIn(b"/after",hits[-1])
