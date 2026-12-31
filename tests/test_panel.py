import asyncio
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import bridge
import panel
import service


class BrowserUI(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        path = Path(temp.name)
        self.enterContext(patch.multiple(bridge, HOME=path, STATE=path/"profile.bin",
                                         BACKUP=path/"recovery.json"))
        self.enterContext(patch.object(service, "PREF", path/"appearance.txt"))
        self.web = panel.Panel()
        self.addAsyncCleanup(self.web.service.shutdown)
        self.addAsyncCleanup(self.web.close)
        await self.web.listen(0)
        self.web.service.state()

    async def test_connection_details_are_leased_per_view(self):
        for view in ("one","two"):
            await self.web.api(dict(cmd="usage", hours=1, live=True, view=view))
        self.assertEqual(set(self.web.service.detail_views),{"one","two"})
        await self.web.api(dict(cmd="trafficIdle", view="one"))
        self.assertEqual(set(self.web.service.detail_views),{"two"})
        self.web.service.detail_views["two"]=0
        await self.web.api(dict(cmd="usage", hours=1, live=True, view="three"))
        self.assertEqual(set(self.web.service.detail_views),{"three"})
        await self.web.api(dict(cmd="trafficIdle", view="three"))
        self.assertFalse(self.web.service.detail_views)

    async def test_probe_delta_and_fresh_tab(self):
        since = self.web.serial
        self.web.publish(dict(event="delay", index=1, delay=57, health=dict(total=1, ok=1, loss=0), speedDone=1))
        _, raw = await self.request(dict(cmd="poll", since=since))
        self.assertEqual([e["event"] for e in json.loads(raw)["events"]], ["delay"])
        _, raw = await self.request(dict(cmd="poll", since=0))
        state = next(e for e in json.loads(raw)["events"] if e["event"] == "state")
        self.assertEqual(state["speedDone"], 1)
        self.assertEqual(state["delays"]["1"], 57)
        self.assertEqual(state["nodeHealth"]["1"]["ok"], 1)
        for delay, issue in [(-1, "tls"), (800, "")]:
            self.web.publish(dict(event="delay", index=1, delay=delay, issue=issue, speedDone=1))
            _, raw = await self.request(dict(cmd="poll", since=0))
            state = next(e for e in json.loads(raw)["events"] if e["event"] == "state")
            self.assertEqual(state["probeIssues"].get("1", ""), issue)

    async def request(self, msg=None, path="/api", **headers):
        reader, writer = await asyncio.open_connection("127.0.0.1", self.web.port)
        data = json.dumps(msg).encode()
        fields = {"Host":self.web.address,"Origin":self.web.origin,
                  "Authorization":"Bearer "+self.web.token,
                  "Content-Type":"application/json","Content-Length":str(len(data)),**headers}
        request = ("POST" if msg else "GET")+f" {path} HTTP/1.1\r\n"
        request += "".join(f"{k}: {v}\r\n" for k,v in fields.items())
        writer.write((request+"\r\n").encode()+data)
        head, body = (await reader.read()).split(b"\r\n\r\n",1)
        writer.close()
        await writer.wait_closed()
        return int(head.split()[1]),body

    async def test_access(self):
        for headers in ({"Host":"example.org"}, {"Origin":"https://example.org"},
                        {"Authorization":"Bearer wrong"}, {"Content-Type":"text/plain"}):
            self.assertEqual(await self.request(dict(cmd="quit"), **headers), (403,b""))
        self.assertFalse(self.web.closed.is_set())
        self.assertEqual(await self.request(path="/../profile.bin"), (404,b""))
        self.assertEqual(await self.request(dict(cmd="unknown")), (400,b""))
        status, html = await self.request(path="/")
        self.assertEqual(status,200)
        self.assertIn(b"browser.js",html)
        self.assertNotIn(self.web.token.encode(),html)
        self.assertEqual(self.web.server.sockets[0].getsockname()[0],"127.0.0.1")

    async def test_config_and_quit(self):
        status, data = await self.request(dict(cmd="poll"))
        self.assertEqual(status,200)
        serial = json.loads(data)["serial"]
        self.assertTrue(self.web.connected.is_set())
        await self.request(dict(cmd="rules",lines="DIRECT my.example.org",default="BLOCK"))
        self.assertEqual(bridge.load()["default"],"BLOCK")
        await self.request(dict(cmd="preview",lines="DIRECT my.example.org",default="BLOCK",
                                host="my.example.org"))
        _, data = await self.request(dict(cmd="poll",since=serial))
        self.assertIn(b'"event": "preview"',data)
        await self.request(dict(cmd="quit"))
        await asyncio.wait_for(self.web.closed.wait(),1)

    async def test_desktop_handoff(self):
        import wing
        import sys
        from unittest.mock import AsyncMock, Mock
        proc = Mock()
        proc.stdout = asyncio.StreamReader()
        proc.stdin.is_closing.return_value = False
        proc.returncode = None
        proc.wait = AsyncMock(return_value=0)
        proc.stdout.feed_data(b'{"cmd":"ready"}\n{"cmd":"web"}\n')
        async def loop(s):
            s.state()
            await asyncio.Event().wait()
        async def idle(*args):
            await asyncio.Event().wait()
        async def opened(p):
            self.web = p
            connected.set()
        await self.web.close()
        connected=asyncio.Event()
        with patch.object(wing,"view",return_value=Path(sys.executable)), \
             patch.object(wing,"reopen",idle), patch.object(panel.Panel,"open",opened), \
             patch.object(service.Service,"loop",loop), \
             patch.object(asyncio,"create_subprocess_exec",AsyncMock(return_value=proc)):
            task=asyncio.create_task(wing.launch())
            try:
                await asyncio.wait_for(connected.wait(),3)
                await self.request(dict(cmd="poll"))
                proc.returncode=0
                proc.stdout.feed_eof()
                await asyncio.sleep(.1)
                self.assertFalse(task.done())
                await self.request(dict(cmd="rules",lines="BLOCK example.net",default="DIRECT"))
                self.assertEqual(bridge.load()["lines"],"BLOCK example.net")
                await self.request(dict(cmd="quit"))
                self.assertTrue(await asyncio.wait_for(task,3))
            finally:
                task.cancel()
                await asyncio.gather(task,return_exceptions=True)

    async def test_desktop_explicit_quit_and_stale_browser_do_not_leave_ghost(self):
        import wing
        import sys
        import time
        from unittest.mock import AsyncMock, Mock

        async def run_case(explicit_quit, stale_poll):
            proc = Mock()
            proc.stdout = asyncio.StreamReader()
            proc.stdin.is_closing.return_value = False
            proc.returncode = None
            proc.wait = AsyncMock(return_value=0)
            proc.stdout.feed_data(b'{"cmd":"ready"}\n{"cmd":"web"}\n')
            async def loop(s):
                s.state()
                await asyncio.Event().wait()
            async def idle(*args):
                await asyncio.Event().wait()
            connected = asyncio.Event()
            async def opened(p):
                self.web = p
                connected.set()
            await self.web.close()
            with patch.object(wing, "view", return_value=Path(sys.executable)), \
                 patch.object(wing, "reopen", idle), patch.object(panel.Panel, "open", opened), \
                 patch.object(service.Service, "loop", loop), \
                 patch.object(asyncio, "create_subprocess_exec", AsyncMock(return_value=proc)):
                task = asyncio.create_task(wing.launch())
                try:
                    await asyncio.wait_for(connected.wait(), 3)
                    await self.request(dict(cmd="poll"))
                    if stale_poll:
                        self.web.last_poll = time.monotonic() - 30.0
                    if explicit_quit:
                        proc.stdout.feed_data(b'{"cmd":"quit"}\n')
                    proc.returncode = 0
                    proc.stdout.feed_eof()
                    self.assertTrue(await asyncio.wait_for(task, 3))
                finally:
                    task.cancel()
                    await asyncio.gather(task, return_exceptions=True)

        await run_case(explicit_quit=True, stale_poll=False)
        await run_case(explicit_quit=False, stale_poll=True)

    async def test_collision(self):
        second = panel.Panel()
        self.addAsyncCleanup(second.close)
        await second.listen(self.web.port)
        self.assertNotEqual(second.port,self.web.port)
        await self.request(dict(cmd="settings",target=service.DEFAULT,auto=False,
                                automatic=False,port=self.web.port))
        self.assertNotEqual(self.web.service.data["port"],self.web.port)

    async def test_dedicated_ai_channels(self):
        # Add two mock nodes and bind Gemini to N1, ChatGPT to N0, plus a custom channel
        self.web.service.data["nodes"] = [
            dict(type="http", name="HK-Main", server="127.0.0.1", port=bridge.freeport()),
            dict(type="http", name="US-AI", server="127.0.0.1", port=bridge.freeport()),
        ]
        status, _ = await self.request(dict(cmd="channel", action="update", id="gemini", exit="N1", enabled=True))
        self.assertEqual(status, 200)
        status, _ = await self.request(dict(cmd="channel", action="add", name="YouTube", domains="youtube.com, googlevideo.com", exit="N0"))
        self.assertEqual(status, 200)
        saved = bridge.load()
        cfg = bridge.config(saved["nodes"], 0, bridge.freeport(), "PROXY", saved["lines"], channels=saved["channels"])
        self.assertIn("DOMAIN-SUFFIX,gemini.google.com,N1", cfg["rules"])
        self.assertIn("DOMAIN-SUFFIX,aistudio.google.com,N1", cfg["rules"])
        self.assertIn("DOMAIN-SUFFIX,youtube.com,N0", cfg["rules"])
        # Removing node 0 should shift Gemini exit from N1 -> N0
        await self.request(dict(cmd="remove", i=0))
        saved2 = bridge.load()
        gem = next(c for c in saved2["channels"] if c["id"] == "gemini")
        self.assertEqual(gem["exit"], "N0")

    async def test_cross_version_replace_event_and_instance_stamp(self):
        import wing
        bridge.write_instance_stamp(mode="desktop", build_hash="aabbcc112233", root="c:\\old")
        stamp = bridge.read_instance_stamp()
        self.assertEqual(stamp["hash"], "aabbcc112233")
        self.assertEqual(stamp["activeMode"], "")
        bridge.update_instance_mode("system")
        self.assertEqual(bridge.read_instance_stamp()["activeMode"], "system")

        other = dict(stamp, pid=stamp["pid"] + 99999)
        self.assertFalse(wing._is_different_build(other, "aabbcc112233", "c:\\old"))
        self.assertTrue(wing._is_different_build(other, "ddeeff445566", "c:\\new"))
        self.assertTrue(wing._is_different_build(dict(other, hash=""), "", "c:\\new"))
        self.assertFalse(wing._is_different_build(stamp, "ddeeff445566", "c:\\new"))

        bridge.clear_instance_stamp()
        self.assertIsNone(bridge.read_instance_stamp())

        if bridge.WINDOWS:
            import os
            ev_name = f"Local\\HarborWingReplaceTest_{os.getpid()}"
            p = panel.Panel(self.web.service)
            task = asyncio.create_task(panel.reopen(p, lambda: asyncio.sleep(0), replace_event=ev_name))
            try:
                await asyncio.sleep(0.1)
                k = bridge.ct.windll.kernel32
                k.OpenEventW.restype = bridge.ct.c_void_p
                ev = k.OpenEventW(2, False, ev_name)
                self.assertTrue(ev)
                k.SetEvent(bridge.ct.c_void_p(ev))
                k.CloseHandle(bridge.ct.c_void_p(ev))
                await asyncio.wait_for(p.closed.wait(), 2)
                self.assertTrue(p.closed.is_set())
            finally:
                p.closed.set()
                await asyncio.gather(task, return_exceptions=True)
