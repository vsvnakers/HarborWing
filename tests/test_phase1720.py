"""Desktop selection, attribution, localization and loopback integration tests."""
import asyncio
import string
import tempfile
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, Mock, patch

import bridge
import clinic
import cores
import diagnose
import filters
import messages
import panel
import processes
import service
import traffic_history


class DesktopTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.home = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.multiple(bridge, HOME=self.home, STATE=self.home/"profile", BACKUP=self.home/"backup"))
        self.enterContext(patch.multiple(service, PREF=self.home/"prefs", APPEARANCE_FILE=self.home/"ui"))
        self.enterContext(patch.object(service.apphost, "sync_active_port"))
        self.enterContext(patch.object(service.apphost, "on_service_stop"))
        self.enterContext(patch.object(bridge, "update_instance_mode"))
        self.events = []
        self.s = service.Service(self.events.append)
        self.addAsyncCleanup(self.s.shutdown)
        self.nodes = [dict(name=name, type="http", server="127.0.0.1", port=9000+i)
                      for i, name in enumerate(("HK 01", "SG 01", "JP 01"))]
        self.s.data.update(nodes=self.nodes, port=bridge.freeport(), selected=0, lines="", default="PROXY")
        self.s.delays.update({0:15, 1:105, 2:115})
        self.group().update(enabled=True, exit="REGION:AI")

    def group(self):
        return next(c for c in self.s.data["channels"] if c["id"]=="gemini")

    async def rotate(self):
        await self.s.action(dict(cmd="rotate", scope="channel", id="gemini"))

    async def test_region_rotation_keeps_policy_and_undo_is_revision_bound(self):
        s = self.s
        with patch.object(s, "start", AsyncMock()) as start:
            for index in (2, 1):
                await self.rotate()
                self.assertEqual(self.group()["exit"], "REGION:AI")
                self.assertEqual(self.group()["regionNode"], filters.node_id(self.nodes[index]))
                self.assertEqual(s.data["selected"], 0)
            await s.action(dict(cmd="undoSelection"))
            self.assertEqual(self.group()["regionNode"], filters.node_id(self.nodes[2]))
            with self.assertRaises(ValueError):
                await s.action(dict(cmd="undoSelection"))
            with self.assertRaises(ValueError):
                await s.action(dict(cmd="select", i=1, revision=0))
            await s.action(dict(cmd="select", i=1))
            self.assertEqual(s.data["selected"], 1)
            start.assert_not_awaited()

    async def test_scoped_choice_revalidates_identity_and_eligibility(self):
        s = self.s
        args = dict(cmd="select", strategy="latency", scope="channel", id="gemini")
        await s.action(dict(args, indices=[0,2]))
        key = self.group()["regionNode"]
        reordered = [self.nodes[i] for i in (2,0,1)]
        self.assertEqual(filters.resolve_region("AI", reordered, preferred=key), 0)
        reordered[0] = dict(reordered[0], disabled=True)
        self.assertEqual(filters.resolve_region("AI", reordered, preferred=key), 2)
        with self.assertRaises(ValueError):
            await s.action(dict(args, indices=[0]))
        self.assertEqual(self.group()["regionNode"], key)
        await s.action(args)
        self.assertEqual(self.group()["regionNode"], filters.node_id(self.nodes[1]))
        for value in (None, None, 105):
            s.node_stats.record(1, value)
        await s.action(dict(args, strategy="smart"))
        self.assertEqual(self.group()["regionNode"], key)

    async def test_no_eligible_replacement_keeps_previous_choice_on_disk(self):
        await self.rotate()
        original = bridge.load()
        self.assertEqual(original["channels"], self.s.data["channels"])
        self.s.data["nodes"][1]["disabled"] = True
        with self.assertRaises(ValueError):
            await self.rotate()
        self.assertEqual(bridge.load(), original)
        self.s.data["nodes"][2]["disabled"] = True
        rules = filters.compile_channels([self.group()], {"PROXY":"N0"}, self.s.data["nodes"])
        self.assertTrue(rules and all(r.endswith(",REJECT") for r in rules))
        self.assertFalse(self.s.core)

    async def test_clinic_and_rotation_honor_compiled_route_after_new_measurement(self):
        s = self.s
        s.mode = "local"
        s.compiled_regions = s.region_choices(s.data)
        s.delays[2] = 1
        self.assertEqual(clinic._route_index(s,dict(action="REGION:AI",channel="gemini")),1)
        self.assertEqual(clinic._pick_backup_candidates(self.nodes,1,s.delays,region="AI"),[2])
        await self.rotate()
        self.assertEqual(self.group()["regionNode"],filters.node_id(self.nodes[2]))

    async def test_web_service_check_reply_is_private_and_live_views_skip_history(self):
        web = panel.Panel(self.s)
        result = await web.api(dict(cmd="serviceCheck",service="gemini"))
        self.assertEqual(result["events"][0]["reason"],"stopped")
        self.assertFalse((await web.api(dict(cmd="poll")))["events"])
        with patch.object(self.s.history,"report",side_effect=AssertionError):
            await web.api(dict(cmd="trafficLive",view="alpha",live=True))
            self.assertIn("alpha",self.s.detail_views)
            await web.api(dict(cmd="trafficIdle",view="alpha"))
            self.assertFalse(self.s.detail_views)

    async def test_stale_service_result_does_not_describe_new_route(self):
        async def request(port, key):
            self.s.route_revision += 1
            return dict(status=200)
        with patch.object(self.s,"core",object()), patch.object(clinic,"check_service",request):
            reply = await self.s.service_check("chatgpt")
            self.assertEqual(reply["reason"],"changed")
            self.assertNotIn("status",reply)

    async def test_history_intersection_and_zero_results_retain_scopes(self):
        hist = traffic_history.History(self.home)
        a,b = (filters.node_id(n) for n in self.nodes[:2])
        host = "daily-cloudcode-pa.googleapis.com"
        hist.add({a:(5,10),b:(20,90)}, 60000, details={
            (a,"antigravity",host,"Antigravity"):(5,10), (b,"cloudcode",host,"Browser"):(20,90)})
        result = hist.report(dict(hours=1,by="app"),self.nodes,60000)
        app = next(r["id"] for r in result["rows"] if r["name"]=="Antigravity")
        query = dict(hours=1,by="address",app=app,pick=host)
        result = hist.report(query,self.nodes,60000)
        self.assertEqual([(r["up"],r["down"]) for r in result["details"]],[(5,10)])
        for change in (dict(exit=b), dict(service="gemini"), dict(address="example.org")):
            empty = hist.report(dict(query,**change),self.nodes,60000)
            self.assertEqual(empty["rows"],[])
            self.assertFalse(empty["details"])
            self.assertIn(app,[r["id"] for r in empty["apps"]])
            if "exit" in change:
                self.assertIn(b,[r["id"] for r in empty["exits"]])

    def test_live_route_distinguishes_application_and_actual_exit(self):
        core = Mock()
        conn = dict(id="1", metadata=dict(host="daily-cloudcode-pa.googleapis.com",process="Antigravity"),
                    chains=["N2"], policy="AI", requested="N1",ruleIndex=3)
        core.call.return_value = dict(connections=[conn])
        def row():
            return processes.describe(core,0,{"N1":"SG","N2":"JP"})["rows"][0]
        self.assertEqual((row()["service"],row()["out"],row()["requested"]),("antigravity","JP","SG"))
        self.assertTrue(row()["fallback"])
        del conn["requested"]
        self.assertIsNone(row()["fallback"])

    async def test_five_languages_for_checks_clinic_and_runtime_notices(self):
        s = self.s
        self.group()["exit"] = "PROXY"
        s.mode = "local"
        self.enterContext(patch.object(clinic, "probe_local_network", side_effect=AssertionError))
        seen = set()
        for lang in messages.LANGUAGES:
            s.appearance["lang"] = lang
            with patch.object(diagnose.inherit, "read_system", return_value=("", "", "", False)):
                result = await diagnose.run(s)
            self.assertEqual(len(result["items"]), 5)
            s.log("分组出口 · SG 01")
            notice = self.events[-1]
            self.assertEqual(notice["translations"][lang], notice["message"])
            self.assertTrue(notice["message"].endswith("SG 01"))
            with patch.object(s,"core",object()):
                report = await clinic.diagnose_url(s, "gemini.google.com")
            self.assertEqual(report["verdict"]["code"], "ai_region_hk")
            self.assertEqual(set(report["translations"]),set(messages.LANGUAGES))
            reason = clinic.format_incidents([dict(reason="timeout")],{},lang)[0]["reasonText"]
            seen.add((result["summary"], notice["message"], report["verdict"]["title"], reason))
            if lang in ("en","ko"):
                self.assertNotRegex(str(result)+str(report["verdict"])+reason, r"[一-鿿]")
        self.assertEqual(len(seen),5)
        formatter = string.Formatter()
        for key, variants in messages.CATALOG.items():
            self.assertEqual(len(variants),5,key)
            self.assertEqual(len({tuple(sorted(v for _,v,_,_ in formatter.parse(label) if v is not None))
                                  for label in variants}),1,key)

    async def test_service_test_stays_on_listener_and_does_not_follow_redirects(self):
        for status in (200,302,401,403,429):
            reader = asyncio.StreamReader()
            reader.feed_data(b"HTTP/1.1 200 OK\r\n\r\n" + f"HTTP/1.1 {status} Result\r\n".encode())
            writer = Mock(drain=AsyncMock(),start_tls=AsyncMock())
            with patch.object(asyncio,"open_connection",return_value=(reader,writer)) as connect:
                result = await clinic.check_service(7890,"gemini")
            self.assertEqual(connect.await_args.args,("127.0.0.1",7890))
            self.assertEqual((result["stage"],result["status"]),("http",status))
            requests = [c.args[0] for c in writer.write.call_args_list]
            self.assertEqual(len(requests),2)
            self.assertTrue(requests[1].startswith(b"HEAD / "))
            self.assertNotIn(b"Authorization", b"".join(requests))
            writer.close.assert_called_once()

    @unittest.skipUnless(cores.rust_binary(),"build native/core first")
    async def test_rust_live_rotation(self):
        await self.check_live_rotation("rust")

    async def test_other_engine_live_rotation(self):
        try:
            bridge.binary()
        except RuntimeError:
            self.skipTest("second engine unavailable")
        await self.check_live_rotation("mihomo")

    async def check_live_rotation(self, engine):
        s = self.s
        seen = []

        async def relay(r,w,name):
            try:
                request = await r.readuntil(b"\r\n\r\n")
                seen.append((name, request.split()[1]))
                w.write(b"HTTP/1.1 200 OK\r\n\r\n")
                await w.drain()
                while data := await r.read(128):
                    w.write(data)
                    await w.drain()
            except (ConnectionError,asyncio.IncompleteReadError):
                pass
            finally:
                w.close()

        for n in self.nodes:
            listener = await asyncio.start_server(lambda r,w,name=n["name"]: relay(r,w,name),"127.0.0.1",0)
            self.addCleanup(listener.close)
            n["port"] = listener.sockets[0].getsockname()[1]
        s.data.update(engine=engine, automatic=False, autoFast=False)
        await s.start("local",s.data)
        async with asyncio.timeout(12):
            for i,name in enumerate(("SG 01","JP 01","SG 01")):
                if i:
                    if i==1:
                        # A faster last probe does not change an already compiled exit.
                        s.delays[2] = 1
                    await self.rotate()
                reader,writer = await asyncio.open_connection("127.0.0.1", s.port)
                try:
                    writer.write(b"CONNECT gemini.google.com:443 HTTP/1.1\r\nHost: gemini.google.com:443\r\n\r\n")
                    self.assertIn(b"200", await reader.readuntil(b"\r\n\r\n"))
                    writer.write(b"test")
                    self.assertEqual(await reader.readexactly(4),b"test")
                    self.assertEqual(seen[-1],(name,b"gemini.google.com:443"))
                    live = await asyncio.to_thread(processes.describe,s.core,s.port,s.names)
                    row = next(r for r in live["rows"] if r["host"]=="gemini.google.com")
                    self.assertIn(name,row["out"])
                    if engine=="rust":
                        self.assertIsNotNone(row["ruleIndex"])
                        self.assertFalse(row["fallback"])
                finally:
                    writer.close()
                    await writer.wait_closed()
        self.assertFalse(s.system)
        await s.stop()
