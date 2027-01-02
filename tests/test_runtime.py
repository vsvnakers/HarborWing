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
        c=dict(metadata=dict(processPath=r"Apps\demo.exe",host="demo.test",network="tcp"),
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

    async def test_jitter_and_rotating_probe_window(self):
        stats=health.NodeStats()
        for delay in (160,20,160,20):
            stats.record(0,delay)
            stats.record(1,90)
        self.assertGreater(stats.score(0,90),stats.score(1,90))
        class Core:
            async def delay(self,index,target): return 5 if index==31 else 100
        guard=health.Guard(Core(),0,32,"https://probe.example",eligible=set(range(32))-{30})
        self.assertNotEqual((await guard._scan_best(0))[2],31)
        self.assertEqual((await guard._scan_best(0))[2],31)
        self.assertIsNone(guard.stats.summary(30))

    async def test_node_stats_and_autofast(self):
        stats=health.NodeStats(window=4)
        for d in (60,None,60,None): stats.record(1,d)
        for d in (110,115,105,110): stats.record(2,d)
        s1=stats.summary(1)
        s2=stats.summary(2)
        self.assertEqual(s1["loss"],50)
        self.assertEqual(s2["loss"],0)
        # Flaky node 1 (60ms + 50% loss penalty) must score worse than stable node 2 (110ms).
        self.assertGreater(stats.score(1,60),stats.score(2,110))

        class Core:
            async def delay(self,index,target): return [220,60,110][index]
        guard=health.Guard(Core(),0,3,"https://example.org",stats=stats,auto_fast=True)
        guard.next_fast=0
        with patch.object(health,"select") as switch:
            msg=await guard.check(1000)
            self.assertIn("自动优选",msg)
            self.assertEqual(guard.active,2)
            switch.assert_called_once_with(guard.core,2)

    async def test_quick_rule_and_autostart_mocked(self):
        import service
        events=[]
        with patch.object(bridge,"load",return_value={}),patch.object(bridge,"save") as saved,patch.object(bridge,"autostart_get",return_value=False):
            svc=service.Service(events.append)
            await svc.action(dict(cmd="quickRule",action="DIRECT",target="proc:WeChat.exe"))
            self.assertTrue(svc.data["lines"].startswith("DIRECT proc:WeChat.exe"))
            saved.assert_called()
            # Duplicate quickRule stays single at top
            await svc.action(dict(cmd="quickRule",action="DIRECT",target="proc:WeChat.exe"))
            self.assertEqual(svc.data["lines"].splitlines().count("DIRECT proc:WeChat.exe"),1)
            with self.assertRaises(ValueError):
                await svc.action(dict(cmd="quickRule",action="INVALID",target="example.com"))

        fake_reg={}
        class FakeKey:
            def __init__(self, root=None, sub="", *a): self.sub=sub
            def __enter__(self): return self
            def __exit__(self,*a): return False
        def fake_read(k,name): return fake_reg.get((k.sub,name))
        def fake_write(k,name,val):
            if val is None: fake_reg.pop((k.sub,name),None)
            else: fake_reg[(k.sub,name)]=val
        if bridge.WINDOWS:
            import os, pathlib, tempfile
            with patch.object(bridge.winreg,"OpenKey",side_effect=FakeKey),\
                 patch.object(bridge,"read",side_effect=fake_read),\
                 patch.object(bridge,"write",side_effect=fake_write):
                self.assertFalse(bridge.autostart_get())
                self.assertTrue(bridge.autostart_set(True))
                self.assertTrue(bridge.autostart_get())
                self.assertIn("--silent", fake_reg[(bridge.RUN_KEY,bridge.AUTOSTART_NAME)][0])
                with tempfile.TemporaryDirectory() as td:
                    old_exe=pathlib.Path(td)/"old"/"HarborWing-Desktop.exe"
                    new_exe=pathlib.Path(td)/"new"/"HarborWing-Desktop.exe"
                    old_exe.parent.mkdir(); new_exe.parent.mkdir()
                    old_exe.write_bytes(b"MZ"); new_exe.write_bytes(b"MZ")
                    fake_reg[(bridge.RUN_KEY,bridge.AUTOSTART_NAME)]=[f'"{old_exe.resolve()}"', bridge.winreg.REG_SZ]
                    with patch.dict(os.environ, {"HARBORWING_LAUNCHER": str(new_exe)}):
                        self.assertEqual(bridge._autostart_cmd(silent=True), f'"{new_exe.resolve()}" --silent')
                        self.assertTrue(bridge.autostart_sync(silent=True))
                        self.assertEqual(fake_reg[(bridge.RUN_KEY,bridge.AUTOSTART_NAME)][0], f'"{new_exe.resolve()}" --silent')
                        self.assertFalse(bridge.autostart_sync(silent=True))
                        self.assertTrue(bridge.autostart_sync(silent=False))
                        self.assertEqual(fake_reg[(bridge.RUN_KEY,bridge.AUTOSTART_NAME)][0], f'"{new_exe.resolve()}"')
                self.assertFalse(bridge.autostart_set(False))
                self.assertFalse(bridge.autostart_get())
                self.assertFalse(bridge.autostart_sync(silent=True))

        # Enabling autostart with nodes auto-promotes startupMode from manual -> system/local
        events2=[]
        fake_on={"val": False}
        def fake_set(en, silent=True):
            fake_on["val"]=bool(en)
            fake_on["silent"]=bool(silent)
            return bool(en)
        with patch.object(bridge,"load",return_value={"nodes":[{"name":"HK1","type":"http","server":"198.51.100.1","port":8080}],"startupMode":"manual"}),\
             patch.object(bridge,"save"),\
             patch.object(bridge,"autostart_get",side_effect=lambda: fake_on["val"]),\
             patch.object(bridge,"autostart_set",side_effect=fake_set):
            svc2=service.Service(events2.append)
            await svc2.action(dict(cmd="autostart",enabled=True))
            self.assertEqual(svc2.data["startupMode"], "system" if bridge.WINDOWS else "local")
            self.assertTrue(fake_on["silent"])
            await svc2.action(dict(cmd="autostart",silent=False))
            self.assertFalse(svc2.data["autostartSilent"])
            self.assertFalse(fake_on["silent"])
            await svc2.action(dict(cmd="autostart",startupMode="local"))
            self.assertEqual(svc2.data["startupMode"], "local")
            await svc2.action(dict(cmd="autostart",startupMode="last"))
            self.assertEqual(svc2.data["startupMode"], "last")

        # StartupApproved disabled detection + unblock + smart offline-to-online boot + lastActiveMode
        import inherit
        if bridge.WINDOWS:
            app_reg={bridge.AUTOSTART_NAME: (bytes([3]+[0]*11), bridge.winreg.REG_BINARY)}
            with patch.object(bridge.winreg,"OpenKey",return_value=FakeKey()),\
                 patch.object(bridge,"read",side_effect=lambda k,n: app_reg.get(n)),\
                 patch.object(bridge,"write",side_effect=lambda k,n,v: app_reg.pop(n,None) if v is None else app_reg.__setitem__(n,v)):
                self.assertFalse(bridge.autostart_approved())
                self.assertTrue(bridge.autostart_unblock())
                self.assertTrue(bridge.autostart_approved())
            with patch.object(bridge,"_run_schtasks_elevated",return_value=True) as run_task,\
                 patch.object(bridge,"autostart_set") as set_run,\
                 patch.object(bridge,"autostart_elevated_get",return_value=True):
                self.assertTrue(bridge.autostart_elevated_set(True, silent=True))
                run_task.assert_called_once()
                set_run.assert_called_once_with(False)
                run_task.reset_mock()
                self.assertFalse(bridge.autostart_elevated_set(False))
                run_task.assert_called_once()

        # Smart silent boot: waits when offline -> defers to _pending_boot_mode -> auto-starts on resume
        events3=[]
        import pathlib, tempfile
        with tempfile.TemporaryDirectory() as td3:
            tmp_home=pathlib.Path(td3)
            with patch.object(bridge,"HOME",tmp_home),\
                 patch.object(bridge,"BACKUP",tmp_home/"wininet.json"),\
                 patch.object(bridge,"load",return_value={"startupMode":"last","lastActiveMode":"local"}),\
                 patch.object(bridge,"save"),\
                 patch.object(bridge,"autostart_get",return_value=False),\
                 patch.object(bridge,"autostart_elevated_get",return_value=False),\
                 patch.object(bridge,"autostart_sync",return_value=False),\
                 patch.object(inherit,"network_ready",return_value=False) as net_ok,\
                 patch.dict(os.environ,{"HARBORWING_SILENT_BOOT":"1"}):
                svc3=service.Service(events3.append)
                svc3._boot_net_timeout=0.01
                with patch.object(svc3,"execute",new_callable=AsyncMock) as exec_mock:
                    await svc3.startup()
                    exec_mock.assert_not_awaited()
                    self.assertEqual(svc3._pending_boot_mode,"local")
                    net_ok.return_value=True
                    svc3._last_resume=0.0
                    await svc3.action(dict(cmd="resume"))
                    exec_mock.assert_awaited_once_with(dict(cmd="start",mode="local"))
                    self.assertEqual(svc3._pending_boot_mode,"")

    async def test_appearance_presets_and_custom_wallpaper(self):
        import pathlib, tempfile, service
        tiny_png="data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg=="
        with tempfile.TemporaryDirectory() as td:
            root=pathlib.Path(td)
            pref=root/"appearance.txt"
            app_file=root/"appearance.json"
            wp_file=root/"wallpaper.img"
            events=[]
            with patch.object(service,"PREF",pref),\
                 patch.object(service,"APPEARANCE_FILE",app_file),\
                 patch.object(service,"WALLPAPER_FILE",wp_file),\
                 patch.object(bridge,"load",return_value={}),\
                 patch.object(bridge,"autostart_get",return_value=False):
                svc=service.Service(events.append)
                await svc.action(dict(cmd="appearance",style="aurora",bgPreset="mesh",radius="round",bgOpacity=72,bgBlur=12,cardOpacity=78))
                self.assertEqual(svc.appearance["style"],"aurora")
                self.assertEqual(svc.appearance["bgPreset"],"mesh")
                self.assertEqual(svc.appearance["radius"],"round")
                self.assertEqual(svc.appearance["bgOpacity"],72)

                # Valid PNG wallpaper upload
                await svc.action(dict(cmd="appearance",bgData=tiny_png))
                self.assertTrue(wp_file.is_file())
                self.assertTrue(svc.appearance["hasBg"])
                self.assertEqual(svc.appearance["bgPreset"],"custom")
                self.assertTrue(any(e.get("event")=="wallpaper" and e.get("data")==tiny_png for e in events))

                # Reload into a new Service instance preserves style & wallpaper
                events2=[]
                svc2=service.Service(events2.append)
                self.assertEqual(svc2.appearance["style"],"aurora")
                self.assertTrue(svc2.appearance["hasBg"])
                self.assertEqual(svc2.wallpaper_uri,tiny_png)

                # Reject spoofed magic bytes and disallowed SVG data URI
                with self.assertRaises(ValueError):
                    await svc2.action(dict(cmd="appearance",bgData="data:image/png;base64,aGVsbG8="))
                with self.assertRaises(ValueError):
                    await svc2.action(dict(cmd="appearance",bgData="data:image/svg+xml;base64,PHN2Zz48L3N2Zz4="))
                with self.assertRaises(ValueError):
                    await svc2.action(dict(cmd="appearance",style="nonexistent"))

                # Clear and reset remove wallpaper cleanly
                await svc2.action(dict(cmd="appearance",clearBg=True))
                self.assertFalse(wp_file.exists())
                self.assertFalse(svc2.appearance["hasBg"])
                self.assertEqual(svc2.appearance["bgPreset"],"none")
                await svc2.action(dict(cmd="appearance",reset=True))
                self.assertEqual(svc2.appearance["style"],"harbor")

    async def test_multi_node_and_region_routing(self):
        import filters, service, cores
        sample_nodes=[
            {"name":"🇭🇰 香港-01","type":"http","server":"127.0.0.1","port":10001},
            {"name":"🇯🇵 日本-东京-01","type":"http","server":"127.0.0.1","port":10002},
            {"name":"🇯🇵 日本-大阪-02","type":"http","server":"127.0.0.1","port":10003},
            {"name":"🇺🇸 美国-洛杉矶","type":"http","server":"127.0.0.1","port":10004},
            {"name":"Focus-Desktop-Test","type":"http","server":"127.0.0.1","port":10005},
        ]
        # Verify region detection and word-boundary protection (Focus != US, Desktop != DE)
        regs={r["code"]:r["indices"] for r in filters.available_regions(sample_nodes)}
        self.assertEqual(regs,{"HK":[0],"JP":[1,2],"US":[3]})
        self.assertIsNone(filters.node_region("Focus-Desktop-Test"))

        # Verify stability-weighted region selection picks Osaka (95ms, 0% loss) over Tokyo (50ms, 50% loss)
        stats=health.NodeStats(window=4)
        for d in (50,None,50,None): stats.record(1,d)
        for d in (95,95,95,95): stats.record(2,d)
        delays={0:30,1:50,2:95,3:160}
        self.assertEqual(filters.resolve_region("JP",sample_nodes,delays=delays,stats=stats),2)

        # Verify config compilation for N<idx>, REGION:<CODE>, and channels
        chs=[{"id":"gemini","name":"Gemini","preset":"gemini","domains":"","exit":"REGION:US","enabled":True}]
        lines="REGION:JP youtube.com\nN0 bilibili.com\nREGION:US proc:Discord.exe"
        cfg=bridge.config(sample_nodes,0,bridge.freeport(),"DIRECT",lines,channels=chs,delays=delays,stats=stats)
        self.assertIn("DOMAIN-SUFFIX,gemini.google.com,N3",cfg["rules"])
        self.assertIn("DOMAIN-SUFFIX,youtube.com,N2",cfg["rules"])
        self.assertIn("DOMAIN-SUFFIX,bilibili.com,N0",cfg["rules"])
        self.assertIn("PROCESS-NAME,Discord.exe,N3",cfg["rules"])

        # Verify human-readable preview_detail
        p_ch=filters.preview_detail(lines,"https://gemini.google.com/app","DIRECT",channels=chs,nodes=sample_nodes,delays=delays,stats=stats)
        self.assertIn("美国-洛杉矶",p_ch)
        self.assertIn("Gemini 频道",p_ch)
        p_reg=filters.preview_detail(lines,"https://www.youtube.com/watch","DIRECT",channels=chs,nodes=sample_nodes,delays=delays,stats=stats)
        self.assertIn("日本-大阪-02",p_reg)

        # Verify Service quickRule & node removal re-indexing
        with patch.object(bridge,"load",return_value={}),patch.object(bridge,"save"),patch.object(bridge,"autostart_get",return_value=False):
            svc=service.Service(lambda *_:None)
            svc.data["nodes"]=[dict(n) for n in sample_nodes]
            svc.data["lines"]="N0 first.test\nN2 third.test\nREGION:JP yt.test"
            await svc.action(dict(cmd="quickRule",action="REGION:US",target="openai.com"))
            self.assertTrue(svc.data["lines"].startswith("REGION:US openai.com"))
            await svc.action(dict(cmd="remove",i=0))
            self.assertIn("PROXY first.test",svc.data["lines"])
            self.assertIn("N1 third.test",svc.data["lines"])
            self.assertIn("REGION:JP yt.test",svc.data["lines"])

        # Real RustCore E2E: two domains simultaneously route to two DIFFERENT upstream proxy servers!
        if cores.rust_binary():
            seen={"jp":0,"us":0}
            async def make_proxy(tag):
                async def handler(r,w):
                    try:
                        await r.readuntil(b"\r\n\r\n")
                        seen[tag]+=1
                        body=f"FROM-{tag}".encode()
                        w.write(f"HTTP/1.1 200 OK\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode()+body)
                        await w.drain()
                    finally: w.close()
                srv=await asyncio.start_server(handler,"127.0.0.1",0)
                self.addAsyncCleanup(srv.wait_closed)
                self.addCleanup(srv.close)
                return srv.sockets[0].getsockname()[1]
            p_jp=await make_proxy("jp")
            p_us=await make_proxy("us")
            e2e_nodes=[
                {"name":"🇯🇵 日本节点","type":"http","server":"127.0.0.1","port":p_jp},
                {"name":"🇺🇸 美国节点","type":"http","server":"127.0.0.1","port":p_us},
            ]
            mix=bridge.freeport()
            e2e_cfg=bridge.config(e2e_nodes,0,mix,"DIRECT","REGION:JP alpha.test\nN1 beta.test")
            core=cores.RustCore()
            self.addAsyncCleanup(core.stop)
            await core.start(e2e_cfg)
            async def fetch(host):
                r,w=await asyncio.open_connection("127.0.0.1",mix)
                w.write(f"GET http://{host}/ HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode())
                await w.drain()
                data=await asyncio.wait_for(r.read(2048),5)
                w.close(); await w.wait_closed()
                return data
            r1=await fetch("alpha.test")
            r2=await fetch("beta.test")
            self.assertIn(b"FROM-jp",r1)
            self.assertIn(b"FROM-us",r2)
            self.assertEqual((seen["jp"],seen["us"]),(1,1))

    async def test_rust_per_request_fallback_and_host_cooldown(self):
        import cores
        if not cores.rust_binary():
            self.skipTest("Rust core not built")
        counts={"us1_blocked":0,"us1_ok":0,"us2":0,"jp":0}

        async def make_connect_proxy(tag, fail_host=None):
            async def handler(r,w):
                try:
                    head=await r.readuntil(b"\r\n\r\n")
                    first=head.splitlines()[0].decode("ascii","ignore")
                    if fail_host and fail_host in first:
                        counts["us1_blocked"]+=1
                        w.write(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
                        await w.drain()
                        return
                    if tag=="us1": counts["us1_ok"]+=1
                    else: counts[tag]+=1
                    w.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    await w.drain()
                    ping=await asyncio.wait_for(r.read(64),3)
                    w.write(f"VIA-{tag}:".encode()+ping)
                    await w.drain()
                finally: w.close()
            srv=await asyncio.start_server(handler,"127.0.0.1",0)
            self.addAsyncCleanup(srv.wait_closed)
            self.addCleanup(srv.close)
            return srv.sockets[0].getsockname()[1]

        p_us1=await make_connect_proxy("us1",fail_host="blocked.test")
        p_jp=await make_connect_proxy("jp")
        p_us2=await make_connect_proxy("us2")
        pool=[
            {"name":"🇺🇸 美国-01","type":"http","server":"127.0.0.1","port":p_us1},
            {"name":"🇯🇵 日本-01","type":"http","server":"127.0.0.1","port":p_jp},
            {"name":"🇺🇸 美国-02","type":"http","server":"127.0.0.1","port":p_us2},
        ]
        mix=bridge.freeport()
        cfg=bridge.config(pool,0,mix,"PROXY","")
        cfg["fallback"]=True
        cfg["node-regions"]=["US","JP","US"]
        core=cores.RustCore()
        self.addAsyncCleanup(core.stop)
        await core.start(cfg)

        async def tunnel(host):
            r,w=await asyncio.open_connection("127.0.0.1",mix)
            w.write(f"CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\n\r\n".encode())
            await w.drain()
            resp=await asyncio.wait_for(r.readuntil(b"\r\n\r\n"),5)
            self.assertIn(b"200",resp)
            w.write(b"HI")
            await w.drain()
            body=await asyncio.wait_for(r.read(128),5)
            w.close(); await w.wait_closed()
            return body

        # 1st call to blocked.test: fails on us1 -> transparently recovers on same-region peer us2!
        b1=await tunnel("blocked.test")
        self.assertEqual(b1,b"VIA-us2:HI")
        self.assertEqual(counts["us1_blocked"],1)
        self.assertEqual(counts["us2"],1)
        self.assertEqual(counts["jp"],0)

        # 2nd call to blocked.test: skips cooling us1 immediately (0 new hits on us1!)
        b2=await tunnel("blocked.test")
        self.assertEqual(b2,b"VIA-us2:HI")
        self.assertEqual(counts["us1_blocked"],1)
        self.assertEqual(counts["us2"],2)

        # Other host (ok.test) still uses primary us1 normally!
        b3=await tunnel("ok.test")
        self.assertEqual(b3,b"VIA-us1:HI")
        self.assertEqual(counts["us1_ok"],1)

        m=await core.metrics()
        self.assertGreaterEqual(m["fallbackAttempts"],1)
        self.assertGreaterEqual(m["fallbackRecovered"],1)

    async def test_rotate_ip_diagnose_and_rule_presets(self):
        import diagnose, service
        sample_nodes=[
            {"name":"🇺🇸 美国-01","type":"http","server":"127.0.0.1","port":10001},
            {"name":"🇯🇵 日本-01","type":"http","server":"127.0.0.1","port":10002},
            {"name":"🇺🇸 美国-02","type":"http","server":"127.0.0.1","port":10003},
        ]
        # Same-region peer preferred over closer non-US index
        nxt,same=diagnose.pick_next_node(sample_nodes,0,{0:180,1:50,2:140})
        self.assertEqual((nxt,same),(2,True))

        events=[]
        with patch.object(bridge,"load",return_value={}),patch.object(bridge,"save"),patch.object(bridge,"autostart_get",return_value=False):
            svc=service.Service(events.append)
            svc.data["nodes"]=[dict(n) for n in sample_nodes]
            # Rule preset
            await svc.action(dict(cmd="rulePreset",preset="cn_smart"))
            self.assertIn("DIRECT geoip:cn",svc.data["lines"])
            self.assertEqual(svc.data["default"],"PROXY")
            await svc.action(dict(cmd="rulePreset",preset="ai_light"))
            self.assertEqual(svc.data["default"],"DIRECT")
            self.assertIn("PROXY geosite:gemini",svc.data["lines"])
            # Rotate channel
            await svc.action(dict(cmd="rotate",scope="channel",id="gemini"))
            gem=next(c for c in svc.data["channels"] if c["id"]=="gemini")
            self.assertTrue(gem["enabled"])
            self.assertEqual(gem["exit"],"N2")
            # Diagnose while stopped returns 5 structured checks with start fix
            await svc.action(dict(cmd="diagnose"))
            diag=next(e for e in events if e.get("event")=="diagnose")
            self.assertEqual(len(diag["items"]),5)
            self.assertEqual(diag["overall"],"error")
            self.assertEqual(diag["items"][0]["fix"]["op"],"start")
