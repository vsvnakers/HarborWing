"""Packaged smoke test; all inputs and connections are local."""
import sys
import traceback
from pathlib import Path

def main():
    import asyncio
    import tkinter as tk
    import app,bridge,health,rule_ui,tray
    root_dir=Path(__file__).resolve().parent
    assert Path(sys.executable).parent==root_dir
    if (root_dir/"preview.flag").exists():
        assert bridge.HOME == root_dir/"HarborWing"/"Preview"
    import cores
    if bridge.RUST_ONLY:
        assert not (root_dir/"mihomo.exe").exists()
        assert cores.rust_binary().parent==root_dir
        assert list(cores.LABELS)==["rust"]
        for attempt in (bridge.binary,lambda: cores.create("mihomo")):
            try: attempt()
            except (RuntimeError,ValueError): pass
            else: raise AssertionError("External core accepted")
        bridge.save({"engine":"mihomo"})
    else:
        assert Path(bridge.binary()).parent==root_dir
    assert all(Path(x).resolve().is_relative_to(root_dir) for x in sys.path)
    async def check():
        root=tk.Tk()
        root.withdraw()
        desk=app.Desk(root)
        try:
            if bridge.RUST_ONLY: assert desk.engine.get()=="rust"
            desk.merge("http://127.0.0.1:8761#A\nhttp://127.0.0.1:8762#B")
            assert len(bridge.load()["nodes"])==2
            dialog=rule_ui.edit(desk)
            root.update_idletasks()
            dialog.destroy()
            desk.port.set(str(bridge.freeport()))
            desk.mode.set("本地代理")
            desk.automatic.set(True)
            await desk.toggle()
            assert desk.guard and desk.core.proc.returncode is None
            await desk.poll()
            await asyncio.to_thread(health.select,desk.core,1)
            assert desk.monitor.history.points
        finally:
            await desk.stop()
            root.destroy()
    asyncio.run(check())
    async def web_check():
        import panel, json
        from urllib import request
        web=panel.Panel()
        try:
            await web.listen(0)
            web.service.state()
            def query():
                client=request.build_opener(request.ProxyHandler({}))
                with client.open(web.origin+"/",timeout=3) as response:
                    assert b"browser.js" in response.read()
                req=request.Request(web.origin+"/api",data=b'{"cmd":"poll"}',
                    headers={"Content-Type":"application/json","Origin":web.origin,
                             "Authorization":"Bearer "+web.token})
                with client.open(req,timeout=3) as response:
                    state=json.load(response)["events"][0]
                    assert state["event"]=="state" and state["rustOnly"]==bridge.RUST_ONLY
                    if bridge.RUST_ONLY: assert state["engine"]=="rust"
            await asyncio.to_thread(query)
        finally:
            await web.close()
            await web.service.shutdown()
    asyncio.run(web_check())
    async def rust_check():
        import cores
        core=cores.RustCore()
        try:
            port=bridge.freeport()
            await core.start(bridge.config([],0,port,"DIRECT","BLOCK example.org"))
            assert (await core.request("connections"))["connections"]==[]
            metrics=await core.metrics()
            assert metrics["activeUdp"]==0 and metrics["dns"]["mode"]=="off"
            data=bytes(range(256))*257
            async def echo(reader,writer):
                try:
                    writer.write(await reader.readexactly(len(data)))
                    await writer.drain()
                finally:
                    writer.close()
            async with await asyncio.start_server(echo,"127.0.0.1",0) as server, asyncio.timeout(8):
                target=server.sockets[0].getsockname()[1]
                reader,writer=await asyncio.open_connection("127.0.0.1",port)
                try:
                    addr=f"127.0.0.1:{target}"
                    writer.write(f"CONNECT {addr} HTTP/1.1\r\nHost: {addr}\r\n\r\n".encode())
                    assert b" 200 " in await reader.readuntil(b"\r\n\r\n")
                    writer.write(data)
                    await writer.drain()
                    assert await reader.readexactly(len(data))==data
                finally:
                    writer.close()
                    await writer.wait_closed()
        finally:
            await core.stop()
    asyncio.run(rust_check())
    import wing, ranking
    if (root_dir/"wing_traffic.dll").exists():
        assert ranking.native
        assert ranking.top_rows([{"upload": i} for i in range(510)])[0]["upload"] == 509
    assert asyncio.run(asyncio.wait_for(wing.launch(True), 30))

if __name__=="__main__":
    try: main()
    except Exception:
        import ctypes
        ctypes.windll.kernel32.OutputDebugStringW(traceback.format_exc())
        if sys.stderr: traceback.print_exc()
        sys.exit(1)
