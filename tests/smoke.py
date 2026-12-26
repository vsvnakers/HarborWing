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
    assert Path(bridge.binary()).parent==root_dir
    assert all(Path(x).resolve().is_relative_to(root_dir) for x in sys.path)
    async def check():
        root=tk.Tk()
        root.withdraw()
        desk=app.Desk(root)
        try:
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
                    assert json.load(response)["events"][0]["event"]=="state"
            await asyncio.to_thread(query)
        finally:
            await web.close()
            await web.service.shutdown()
    asyncio.run(web_check())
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
