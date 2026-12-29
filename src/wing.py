"""Shared desktop and browser entry points."""
import asyncio as aio
import ctypes as ct
import json
import os
from pathlib import Path
import sys
import subprocess

import bridge
from service import Service,ROOT
from panel import Panel, reopen, run_web

def view():
    file=ROOT/"WingView.exe"
    return file if file.exists() else ROOT/"build/view/WingView.exe"

async def launch(test=False, samples=()):
    exe=view()
    if not exe.exists(): return False
    proc=await aio.create_subprocess_exec(str(exe),*(["--test"] if test else []),cwd=ROOT,
          stdin=aio.subprocess.PIPE,stdout=aio.subprocess.PIPE,limit=3000000)
    panel=None
    async def enable():
        try:
            await panel.listen()
            service.state()
            await panel.open()
            service.log("浏览器控制台 · "+panel.origin+" · 连接后关闭窗口仍在后台运行")
        except (ValueError, OSError, RuntimeError):
            service.log("无法打开管理页，请检查默认浏览器和管理端口","error")

    def send(value):
        if panel and panel.server: panel.publish(value)
        if proc.returncode is None and not proc.stdin.is_closing():
            proc.stdin.write((json.dumps(value,ensure_ascii=False)+"\n").encode())
    service=None
    passed=False
    try:
        while raw:=await proc.stdout.readline():
            msg=json.loads(raw)
            op=msg.get("cmd")
            if test and op in ("testError","viewError"): raise RuntimeError(msg)
            if op=="viewError": return False
            if op=="ready":
                if test and sys.stdout: print("Native tray registered:",msg.get("tray"))
                service=Service(send)
                if test:
                    if samples:
                        for item in samples: send(item)
                    else: service.state()
                else:
                    panel=Panel(service)
                    service.task(service.loop())
                    def handoff_desktop():
                        if proc.returncode is not None:
                            panel.closed.set()
                    service.task(reopen(panel,enable,handoff_desktop))
                    async def wait_quit():
                        await panel.closed.wait()
                        proc.stdin.close()
                    service.task(wait_quit())
            elif op=="passed" and test: passed=True
            elif op=="quit" and not test:
                if panel: panel.closed.set()
            elif service and not test:
                service.task(enable() if op=='web' else service.execute(msg))
        result=await proc.wait()
        if result==0 and panel and panel.active_recently():
            await panel.closed.wait()
            return True
        return result==0 and (passed if test else service is not None)
    finally:
        proc.stdin.close()
        if panel: await panel.close()
        if service: await service.shutdown()
        if proc.returncode is None:
            try: await aio.wait_for(proc.wait(),3)
            except TimeoutError:
                proc.terminate()
                await proc.wait()

def main():
    bridge.raise_fd_limit()
    if "--run-app" in sys.argv[1:]:
        idx=sys.argv.index("--run-app")
        if idx+1<len(sys.argv):
            import apphost
            apphost.launch_now(sys.argv[idx+1])
        return
    web="--web" in sys.argv[1:]
    if web and not bridge.WINDOWS:
        aio.run(run_web())
        return
    if bridge.WINDOWS and (web or view().is_file()):
        kernel=ct.windll.kernel32
        kernel.CreateMutexW.restype=ct.c_void_p
        kernel.OpenEventW.restype=ct.c_void_p
        mutex=kernel.CreateMutexW(None,False,"Local\\HarborWingDesktop")
        if kernel.GetLastError()==183:
            if not web:
                ev=kernel.OpenEventW(2,False,"Local\\HarborWingRestore")
                if ev:
                    kernel.SetEvent(ct.c_void_p(ev))
                    kernel.CloseHandle(ct.c_void_p(ev))
                    kernel.CloseHandle(ct.c_void_p(mutex))
                    return
                ev=kernel.OpenEventW(2,False,"Local\\HarborWingOpenDesktop")
                if ev:
                    kernel.SetEvent(ct.c_void_p(ev))
                    kernel.CloseHandle(ct.c_void_p(ev))
                    kernel.CloseHandle(ct.c_void_p(mutex))
                    mutex=None
                    import time as _t
                    for _ in range(40):
                        _t.sleep(0.15)
                        m2=kernel.CreateMutexW(None,False,"Local\\HarborWingDesktop")
                        if m2 and kernel.GetLastError()!=183:
                            mutex=m2
                            break
                        if m2: kernel.CloseHandle(ct.c_void_p(m2))
                    if not mutex:
                        ct.windll.user32.MessageBoxW(None,"后台网页服务正在退出，请稍后再试","HarborWing",0)
                        return
                else:
                    ev=kernel.OpenEventW(2,False,"Local\\HarborWingWeb")
                    if ev:
                        kernel.SetEvent(ct.c_void_p(ev))
                        kernel.CloseHandle(ct.c_void_p(ev))
                    else: ct.windll.user32.MessageBoxW(None,"工作台已在运行","HarborWing",0)
                    kernel.CloseHandle(ct.c_void_p(mutex))
                    return
            else:
                ev=None
                for name in ("Local\\HarborWingWeb","Local\\HarborWingRestore"):
                    ev=kernel.OpenEventW(2,False,name)
                    if ev: break
                if ev:
                    kernel.SetEvent(ct.c_void_p(ev))
                    kernel.CloseHandle(ct.c_void_p(ev))
                else: ct.windll.user32.MessageBoxW(None,"工作台已在运行","HarborWing",0)
                kernel.CloseHandle(ct.c_void_p(mutex))
                return
        try:
            if web:
                aio.run(run_web())
                return
            if aio.run(launch()): return
        finally:
            if mutex: kernel.CloseHandle(ct.c_void_p(mutex))
    from app import main as classic
    classic()

if __name__=="__main__": main()
