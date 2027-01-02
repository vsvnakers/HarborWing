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

async def launch(test=False, samples=(), silent=False):
    exe=view()
    if not exe.exists(): return False
    args=["--test"] if test else (["--silent"] if silent else [])
    proc=await aio.create_subprocess_exec(str(exe),*args,cwd=ROOT,
          stdin=aio.subprocess.PIPE,stdout=aio.subprocess.PIPE,limit=3000000)
    panel=None
    async def enable():
        try:
            await panel.listen()
            service.state()
            await panel.open()
            import messages
            service.log(messages.variants("browser",panel.origin))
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

_RUNTIME_IMAGES = {"pythonw.exe", "python.exe", "wingview.exe", "harborwing-core.exe", "mihomo.exe"}

def _find_other_runtime_pids(my_hash):
    """Find running HarborWing processes belonging to a different cached runtime hash (legacy takeover)."""
    if not bridge.WINDOWS:
        return []
    runtime_root = os.path.normcase(str((bridge.HOME / "runtime").resolve())) + os.sep
    my_folder = str(my_hash or "").strip().lower()
    me = os.getpid()
    found = []
    try:
        kernel = ct.windll.kernel32
        class PROCESSENTRY32W(ct.Structure):
            _fields_ = [
                ("dwSize", ct.c_uint32), ("cntUsage", ct.c_uint32), ("th32ProcessID", ct.c_uint32),
                ("th32DefaultHeapID", ct.c_size_t), ("th32ModuleID", ct.c_uint32), ("cntThreads", ct.c_uint32),
                ("th32ParentProcessID", ct.c_uint32), ("pcPriClassBase", ct.c_long), ("dwFlags", ct.c_uint32),
                ("szExeFile", ct.c_wchar * 260),
            ]
        kernel.CreateToolhelp32Snapshot.restype = ct.c_void_p
        kernel.OpenProcess.restype = ct.c_void_p
        snap = kernel.CreateToolhelp32Snapshot(0x2, 0)
        if not snap or snap == ct.c_void_p(-1).value:
            return []
        try:
            entry = PROCESSENTRY32W()
            entry.dwSize = ct.sizeof(PROCESSENTRY32W)
            ok = kernel.Process32FirstW(ct.c_void_p(snap), ct.byref(entry))
            buf = ct.create_unicode_buffer(1024)
            while ok:
                pid = int(entry.th32ProcessID)
                name = str(entry.szExeFile).lower()
                if pid != me and name in _RUNTIME_IMAGES:
                    h = kernel.OpenProcess(0x1000, False, pid)
                    if h:
                        try:
                            size = ct.c_uint32(len(buf))
                            if kernel.QueryFullProcessImageNameW(ct.c_void_p(h), 0, buf, ct.byref(size)):
                                full = os.path.normcase(buf.value)
                                if full.startswith(runtime_root):
                                    sub = full[len(runtime_root):].split(os.sep, 1)[0]
                                    if sub and sub != my_folder:
                                        found.append(pid)
                        finally:
                            kernel.CloseHandle(ct.c_void_p(h))
                ok = kernel.Process32NextW(ct.c_void_p(snap), ct.byref(entry))
        finally:
            kernel.CloseHandle(ct.c_void_p(snap))
    except Exception:
        return []
    return found


def _terminate_pids(pids, my_hash):
    if not bridge.WINDOWS or not pids:
        return
    kernel = ct.windll.kernel32
    kernel.OpenProcess.restype = ct.c_void_p
    for pid in pids:
        try:
            h = kernel.OpenProcess(0x1001, False, int(pid))
            if h:
                try:
                    # A process ID from the old runtime snapshot could now belong to another app.
                    image = ct.create_unicode_buffer(1024)
                    size = ct.c_uint32(len(image))
                    if not kernel.QueryFullProcessImageNameW(ct.c_void_p(h), 0, image, ct.byref(size)):
                        continue
                    path = Path(image.value).resolve()
                    if (path.parent.parent == (bridge.HOME / "runtime").resolve()
                            and path.parent.name.lower() != my_hash.lower()
                            and path.name.lower() in _RUNTIME_IMAGES):
                        kernel.TerminateProcess(ct.c_void_p(h), 0)
                finally:
                    kernel.CloseHandle(ct.c_void_p(h))
        except Exception:
            pass


def _is_different_build(stamp, my_hash, my_root):
    if isinstance(stamp, dict) and stamp.get("pid") != os.getpid():
        old_hash = str(stamp.get("hash") or "").strip().lower()
        old_root = str(stamp.get("root") or "").strip().lower()
        if my_hash and old_hash:
            return old_hash != my_hash.lower()
        if old_root:
            return old_root != my_root.lower()
    return False


def _wait_acquire_mutex(kernel, attempts=35, delay=0.12):
    import time as _t
    for _ in range(attempts):
        _t.sleep(delay)
        m2 = kernel.CreateMutexW(None, False, "Local\\HarborWingDesktop")
        if m2 and kernel.GetLastError() != 183:
            return m2
        if m2:
            kernel.CloseHandle(ct.c_void_p(m2))
    return None


def main():
    bridge.raise_fd_limit()
    if "--run-app" in sys.argv[1:]:
        idx=sys.argv.index("--run-app")
        if idx+1<len(sys.argv):
            import apphost
            apphost.launch_now(sys.argv[idx+1])
        return
    web="--web" in sys.argv[1:]
    silent="--silent" in sys.argv[1:]
    if web and not bridge.WINDOWS:
        aio.run(run_web())
        return
    if bridge.WINDOWS and (web or view().is_file()):
        kernel=ct.windll.kernel32
        kernel.CreateMutexW.restype=ct.c_void_p
        kernel.OpenEventW.restype=ct.c_void_p
        my_hash=os.getenv("HARBORWING_BUILD_HASH","").strip()
        my_root=str(ROOT.resolve()).lower()
        mutex=kernel.CreateMutexW(None,False,"Local\\HarborWingDesktop")
        if kernel.GetLastError()==183:
            stamp=bridge.read_instance_stamp()
            diff_build=_is_different_build(stamp,my_hash,my_root)
            legacy_pids=[]
            if not diff_build and stamp is None:
                legacy_pids=_find_other_runtime_pids(my_hash)
                if legacy_pids:
                    diff_build=True
            if diff_build:
                prev_mode=(stamp or {}).get("activeMode","") or ("system" if bridge.BACKUP.exists() else "")
                kernel.CloseHandle(ct.c_void_p(mutex))
                mutex=None
                ev=kernel.OpenEventW(2,False,"Local\\HarborWingReplace")
                if ev:
                    kernel.SetEvent(ct.c_void_p(ev))
                    kernel.CloseHandle(ct.c_void_p(ev))
                    mutex=_wait_acquire_mutex(kernel,attempts=38,delay=0.12)
                if not mutex:
                    pids=legacy_pids or _find_other_runtime_pids(my_hash)
                    if pids:
                        _terminate_pids(pids, my_hash)
                        mutex=_wait_acquire_mutex(kernel,attempts=25,delay=0.12)
                if not mutex:
                    ct.windll.user32.MessageBoxW(None,"旧版 HarborWing 正在退出，请稍后再试","HarborWing",0)
                    return
                if prev_mode in ("system","local","follow","tun"):
                    os.environ["HARBORWING_RESUME_MODE"]=prev_mode
            elif silent:
                kernel.CloseHandle(ct.c_void_p(mutex))
                return
            elif not web:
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
                    mutex=_wait_acquire_mutex(kernel,attempts=40,delay=0.15)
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
        bridge.write_instance_stamp(mode="web" if web else "desktop",build_hash=my_hash,root=my_root)
        try:
            if web:
                aio.run(run_web())
                return
            if aio.run(launch(silent=silent)): return
        finally:
            bridge.clear_instance_stamp()
            if mutex: kernel.CloseHandle(ct.c_void_p(mutex))
    from app import main as classic
    classic()

if __name__=="__main__": main()
