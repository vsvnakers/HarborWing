"""Isolated Windows user configuration, proxy rollback and the Mihomo adapter."""
import asyncio as aio
import ctypes as ct
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import tempfile
from urllib import request, parse
import shutil
from filters import parse_rules, compile_rules
WINDOWS=os.name=="nt"
if WINDOWS: import winreg

HOME=(Path(os.environ["LOCALAPPDATA"]) if WINDOWS else Path(os.getenv("XDG_CONFIG_HOME") or Path.home()/".config"))/"HarborWing"
HOME.mkdir(exist_ok=True,parents=True,mode=0o700)
STATE=HOME/"profile.bin"
BACKUP=HOME/"wininet.json"
KEY=r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"

class Blob(ct.Structure):
    _fields_=[("size",ct.c_uint32),("data",ct.c_void_p)]

def protect(data,encrypt=True):
    if not WINDOWS: return data
    buffer=ct.create_string_buffer(data)
    src=Blob(len(data),ct.addressof(buffer))
    out=Blob()
    func=ct.windll.crypt32.CryptProtectData if encrypt else ct.windll.crypt32.CryptUnprotectData
    if not func(ct.byref(src),None,None,None,None,1,ct.byref(out)):
        raise ct.WinError()
    try: return ct.string_at(out.data,out.size)
    finally: ct.windll.kernel32.LocalFree(ct.c_void_p(out.data))

def save(data):
    payload=protect(json.dumps(data).encode())
    tmp=STATE.with_suffix("."+secrets.token_hex(10)+".tmp")
    fd=os.open(tmp,os.O_WRONLY|os.O_CREAT|os.O_EXCL|getattr(os,"O_BINARY",0),0o600)
    try:
        with os.fdopen(fd,"wb") as output:
            output.write(payload)
        tmp.replace(STATE)
    finally:
        tmp.unlink(missing_ok=True)

def load():
    if STATE.exists(): return json.loads(protect(STATE.read_bytes(),False))
    old=HOME/"settings.json"
    return json.loads(old.read_text(encoding="utf8")) if old.exists() else {}

def read(key,name):
    try: return list(winreg.QueryValueEx(key,name))
    except FileNotFoundError: return None

def write(key,name,value):
    if value is None:
        if read(key,name) is not None: winreg.DeleteValue(key,name)
    else: winreg.SetValueEx(key,name,0,value[1],value[0])

def refresh():
    for flag in (39,37):
        if not ct.windll.wininet.InternetSetOptionW(None,flag,None,0): raise ct.WinError()

def system_on(port):
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER,KEY,0,winreg.KEY_READ|winreg.KEY_SET_VALUE) as k:
        if BACKUP.exists(): raise RuntimeError("请先恢复上次的系统代理")
        if (read(k,"AutoConfigURL") or [""])[0]: raise RuntimeError("检测到 PAC，请先自行处理自动配置")
        new={"ProxyServer":[f"127.0.0.1:{port}",winreg.REG_SZ],"ProxyEnable":[1,winreg.REG_DWORD]}
        old={name:read(k,name) for name in new}
        with BACKUP.open("x") as f: json.dump([old,new],f)
        for name,value in new.items(): write(k,name,value)
        refresh()

def restore():
    if not BACKUP.exists(): return
    old,new=json.loads(BACKUP.read_text())
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER,KEY,0,winreg.KEY_READ|winreg.KEY_SET_VALUE) as k:
        if all(read(k,n) in (v,old[n]) for n,v in new.items()):
            for name,value in old.items(): write(k,name,value)
            refresh()
        else:
            BACKUP.replace(HOME/"wininet-conflict.json")
            raise RuntimeError("系统代理已被其他程序修改，未覆盖。原设置见 wininet-conflict.json")
    BACKUP.unlink()

def binary():
    explicit=os.getenv("HARBORWING_CORE")
    if explicit:
        exe=Path(explicit).expanduser().resolve()
        if exe.is_file(): return str(exe)
        raise RuntimeError("请检查 HARBORWING_CORE 指向的文件")
    if not WINDOWS:
        path=shutil.which("mihomo")
        if path: return path
        raise RuntimeError("请安装 mihomo 或设置 HARBORWING_CORE")
    programs=Path(os.environ["ProgramFiles"])
    root=Path(__file__).resolve().parents[1]
    bundled=root/"tools"/"mihomo.exe"
    if bundled.is_file(): return str(bundled)
    for base in dict.fromkeys((programs, Path(root.anchor)/programs.name)):
        for exe in (base/"Mihomo"/"mihomo.exe",*base.glob("*Verge/verge-mihomo.exe")):
            if exe.is_file(): return str(exe)
    raise RuntimeError("未找到内核，请设置 HARBORWING_CORE 为 mihomo.exe 的路径")

def freeport():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1",0))
        return sock.getsockname()[1]

def config(nodes,selected,port,default,lines,tun=False):
    if default not in ("PROXY","DIRECT","BLOCK"): raise ValueError("未知默认出口")
    if not nodes and (default=="PROXY" or any(a=="PROXY" for _,a,_ in parse_rules(lines))):
        raise ValueError("请先选择节点")
    proxies=[dict(node,name=f"N{i}") for i,node in enumerate(nodes)]
    actions={"BLOCK":"REJECT","DIRECT":"DIRECT","PROXY":f"N{selected}"}
    if nodes and not 0<=selected<len(nodes): raise ValueError("请选择节点")
    if any(n["port"]==port and n["server"] in ("localhost","127.0.0.1") for n in nodes):
        raise ValueError("节点不能指向本地监听")
    rules=compile_rules(lines,actions)
    data={"mode":"rule","find-process-mode":"always","allow-lan":False,"bind-address":"127.0.0.1","ipv6":False,
          "log-level":"warning","proxies":proxies,"rules":rules+["MATCH,"+actions[default]],
          "profile":{"store-selected":False,"store-fake-ip":False}}
    if port: data["mixed-port"]=port
    if tun:
        data["tun"]={"enable":True,"device":"HarborWing","stack":"mixed","auto-route":True,
                     "auto-detect-interface":True,"dns-hijack":["any:53","tcp://any:53"]}
        data["dns"]={"enable":True,"ipv6":False,"enhanced-mode":"fake-ip",
                     "fake-ip-range":"198.18.0.1/16","nameserver":["system"]}
    return data

def attach_job(pid):
    """Terminate our own child when the last job handle closes, including GUI crashes."""
    dll=ct.windll.kernel32
    dll.CreateJobObjectW.restype=ct.c_void_p
    dll.OpenProcess.restype=ct.c_void_p
    job=ct.c_void_p(dll.CreateJobObjectW(None,None))
    if not job: raise ct.WinError()
    # JOBOBJECT_EXTENDED_LIMIT_INFORMATION, flags follow two LARGE_INTEGER fields.
    limits=ct.create_string_buffer(144 if ct.sizeof(ct.c_void_p)==8 else 112)
    ct.c_uint32.from_buffer(limits,16).value=0x2000
    process=ct.c_void_p(dll.OpenProcess(0x0101,False,pid))
    try:
        if not process or not dll.SetInformationJobObject(job,9,limits,len(limits)) or not dll.AssignProcessToJobObject(job,process):
            raise ct.WinError()
        return job
    except Exception:
        dll.CloseHandle(job)
        raise
    finally:
        if process: dll.CloseHandle(process)

class Core:
    def __init__(self):
        self.proc=None
        self.job=None
        self.tun=False
        self.secret=secrets.token_hex(32)
        self.api=freeport()

    def call(self,path,timeout=2):
        req=request.Request(f"http://127.0.0.1:{self.api}/"+path,headers={"Authorization":"Bearer "+self.secret})
        with request.build_opener(request.ProxyHandler({})).open(req,timeout=timeout) as r:
            return json.load(r)

    async def start(self,data):
        if "tun" in data and not WINDOWS: raise RuntimeError("Linux 版当前只提供普通用户模式")
        if "tun" in data and not ct.windll.shell32.IsUserAnAdmin():
            raise RuntimeError("TUN 需要以管理员身份运行 Start.cmd")
        exe=binary()
        while self.api==data.get("mixed-port"): self.api=freeport()
        data=dict(data,secret=self.secret,**{"external-controller":f"127.0.0.1:{self.api}"})
        self.folder=tempfile.TemporaryDirectory(prefix="hw-run-")
        profile=Path(self.folder.name)/"runtime.json"
        try:
            profile.write_text(json.dumps(data),encoding="utf8")
            self.proc=await aio.create_subprocess_exec(exe,"-d",self.folder.name,"-f",str(profile),
                stdin=aio.subprocess.DEVNULL,stdout=aio.subprocess.PIPE,stderr=aio.subprocess.STDOUT,
                creationflags=subprocess.CREATE_NO_WINDOW if WINDOWS else 0)
            self.job=attach_job(self.proc.pid) if WINDOWS else None
            self.tun="tun" in data
            self.errors=[]
            self.reader=aio.create_task(self.drain())
            for _ in range(55):
                await aio.sleep(.1)
                if self.proc.returncode is not None: break
                try:
                    actual=await aio.to_thread(self.call,"configs",.4)
                    if data.get("mixed-port") and actual.get("mixed-port")!=data["mixed-port"]: break
                    if "tun" in data and ct.windll.iphlpapi.ConvertInterfaceAliasToLuid("HarborWing",ct.byref(ct.c_ulonglong())) != 0: continue
                    if self.errors: break
                    profile.unlink()
                    return
                except OSError: pass
            raise RuntimeError("内核启动失败，请检查节点参数、端口和 TUN 驱动")
        except BaseException:
            await self.stop()
            raise

    async def drain(self):
        while line:=await self.proc.stdout.readline():
            if b"level=error" in line or b"level=fatal" in line: self.errors[:]=[True]

    def disable_tun(self):
        req=request.Request(f"http://127.0.0.1:{self.api}/configs",method="PATCH",
            data=b'{"tun":{"enable":false}}',headers={"Authorization":"Bearer "+self.secret,"Content-Type":"application/json"})
        with request.build_opener(request.ProxyHandler({})).open(req,timeout=2) as r: r.read()

    async def stop(self):
        if self.proc:
            if self.tun and self.proc.returncode is None:
                try: await aio.to_thread(self.disable_tun)
                except OSError: pass
            if self.proc.returncode is None: self.proc.terminate()
            await self.proc.wait()
            if hasattr(self,"reader"): await self.reader
            self.proc=None
        if self.job:
            ct.windll.kernel32.CloseHandle(self.job)
            self.job=None
        if hasattr(self,"folder"): self.folder.cleanup()

    async def delay(self,index,target):
        path=f"proxies/N{index}/delay?"+parse.urlencode({"url":target,"timeout":5000})
        try: return (await aio.to_thread(self.call,path,7))["delay"]
        except (OSError,KeyError,ValueError): return None
