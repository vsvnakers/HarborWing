"""Isolated user configuration, proxy rollback and the Mihomo adapter."""
import asyncio as aio
import ctypes as ct
import json
import os
from pathlib import Path
import secrets
import sys
import socket
import subprocess
import tempfile
from urllib import request, parse
from urllib.error import HTTPError
import shutil
from filters import parse_rules, compile_rules, compile_channels
WINDOWS=os.name=="nt"
MAC_APP=sys.platform=="darwin" and os.getenv("HARBORWING_MAC_APP")=="1"
ROOT=Path(getattr(sys,"_MEIPASS",Path(__file__).resolve().parents[1]))
if WINDOWS: import winreg

HOME=(Path(os.environ["LOCALAPPDATA"]) if WINDOWS else Path(os.getenv("XDG_CONFIG_HOME") or Path.home()/".config"))/"HarborWing"
if MAC_APP:
    import mac_platform
    HOME=Path(os.getenv("HARBORWING_MAC_TEST_HOME") or Path.home()/"Library/Application Support/HarborWing")
if (ROOT/"preview.flag").is_file():
    HOME = HOME / "Preview"
HOME.mkdir(exist_ok=True,parents=True,mode=0o700)
RUST_ONLY=(ROOT/"rust-only.flag").is_file() or os.getenv("HARBORWING_RUST_ONLY")=="1"
STATE=HOME/("profile-rust.bin" if RUST_ONLY else "profile.bin")
BACKUP=HOME/("proxy-backup.json" if MAC_APP else "wininet.json")
KEY=r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"
RUN_KEY=r"Software\Microsoft\Windows\CurrentVersion\Run"
AUTOSTART_NAME="HarborWing"

class Blob(ct.Structure):
    _fields_=[("size",ct.c_uint32),("data",ct.c_void_p)]

def protect(data,encrypt=True):
    if MAC_APP: return mac_platform.protect(data,encrypt)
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
    if RUST_ONLY:
        # Seed once without overwriting the dual-core profile or auto-starting it.
        original=HOME/"profile.bin"
        data=json.loads(protect(original.read_bytes(),False)) if original.exists() else {}
        for source in data.get("sources", []):
            source["auto"]=False
        return dict(data,engine="rust",auto=False)
    old=HOME/"settings.json"
    return json.loads(old.read_text(encoding="utf8")) if old.exists() else {}


def _instance_path():
    return HOME / "instance.json"


def read_instance_stamp():
    try:
        p = _instance_path()
        if p.is_file():
            obj = json.loads(p.read_text(encoding="utf8"))
            if isinstance(obj, dict):
                return obj
    except Exception:
        pass
    return None


def write_instance_stamp(mode="desktop", active_mode="", build_hash="", root="", version=""):
    try:
        p = _instance_path()
        p.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "pid": os.getpid(),
            "mode": str(mode or "desktop"),
            "activeMode": str(active_mode or ""),
            "hash": str(build_hash or os.getenv("HARBORWING_BUILD_HASH", "")),
            "root": str(root or str(ROOT.resolve())).lower(),
            "version": str(version or os.getenv("HARBORWING_VERSION", "")),
        }
        tmp = p.with_suffix(".tmp")
        tmp.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf8")
        tmp.replace(p)
    except OSError:
        pass


def update_instance_mode(active_mode=""):
    cur = read_instance_stamp()
    if not cur or cur.get("pid") != os.getpid():
        return
    cur["activeMode"] = str(active_mode or "")
    try:
        p = _instance_path()
        tmp = p.with_suffix(".tmp")
        tmp.write_text(json.dumps(cur, ensure_ascii=False), encoding="utf8")
        tmp.replace(p)
    except OSError:
        pass


def clear_instance_stamp():
    try:
        cur = read_instance_stamp()
        if cur and cur.get("pid") == os.getpid():
            _instance_path().unlink(missing_ok=True)
    except OSError:
        pass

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

class ProxyOccupied(RuntimeError):
    """Another application owns the user proxy or PAC."""


def system_on(port, force=False, clean_restore=False, bypass=None, *, expected_owner=None, clear_pac=False):
    if MAC_APP: return mac_platform.system_on(port,BACKUP,bypass)
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER,KEY,0,winreg.KEY_READ|winreg.KEY_SET_VALUE) as k:
        if BACKUP.exists(): raise RuntimeError("请先恢复上次的系统代理")
        pac=str((read(k,"AutoConfigURL") or [""])[0]).strip()
        if pac and not (force and clear_pac):
            raise ProxyOccupied("检测到 PAC，请先自行处理自动配置")
        owner=str((read(k,"ProxyServer") or [""])[0]).strip() if (read(k,"ProxyEnable") or [0])[0] else ""
        if owner and (not force or (expected_owner is not None and owner!=expected_owner)):
            raise ProxyOccupied("检测到其他代理正在使用系统代理，未覆盖。请先关闭原软件的“系统代理”，或使用“跟随系统”模式。")
        new={"ProxyServer":[f"127.0.0.1:{port}",winreg.REG_SZ],"ProxyEnable":[1,winreg.REG_DWORD]}
        if pac and force and clear_pac:
            new["AutoConfigURL"]=None
        if bypass:
            new["ProxyOverride"]=[";".join(bypass),winreg.REG_SZ]
        old={name:read(k,name) for name in new}
        if clean_restore:
            # Original local proxy core was stopped during complete takeover; restoring
            # ProxyEnable=1 to its dead port would leave the user offline on stop().
            old={**old,"ProxyEnable":[0,winreg.REG_DWORD]}
            if "AutoConfigURL" in old:
                old["AutoConfigURL"]=None
        with BACKUP.open("x") as f: json.dump([old,new],f)
        try:
            for name,value in new.items(): write(k,name,value)
            refresh()
        except OSError:
            # Only roll back our own partial writes while the handle is live.
            if all(read(k,n) in (v,old[n]) for n,v in new.items()):
                for name,value in old.items(): write(k,name,value)
                BACKUP.unlink()
                refresh()
            raise

def update_system_bypass(bypass):
    """Update exceptions only while the original proxy transaction is still ours."""
    if MAC_APP: return mac_platform.update_bypass(BACKUP, bypass)
    if not WINDOWS or not BACKUP.exists():
        return
    override=[";".join(bypass or ()),winreg.REG_SZ] if bypass else None
    old,new=json.loads(BACKUP.read_text())
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER,KEY,0,winreg.KEY_READ|winreg.KEY_SET_VALUE) as k:
        if not all(read(k,n)==v for n,v in new.items()):
            return
        if "ProxyOverride" not in old:
            old["ProxyOverride"]=read(k,"ProxyOverride")
        if override is None:
            new.pop("ProxyOverride",None)
        else:
            new["ProxyOverride"]=override
        write(k,"ProxyOverride",override)
        refresh()
    tmp=BACKUP.with_suffix(".tmp")
    tmp.write_text(json.dumps([old,new]))
    tmp.replace(BACKUP)

def restore():
    if MAC_APP: return mac_platform.restore(BACKUP)
    if not BACKUP.exists(): return
    old,new=json.loads(BACKUP.read_text())
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER,KEY,0,winreg.KEY_READ|winreg.KEY_SET_VALUE) as k:
        if all(read(k,n)==v for n,v in new.items()):
            for name,value in old.items(): write(k,name,value)
            refresh()
        elif all(read(k,n)==v for n,v in old.items()):
            pass
        else:
            BACKUP.replace(HOME/"wininet-conflict.json")
            raise RuntimeError("系统代理已被其他程序修改，未覆盖。原设置见 wininet-conflict.json")
    BACKUP.unlink()

def raise_fd_limit():
    """Raise soft RLIMIT_NOFILE on macOS/Linux (macOS GUI default is 256)."""
    if WINDOWS:
        return
    try:
        import resource
        soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        cap = 65536 if hard == resource.RLIM_INFINITY else min(hard, 65536)
        for want in (cap, 10240, 4096):
            target = min(want, cap)
            if target <= soft:
                return
            try:
                resource.setrlimit(resource.RLIMIT_NOFILE, (target, hard))
                return
            except (OSError, ValueError):
                continue
    except Exception:
        pass


def _autostart_cmd():
    import sys
    launcher_exe = os.getenv("HARBORWING_LAUNCHER", "").strip()
    if launcher_exe:
        p = Path(launcher_exe)
        if p.is_file() and p.suffix.lower() == ".exe":
            return f'"{p.resolve()}"'
    if getattr(sys,"frozen",False):
        return f'"{Path(sys.executable).resolve()}"'
    root=Path(__file__).resolve().parents[1]
    launcher=root/"HarborWing.pyw"
    py=Path(sys.executable)
    pyw=py.with_name("pythonw.exe")
    exe=pyw if pyw.is_file() else py
    return f'"{exe}" "{launcher}"'

def autostart_get():
    if MAC_APP: return mac_platform.login_enabled()
    if not WINDOWS: return False
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER,RUN_KEY,0,winreg.KEY_READ) as k:
            val=read(k,AUTOSTART_NAME)
            return bool(val and val[0])
    except OSError:
        return False

def autostart_set(enabled):
    if MAC_APP: return mac_platform.set_login(enabled)
    if not WINDOWS: raise RuntimeError("当前系统不支持 Windows 开机自启")
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER,RUN_KEY,0,winreg.KEY_READ|winreg.KEY_SET_VALUE) as k:
        write(k,AUTOSTART_NAME,[_autostart_cmd(),winreg.REG_SZ] if enabled else None)
    return bool(enabled)

def binary():
    if RUST_ONLY: raise RuntimeError("单内核模式未启用外部内核")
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
    # DNS and mixed listeners may need the same number in both protocols.
    # Windows can allocate a long sequence of TCP ports inside a UDP
    # exclusion range. Scatter even the first Windows candidate so the next
    # outbound connection is less likely to claim it before the child binds.
    for attempt in range(64):
        candidate = 0 if attempt == 0 and not WINDOWS else 10000 + secrets.randbelow(55536)
        with socket.socket() as tcp, socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as udp:
            try:
                tcp.bind(("127.0.0.1",candidate))
                addr=tcp.getsockname()
                udp.bind(addr)
            except OSError as exc:
                if exc.errno not in (13, 48, 98, 10013, 10048):
                    raise
                continue
            return addr[1]
    raise OSError("无法分配本机 TCP / UDP 端口")

def config(nodes,selected,port,default,lines,tun=False,channels=(),delays=None,stats=None,rule_sources=(),strict_exits=False,bypass=(),dynamic_group=None):
    import geodata, inherit
    if default not in ("PROXY","DIRECT","BLOCK"): raise ValueError("未知默认出口")
    needs_node = default=="PROXY" or any(a not in ("DIRECT","BLOCK") for _,a,_ in parse_rules(lines)) or any(
        isinstance(ch,dict) and ch.get("enabled") and str(ch.get("exit","PROXY")) not in ("DIRECT","BLOCK")
        for ch in (channels or ())
    ) or any(
        isinstance(rs,dict) and rs.get("enabled") and str(rs.get("action","PROXY")) not in ("DIRECT","BLOCK")
        for rs in (rule_sources or ())
    )
    if not nodes and needs_node:
        raise ValueError("请先选择节点")
    proxies=[dict(node,name=f"N{i}") for i,node in enumerate(nodes)]
    actions={"BLOCK":"REJECT","DIRECT":"DIRECT","PROXY":dynamic_group or f"N{selected}"}
    if strict_exits: actions["strict_exits"]=True
    if nodes and not 0<=selected<len(nodes): raise ValueError("请选择节点")
    if any(n["port"]==port and n["server"] in ("localhost","127.0.0.1") for n in nodes):
        raise ValueError("节点不能指向本地监听")
    bp_rules=inherit.bypass_rules(";".join(bypass)) if bypass else []
    ch_rules=compile_channels(channels,actions,nodes,delays=delays,stats=stats)
    rs_rules=geodata.compile_rule_sources(rule_sources,actions,nodes,delays=delays,stats=stats)
    rules=ch_rules+compile_rules(lines,actions,nodes,delays=delays,stats=stats)+bp_rules+rs_rules
    data={"mode":"rule","find-process-mode":"always","allow-lan":False,"bind-address":"127.0.0.1","ipv6":bool(tun),
          "log-level":"warning","proxies":proxies,"rules":rules+["MATCH,"+actions[default]],
          "profile":{"store-selected":False,"store-fake-ip":False}}
    data.update({"keep-alive-idle":15, "keep-alive-interval":15})
    if strict_exits:
        import filters
        data["node-regions"]=[(filters.node_region(n.get("name")) or ("",))[0]
                              if n.get("type")!="disabled" else "" for n in nodes]
        data["ai-eligible"]=[filters.ai_eligible(n) for n in nodes]
    if port: data["mixed-port"]=port
    if tun:
        data["tun"]={"enable":True,"device":"HarborWing","stack":"mixed","auto-route":True,
                     "auto-detect-interface":True,"dns-hijack":["any:53","tcp://any:53"]}
        data["dns"]={"enable":True,"ipv6":False,"enhanced-mode":"fake-ip",
                     "fake-ip-range":"198.18.0.1/16","nameserver":["system"],
                     "fake-ip-filter":[
                         "*.lan","*.local","localhost.ptlogin2.qq.com",
                         "+.msftconnecttest.com","+.msftncsi.com",
                         "time.*.com","ntp.*.com","time.*.gov","time.*.edu.cn",
                         "+.srv.nintendo.net","+.stun.playstation.net","xbox.*.microsoft.com",
                         "+.battlenet.com.cn","+.wotgame.cn","+.wggames.cn","+.wegame.com",
                         "+.douyincdn.com","+.douyinliving.com","+.zjcdn.com","+.bytefcdnrd.com",
                         "+.bilivideo.com","+.bilivideo.cn","+.douyucdn.cn","+.msstatic.com"
                     ]}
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
        import filters, geodata
        if "tun" in data and not WINDOWS: raise RuntimeError("Linux 版当前只提供普通用户模式")
        if "tun" in data and not ct.windll.shell32.IsUserAnAdmin():
            raise RuntimeError("TUN 需要以管理员身份运行 Start.cmd")
        exe=binary()
        while self.api==data.get("mixed-port"): self.api=freeport()
        ip_tags = geodata.dat_tags("geoip")
        site_tags = geodata.dat_tags("geosite")
        rules = filters.adapt_rules_for_mihomo(data.get("rules", []), ip_tags=ip_tags, site_tags=site_tags)
        data = dict(data, rules=rules, secret=self.secret, **{"external-controller": f"127.0.0.1:{self.api}"})
        needs_dat = any(r.startswith(("GEOIP,", "GEOSITE,")) for r in rules)
        if needs_dat:
            data["geodata-mode"] = True
        self.folder=tempfile.TemporaryDirectory(prefix="hw-run-")
        profile=Path(self.folder.name)/"runtime.json"
        try:
            if needs_dat:
                for kind, (_, fname) in geodata.DAT_FILES.items():
                    src = geodata.dat_file(kind)
                    if src and src.is_file():
                        dest = Path(self.folder.name) / fname
                        try:
                            os.link(src, dest)
                        except OSError:
                            shutil.copy2(src, dest)
            profile.write_text(json.dumps(data),encoding="utf8")
            self.proc=await aio.create_subprocess_exec(exe,"-d",self.folder.name,"-f",str(profile),
                stdin=aio.subprocess.DEVNULL,stdout=aio.subprocess.PIPE,stderr=aio.subprocess.STDOUT,
                creationflags=subprocess.CREATE_NO_WINDOW if WINDOWS else 0)
            self.job=attach_job(self.proc.pid) if WINDOWS else None
            self.tun="tun" in data
            self.errors=[]
            self.error_lines=[]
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
            raise RuntimeError(self._error_message())
        except BaseException:
            await self.stop()
            raise

    def _error_message(self):
        detail = "；".join(self.error_lines[:2]).strip()
        if not detail:
            return "内核启动失败，请检查节点参数、端口和 TUN 驱动"
        low = detail.lower()
        if "address already in use" in low or "only one usage of each socket address" in low or "bind:" in low:
            return f"内核启动失败：端口被占用（{detail}）"
        if "mmdb" in low or "geosite" in low or "geoip" in low:
            return f"内核启动失败：Geo 数据库不可用（{detail}）"
        return f"内核启动失败：{detail}"

    async def drain(self):
        while line:=await self.proc.stdout.readline():
            if b"level=error" in line or b"level=fatal" in line:
                self.errors[:]=[True]
                text = line.decode("utf8", "replace").strip()
                if 'msg="' in text:
                    text = text.split('msg="', 1)[1].rsplit('"', 1)[0]
                text = text.replace(self.secret, "***")[:180]
                if text and len(self.error_lines) < 4:
                    self.error_lines.append(text)
            elif b"Can't find MMDB" in line or b"Can't find GeoSite.dat" in line:
                if len(self.error_lines) < 4:
                    self.error_lines.append("缺少 GeoIP/GeoSite 数据库且无法联网下载")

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

    async def probe_delay(self,index,target):
        path=f"proxies/N{index}/delay?"+parse.urlencode({"url":target,"timeout":5000})
        try:
            ms=(await aio.to_thread(self.call,path,7))["delay"]
            if type(ms) is int and ms>0: return ms,""
        except HTTPError as exc:
            # The controller reports test timeouts as 504. A 503 is ambiguous.
            exc.close()
            return None,"timeout" if exc.code==504 else "failed"
        except (OSError,KeyError,ValueError,TypeError):
            pass
        return None,"failed"

    async def delay(self,index,target):
        ms,_=await self.probe_delay(index,target)
        return ms
