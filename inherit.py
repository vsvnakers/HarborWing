"""Read Windows proxy preferences without changing them."""
import ctypes as ct
import ipaddress
import socket
from urllib.parse import urlsplit
import bridge as b
from engine import endpoint

class Settings(ct.Structure):
    _fields_=[("auto",ct.c_int),("pac",ct.c_void_p),("proxy",ct.c_void_p),("bypass",ct.c_void_p)]

def read_system():
    if not b.WINDOWS:
        from urllib.request import getproxies_environment
        env=getproxies_environment()
        parts=[key+"="+env[key] for key in ("http","https") if env.get(key)]
        if env.get("all"): parts.append(env["all"])
        bypass=";".join("*"+x if x.startswith(".") else x for x in env.get("no","").split(","))
        return ";".join(parts),bypass,False,False
    settings=Settings()
    if ct.windll.winhttp.WinHttpGetIEProxyConfigForCurrentUser(ct.byref(settings)):
        try:
            def string(ptr): return ct.wstring_at(ptr) if ptr else ""
            return string(settings.proxy),string(settings.bypass),bool(settings.pac),bool(settings.auto)
        finally:
            for ptr in (settings.pac,settings.proxy,settings.bypass):
                if ptr: ct.windll.kernel32.GlobalFree(ct.c_void_p(ptr))
    with b.winreg.OpenKey(b.winreg.HKEY_CURRENT_USER,b.KEY) as k:
        def val(name): return (b.read(k,name) or [""])[0]
        return val("ProxyServer") if val("ProxyEnable") else "",val("ProxyOverride"),bool(val("AutoConfigURL")),False

def parse_servers(spec):
    result={}
    for token in spec.split(";"):
        if not token.strip(): continue
        key,eq,addr=token.strip().partition("=")
        if not eq: key,addr="all",key
        key=key.strip().lower()
        if key not in ("http","https","socks","all"): continue
        addr=addr.strip()
        if "://" not in addr: addr=("socks5://" if key=="socks" else "http://")+addr
        u=urlsplit(addr)
        if u.scheme not in ("http","https","socks5") or u.username is not None or u.path not in ("","/"):
            raise ValueError("不支持的系统代理格式")
        h,p=endpoint(f"{u.hostname}:{u.port or {'http':80,'https':443,'socks5':1080}[u.scheme]}")
        result[key]=dict(type="socks5" if u.scheme=="socks5" else "http",server=h,port=p,
                         tls=u.scheme=="https",name="Windows · "+key)
    return result

def bypass_rules(spec):
    rules=[]
    for token in spec.lower().split(";"):
        value=token.strip()
        if not value: continue
        if value=="<local>":
            rules.append("DOMAIN-REGEX,^[^.]+$,DIRECT")
            continue
        if "," in value or any(c.isspace() for c in value): continue
        try:
            ip=ipaddress.ip_network(value,strict=False)
            rules.append(f"IP-CIDR{'6' if ip.version==6 else ''},{ip},DIRECT,no-resolve")
        except ValueError:
            if value.endswith(".*") and all(x.isdigit() for x in value[:-2].split(".")):
                parts=value[:-2].split(".")
                if len(parts)<=3 and all(int(x)<256 for x in parts):
                    prefix=".".join(parts+["0"]*(4-len(parts)))
                    rules.append(f"IP-CIDR,{prefix}/{8*len(parts)},DIRECT,no-resolve")
                    continue
            if value.startswith("*."): rules.append("DOMAIN-SUFFIX,"+value[2:]+",DIRECT")
            elif "*" not in value and ":" not in value: rules.append("DOMAIN,"+value+",DIRECT")
    return rules

def follow(port,settings):
    raw,bypass,pac,auto=settings
    if pac: raise RuntimeError("检测到 PAC，保留 Windows 自动选路，不启动固定转发。")
    servers=parse_servers(raw)
    if not servers and auto: raise RuntimeError("Windows 正在自动检测代理，保留系统选路，不启动固定转发。")
    pool=list(servers.values())
    if not 1<=port<=65535: raise ValueError("端口范围 1–65535")
    occupied={n["port"] for n in pool}
    with socket.socket() as sock:
        try: sock.bind(("127.0.0.1",port))
        except OSError: occupied.add(port)
    while port in occupied: port=b.freeport()
    cfg=b.config(pool,0,port,"DIRECT","")
    rules=bypass_rules(bypass)
    fallback=servers.get("all") or servers.get("socks")
    def name(n): return f"N{pool.index(n)}" if n else "DIRECT"
    for proto,dest in (("http",80),("https",443)):
        if proto in servers: rules.append(f"DST-PORT,{dest},{name(servers[proto])}")
    rules.append("MATCH,"+name(fallback))
    cfg["rules"]=rules
    return cfg,("Windows " if b.WINDOWS else "Linux ")+("手动代理" if pool else "直连")

def subscription_proxy():
    raw,_,pac,auto=read_system()
    if pac or (not raw and auto):
        raise RuntimeError("自动代理请用浏览器下载订阅后导入文件")
    servers=parse_servers(raw)
    n=servers.get("https") or servers.get("all") or servers.get("socks")
    if not n: return {}
    if n["type"]=="socks5": raise RuntimeError("仅 SOCKS 系统代理请使用文件导入")
    return {"https":("https" if n["tls"] else "http")+f'://{n["server"]}:{n["port"]}'}
