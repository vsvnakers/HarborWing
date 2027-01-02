"""Read platform proxy preferences without changing them."""
import ctypes as ct
import ipaddress
import json
import socket
from urllib.parse import urlsplit
import bridge as b
from engine import endpoint

class Settings(ct.Structure):
    _fields_=[("auto",ct.c_int),("pac",ct.c_void_p),("proxy",ct.c_void_p),("bypass",ct.c_void_p)]

def _read_env_proxy():
    from urllib.request import getproxies_environment
    env=getproxies_environment()
    parts=[key+"="+env[key] for key in ("http","https") if env.get(key)]
    if env.get("all"): parts.append(env["all"])
    bypass=";".join("*"+x if x.startswith(".") else x for x in env.get("no","").split(",") if x.strip())
    return ";".join(parts),bypass


def read_system():
    if b.MAC_APP: return b.mac_platform.read_system()
    if not b.WINDOWS:
        proxy,bypass=_read_env_proxy()
        return proxy,bypass,False,False
    settings=Settings()
    proxy=bypass=""
    pac=auto=False
    if ct.windll.winhttp.WinHttpGetIEProxyConfigForCurrentUser(ct.byref(settings)):
        try:
            def string(ptr): return ct.wstring_at(ptr) if ptr else ""
            proxy,bypass,pac,auto=string(settings.proxy),string(settings.bypass),bool(settings.pac),bool(settings.auto)
        finally:
            for ptr in (settings.pac,settings.proxy,settings.bypass):
                if ptr: ct.windll.kernel32.GlobalFree(ct.c_void_p(ptr))
    else:
        with b.winreg.OpenKey(b.winreg.HKEY_CURRENT_USER,b.KEY) as k:
            def val(name): return (b.read(k,name) or [""])[0]
            proxy,bypass,pac,auto=(val("ProxyServer") if val("ProxyEnable") else ""),val("ProxyOverride"),bool(val("AutoConfigURL")),False
    if not proxy and not pac and not auto:
        ep,eb=_read_env_proxy()
        if ep:
            proxy=ep
            bypass=";".join(x for x in (bypass,eb) if x)
    return proxy,bypass,pac,auto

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
                         tls=u.scheme=="https",name=("macOS · " if b.MAC_APP else "Windows · ")+key)
    return result

def _expand_partial_ipv4(value):
    """Expand Windows bypass IPv4 wildcards like 172.2* or 10.1* into exact CIDR rules."""
    if not value.endswith("*") or value.count("*") != 1:
        return None
    stem = value[:-1]
    if not stem or stem.endswith("."):
        return None
    parts = stem.split(".")
    if not (1 <= len(parts) <= 4) or any(not p.isdigit() for p in parts):
        return None
    lead = [int(p) for p in parts[:-1]]
    if any(x > 255 for x in lead):
        return None
    pat = parts[-1]
    # Classic Windows ProxyOverride shorthand "172.2*" means RFC 1918 172.20..29,
    # NOT public 172.200..255 (which includes Google 172.217.0.0/16!).
    if lead == [172] and pat == "2":
        lo_vals = list(range(20, 30))
    else:
        lo_vals = [n for n in range(256) if str(n).startswith(pat)]
    if not lo_vals:
        return None
    # Group contiguous octets and summarize exact address ranges
    cidrs = []
    runs = []
    start = prev = lo_vals[0]
    for n in lo_vals[1:]:
        if n == prev + 1:
            prev = n
        else:
            runs.append((start, prev))
            start = prev = n
    runs.append((start, prev))
    pad = 4 - len(parts)
    for a, z in runs:
        first = ipaddress.IPv4Address(".".join(map(str, lead + [a] + [0] * pad)))
        last = ipaddress.IPv4Address(".".join(map(str, lead + [z] + [255] * pad)))
        for net in ipaddress.summarize_address_range(first, last):
            cidrs.append(f"IP-CIDR,{net},DIRECT,no-resolve")
    return cidrs


def bypass_rules(spec):
    rules=[]
    seen=set()
    def add(rule):
        if rule not in seen:
            seen.add(rule)
            rules.append(rule)
    for token in spec.lower().split(";"):
        value=token.strip()
        if not value: continue
        if value=="<local>":
            add("DOMAIN-REGEX,^[^.]+$,DIRECT")
            continue
        if "," in value or any(c.isspace() for c in value): continue
        try:
            ip=ipaddress.ip_network(value,strict=False)
            add(f"IP-CIDR{'6' if ip.version==6 else ''},{ip},DIRECT,no-resolve")
            continue
        except ValueError:
            pass
        if value.endswith(".*") and all(x.isdigit() for x in value[:-2].split(".")):
            parts=value[:-2].split(".")
            if len(parts)<=3 and all(int(x)<256 for x in parts):
                prefix=".".join(parts+["0"]*(4-len(parts)))
                add(f"IP-CIDR,{prefix}/{8*len(parts)},DIRECT,no-resolve")
                continue
        partial=_expand_partial_ipv4(value)
        if partial:
            for r in partial: add(r)
            continue
        if value.startswith("*.") and "*" not in value[2:] and ":" not in value:
            add("DOMAIN-SUFFIX,"+value[2:]+",DIRECT")
        elif value.startswith("*") and value.endswith("*") and len(value)>2 and "*" not in value[1:-1] and ":" not in value:
            add("DOMAIN-KEYWORD,"+value[1:-1]+",DIRECT")
        elif value.startswith("*") and len(value)>1 and "*" not in value[1:] and ":" not in value:
            body=value[1:].lstrip(".")
            if "." in body: add("DOMAIN-SUFFIX,"+body+",DIRECT")
            elif body: add("DOMAIN-KEYWORD,"+body+",DIRECT")
        elif "*" not in value and ":" not in value:
            add("DOMAIN,"+value+",DIRECT")
    return rules


def bypass_to_user_lines(spec):
    """Convert Windows ProxyOverride entries into HarborWing user rule lines (DIRECT ...)."""
    lines=[]
    seen=set()
    for rule in bypass_rules(spec):
        parts=rule.split(",")
        kind,val=parts[0],parts[1]
        line=None
        if kind=="DOMAIN": line=f"DIRECT ={val}"
        elif kind=="DOMAIN-SUFFIX": line=f"DIRECT {val}"
        elif kind=="DOMAIN-REGEX" and val=="^[^.]+$": line="DIRECT <local>"
        elif kind=="DOMAIN-KEYWORD":
            from filters import normalize
            try: line="DIRECT "+normalize("keyword:"+val)
            except ValueError: continue
        elif kind in ("IP-CIDR","IP-CIDR6"): line=f"DIRECT {val}"
        if line and line not in seen:
            seen.add(line)
            lines.append(line)
    return lines

def _win_port_in_table(port):
    """True if occupied, None if either Windows port table is unavailable."""
    if not b.WINDOWS:
        return False
    complete = True
    import ctypes as ct, struct
    iphlp = ct.windll.iphlpapi
    # Check IPv4 TCP listening sockets (MIB_TCPTABLE: DWORD dwNumEntries + 20-byte MIB_TCPROW[])
    for fn, row_size, is_tcp in ((iphlp.GetTcpTable, 20, True), (iphlp.GetUdpTable, 8, False)):
        size = ct.c_ulong(0)
        if fn(None, ct.byref(size), False) not in (0, 122) or size.value < 4:
            complete = False
            continue
        buf = ct.create_string_buffer(size.value + 64)
        size.value = len(buf)
        if fn(buf, ct.byref(size), False) != 0:
            complete = False
            continue
        raw = buf.raw
        count = struct.unpack_from("<I", raw, 0)[0]
        off = 4
        for _ in range(min(count, (len(raw) - 4) // row_size)):
            if is_tcp:
                state, addr, p_net = struct.unpack_from("<III", raw, off)
                if state == 2 and addr in (0, 0x0100007F) and socket.ntohs(p_net & 0xFFFF) == port:
                    return True
            else:
                addr, p_net = struct.unpack_from("<II", raw, off)
                if addr in (0, 0x0100007F) and socket.ntohs(p_net & 0xFFFF) == port:
                    return True
            off += row_size
    return False if complete else None


def _port_in_use(port):
    occupied = _win_port_in_table(port)
    if occupied:
        return True
    # A reusable wildcard socket can coexist with a loopback bind on Windows.
    # Only when IP Helper failed, check the wildcard exclusively. Never listen
    # or exchange packets here. Actual proxy listeners remain loopback-only.
    address = "0.0.0.0" if occupied is None else "127.0.0.1"
    for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
        with socket.socket(socket.AF_INET, kind) as sock:
            if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
                try: sock.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
                except OSError: pass
            try: sock.bind((address, port))
            except OSError: return True
    return False


def network_ready():
    """Return True if a non-loopback, non-APIPA default route exists (sends zero packets)."""
    for addr in (("223.5.5.5", 53), ("1.1.1.1", 53)):
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.connect(addr)
                ip = sock.getsockname()[0]
                if ip and not ip.startswith(("0.", "127.", "169.254.")):
                    return True
        except OSError:
            continue
    return False


DEFAULT_BYPASS = [
    "localhost", "127.*", "10.*",
    "172.16.*", "172.17.*", "172.18.*", "172.19.*",
    "172.20.*", "172.21.*", "172.22.*", "172.23.*",
    "172.24.*", "172.25.*", "172.26.*", "172.27.*",
    "172.28.*", "172.29.*", "172.30.*", "172.31.*",
    "192.168.*", "*.local", "<local>",
]

COMMON_CN_BYPASS = [
    "*zhihu.com", "*zhimg.com", "*jd.com", "*360buyimg.com",
    "*taobao.com", "*tmall.com", "*alicdn.com", "*alipay.com", "*aliyun.com", "*alibaba.com",
    "*dingtalk.com", "*dingtalkapps.com", "*laiwang.com",
    "*feishu.cn", "*larkoffice.com", "*wps.cn", "*wps.com", "*kdocs.cn", "*sapsf.cn",
    "*qq.com", "*weixin.qq.com", "*wechat.com", "*tencent.com",
    "*wegame.com", "*wegame.com.cn", "*gtimg.com", "*myqcloud.com",
    "*qcloud.com", "*gcloudsdk.com", "*gcloudcs.com", "*anticheatexpert.com",
    "*bilibili.com", "*bilivideo.com", "*bilivideo.cn", "*hdslb.com", "*baidu.com", "*bdstatic.com",
    "*163.com", "*126.net",
    "*douyin.com", "*douyinliving.com", "*douyincdn.com", "*douyinvod.com", "*douyinstatic.com",
    "*iesdouyin.com", "*amemv.com", "*zijieapi.com", "*bytegecko.com", "*bytefcdnrd.com",
    "*zjcdn.com", "*zjbyte.net", "*snssdk.com", "*volcglb.com", "*volccdn.com",
    "*huya.com", "*msstatic.com", "*douyu.com", "*douyucdn.cn", "*kuaishou.com", "*kwimgs.com",
    "*wscdns.com", "*bdydns.com", "*ovscdns.com", "*trpcdn.net",
    "*quark.cn", "*myquark.cn", "*uc.cn", "*ucweb.com", "*alicloudccp.com",
    "*aliyundrive.com", "*alipan.com", "*baidupcs.com", "*pan.baidu.com",
    "*115.com", "*115cdn.com", "*123pan.com", "*123pan.cn", "*xunlei.com", "*sandai.net", "*xycdn.com", "*weiyun.com",
    "*mi.com", "*huawei.com",
    "*cmbchina.com", "*pingan.com", "*ccb.com", "*abchina.com", "*bankcomm.com", "*.cn",
]

GAME_CN_BYPASS = [
    "*qq.com", "*val.qq.com", "*wegame.com", "*wegame.com.cn",
    "*tencent.com", "*gtimg.com", "*myqcloud.com", "*qcloud.com",
    "*gcloudsdk.com", "*gcloudcs.com", "*anticheatexpert.com", "*igamecj.com",
    "*riotgames.com", "*riotcdn.net", "*pvp.net", "*playvalorant.com", "*rgpub.io",
    "*steamcontent.com", "*steamserver.net", "*wmsjsteam.com", "*epicgames.com",
    "*ubisoft.com", "*ea.com", "*origin.com",
    "*mihoyo.com", "*hoyoverse.com", "*netease.com", "*battlenet.com.cn", "*blizzard.cn",
]

MAX_BYPASS_ENTRIES = 300


def normalize_bypass_entry(raw):
    """Validate and normalize a single bypass domain/CIDR/wildcard entry."""
    s = str(raw or "").strip()
    if not s:
        return ""
    if "://" in s:
        u = urlsplit(s)
        s = (u.hostname or "").strip()
    s = s.split("/", 1)[0] if ("/" in s and not any(c.isdigit() for c in s.split("/", 1)[1])) else s
    s = s.strip()
    if not s or len(s) > 253:
        raise ValueError("排除域名格式无效或过长")
    if any(c.isspace() or c in ";,\r\n\t\"'" or ord(c) < 32 for c in s):
        raise ValueError(f"排除域名包含非法字符：{s}")
    if s.lower() == "<local>":
        return "<local>"
    return s


def normalize_bypass_list(items):
    """Normalize and deduplicate a list or semicolon/newline string of bypass patterns."""
    if isinstance(items, str):
        raw_list = [tok for line in items.splitlines() for tok in line.split(";")]
    elif isinstance(items, (list, tuple)):
        raw_list = list(items)
    else:
        return list(DEFAULT_BYPASS)
    out = []
    seen = set()
    for item in raw_list:
        val = normalize_bypass_entry(item)
        if not val:
            continue
        key = val.lower()
        if key not in seen:
            seen.add(key)
            out.append(val)
        if len(out) >= MAX_BYPASS_ENTRIES:
            break
    return out


PORT_MODES = {"auto": "自动避让", "inherit": "复用上次本地端口", "fixed": "固定端口"}


def local_ports(servers):
    return {int(n["port"]) for n in servers
            if str(n.get("server", "")).strip("[]").lower() in ("localhost", "::1", "127.0.0.1", "0.0.0.0")}


def system_port(snapshot):
    if not snapshot or snapshot[2]:
        return None
    try:
        servers = parse_servers(snapshot[0])
        for key in ("all", "https", "http", "socks"):
            if key in servers and local_ports([servers[key]]):
                return int(servers[key]["port"])
    except (ValueError, TypeError):
        pass
    return None


class PortHistory:
    """Keep only numeric preferences. Never persist upstream addresses or credentials."""
    def __init__(self):
        self.path = b.HOME / ("ports-rust.json" if b.RUST_ONLY else "ports.json")
        self.original = self.last = None
        try:
            data = json.loads(self.path.read_text("ascii"))
            for key in ("original", "last"):
                value = data.get(key) if isinstance(data, dict) else None
                if type(value) is int and 1 <= value <= 65535:
                    setattr(self, key, value)
        except (OSError, ValueError):
            pass

    def remember(self, original=None, last=None):
        pair = original or self.original, last or self.last
        if pair == (self.original, self.last):
            return
        self.original, self.last = pair
        try:
            tmp = self.path.with_suffix(".tmp")
            tmp.write_text(json.dumps(dict(original=self.original, last=self.last)), "ascii")
            tmp.replace(self.path)
        except OSError:
            pass  # Keep the session usable with a read-only profile.

    def choose(self, policy, configured, blocked, owned=()):
        if policy not in PORT_MODES or not 1 <= configured <= 65535:
            raise ValueError("请选择有效的端口策略，端口范围 1–65535")
        # The observed system port may belong to another application.
        target = (self.last or configured) if policy == "inherit" else configured
        if policy == "fixed":
            if target and target not in blocked and (target in owned or not _port_in_use(target)):
                return target, target
            raise ValueError(f"固定端口 {target} 已被占用或与上游冲突，请释放端口或选择自动避让")
        if policy == "inherit":
            for candidate in dict.fromkeys((target, self.last, configured)):
                if candidate and candidate not in blocked and (candidate in owned or not _port_in_use(candidate)):
                    return target, candidate
        else:
            # Always prefer the user's configured port (e.g. 7890) first, then predictable
            # adjacent ports (7891..7906), instead of jumping to a random ephemeral port like 27710.
            if target and target not in blocked and (target in owned or not _port_in_use(target)):
                return target, target
        for offset in range(1, 17) if target < 10000 else ():
            candidate = target + offset
            if candidate > 65535:
                break
            if candidate not in blocked and (candidate in owned or not _port_in_use(candidate)):
                return target, candidate
        if self.last and self.last not in blocked and (self.last in owned or not _port_in_use(self.last)):
            return target, self.last
        return target, available_port(b.freeport(), blocked, owned)


def available_port(port,blocked=(),owned=()):
    """Return the preferred port if free, otherwise a free ephemeral port never in blocked."""
    blocked=set(blocked)
    owned=set(owned)
    candidate=int(port)
    for _ in range(64):
        if candidate not in blocked and (candidate in owned or not _port_in_use(candidate)):
            return candidate
        candidate=b.freeport()
    raise OSError("无法分配可用的本地代理端口")


def follow(port,settings,owned=(), *, planned=False):
    raw,bypass,pac,auto=settings
    if pac: raise RuntimeError("检测到 PAC，保留系统自动选路，不启动固定转发。")
    servers=parse_servers(raw)
    if not servers and auto: raise RuntimeError("系统正在自动检测代理，保留系统选路，不启动固定转发。")
    pool=list(servers.values())
    if not 1<=port<=65535: raise ValueError("端口范围 1–65535")
    if not planned: port=available_port(port,local_ports(pool),owned)
    cfg=b.config(pool,0,port,"DIRECT","")
    rules=bypass_rules(bypass)
    fallback=servers.get("all") or servers.get("socks")
    def name(n): return f"N{pool.index(n)}" if n else "DIRECT"
    for proto,dest in (("http",80),("https",443)):
        if proto in servers: rules.append(f"DST-PORT,{dest},{name(servers[proto])}")
    rules.append("MATCH,"+name(fallback))
    cfg["rules"]=rules
    return cfg,("Windows " if b.WINDOWS else "macOS " if b.MAC_APP else "Linux ")+("手动代理" if pool else "直连")

def subscription_proxy():
    raw,_,pac,auto=read_system()
    if pac or (not raw and auto):
        raise RuntimeError("自动代理请用浏览器下载订阅后导入文件")
    servers=parse_servers(raw)
    n=servers.get("https") or servers.get("all") or servers.get("socks")
    if not n: return {}
    if n["type"]=="socks5": raise RuntimeError("仅 SOCKS 系统代理请使用文件导入")
    return {"https":("https" if n["tls"] else "http")+f'://{n["server"]}:{n["port"]}'}
