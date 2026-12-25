"""Address rules shared by preview and core generation."""
from ipaddress import ip_address, ip_network
from urllib.parse import urlsplit
from engine import domain

def host_of(raw):
    raw=raw.strip()
    if not raw or any(c.isspace() for c in raw):
        raise ValueError("请输入单个域名、网址或 IP")
    try: return str(ip_address(raw))
    except ValueError: pass
    u=urlsplit(raw if "://" in raw else "//"+raw)
    if u.scheme not in ("","http","https") or not u.hostname or u.username is not None:
        raise ValueError("请输入不带凭据的 HTTP(S) 网址或地址")
    _=u.port
    try: return str(ip_address(u.hostname))
    except ValueError: return domain(u.hostname.encode("idna").decode())

def normalize(value):
    if "/" in value and "://" not in value:
        try: return str(ip_network(value,strict=False))
        except ValueError: raise ValueError("请检查 CIDR，网址需带 http:// 或 https://")
    exact=value.startswith("=")
    name=host_of(value.removeprefix("=").removeprefix("*."))
    try:
        ip=ip_address(name)
        return f"{ip}/{ip.max_prefixlen}"
    except ValueError:
        return ("=" if exact else "")+name

def parse_rules(text):
    rules=[]
    for number,line in enumerate(text.splitlines(),1):
        line=line.strip()
        if not line or line.startswith("#"): continue
        parts=line.split()
        if len(parts)!=2 or parts[0].upper() not in ("DIRECT","PROXY","BLOCK"):
            raise ValueError(f"第 {number} 行应为 动作 地址")
        try: value=normalize(parts[1])
        except ValueError as exc: raise ValueError(f"第 {number} 行 · {exc}") from exc
        rules.append((number,parts[0].upper(),value))
    return rules

def preview(text,raw,default):
    host=host_of(raw)
    for line,action,pattern in parse_rules(text):
        if "/" in pattern:
            try: hit=ip_address(host) in ip_network(pattern)
            except ValueError: hit=False
        elif pattern.startswith("="): hit=host==pattern[1:]
        else: hit=host==pattern or host.endswith("."+pattern)
        if hit: return line,action,pattern
    return None,default,host

def compile_rules(lines,actions):
    result=[]
    for _,action,pattern in parse_rules(lines):
        target=actions[action]
        if "/" in pattern:
            kind="IP-CIDR6" if ":" in pattern else "IP-CIDR"
            result.append(f"{kind},{pattern},{target},no-resolve")
        elif pattern.startswith("="): result.append(f"DOMAIN,{pattern[1:]},{target}")
        else: result.append(f"DOMAIN-SUFFIX,{pattern},{target}")
    return result

def matching(nodes,query,protocol):
    words=query.casefold().split()
    return [i for i,n in enumerate(nodes) if protocol in ("全部",n["type"])
            and all(w in f'{n["name"]} {n["type"]} {n["server"]}:{n["port"]}'.casefold() for w in words)]
