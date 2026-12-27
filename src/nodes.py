"""Read node data only. Never execute subscription rules, providers or scripts."""
import base64
import json
import ipaddress
import urllib.request as url
from urllib.parse import urlsplit, unquote, parse_qs
import yaml
from engine import endpoint

LIMIT=2**20
FIELDS=set("""type server port username password tls sni servername skip-cert-verify udp
cipher uuid alterId network flow encryption client-fingerprint fingerprint alpn
reality-opts ws-opts grpc-opts public-key short-id path headers Host service-name
grpc-service-name obfs obfs-password up down ports hop-interval auth protocol ip version""".split())
TYPES={"http","socks5","ss","vmess","vless","trojan","hysteria2"}

def decode(s):
    return base64.b64decode(s+"="*(-len(s)%4),altchars=b"-_",validate=True).decode()

def uri(line):
    if "://" not in line:
        h,p=endpoint(line)
        return dict(type="http",server=h,port=p)
    u=urlsplit(line)
    kind={"https":"http","socks":"socks5","hy2":"hysteria2"}.get(u.scheme,u.scheme)
    if kind=="vmess":
        body,_,tag=line[8:].partition("#")
        v=json.loads(decode(unquote(body)))
        if any(str(v.get(k,"")).lower() not in ("","0","false") for k in ("allowInsecure","skip-cert-verify","insecure")):
            raise ValueError()
        if tag and not v.get("ps"): v["ps"]=unquote(tag)
        if v.get("net","tcp") not in ("tcp","ws","grpc","httpupgrade") or v.get("tls","") not in ("","none","tls"): raise ValueError()
        n=dict(type=kind,name=v.get("ps"),server=v["add"],port=v["port"],uuid=v["id"],
               alterId=int(v.get("aid",0)),cipher=v.get("scy") or "auto",tls=v.get("tls")=="tls")
        if v.get("net")=="grpc":
            n.update(network="grpc",**{"grpc-opts":{"grpc-service-name":v.get("path") or ""}})
        if v.get("net") in ("ws","httpupgrade"):
            n.update(network=v["net"],**{"ws-opts":{"path":v.get("path") or "/","headers":{"Host":v.get("host") or v["add"]}}})
        if v.get("sni"): n["servername"]=v["sni"]
        if v.get("alpn"): n["alpn"]=v["alpn"]
        return n
    params=parse_qs(u.query,keep_blank_values=True)
    if any(len(v)>1 for v in params.values()): raise ValueError()
    q={k:v[0] for k,v in params.items()}
    if any(q.get(k,"").lower() not in ("","0","false") for k in ("insecure","allowInsecure","skip-cert-verify")):
        raise ValueError()
    if "plugin" in q or q.get("type","tcp") not in ("tcp","ws","grpc","httpupgrade"): raise ValueError()
    if kind=="ss" and "@" not in u.netloc:
        u=urlsplit("ss://"+decode(u.netloc)+"#"+u.fragment)
    n=dict(type=kind,name=unquote(u.fragment),server=u.hostname,port=u.port)
    user=unquote(u.username or "")
    if kind=="ss":
        n["cipher"],n["password"]=(user,unquote(u.password)) if u.password else decode(user).split(":",1)
    elif kind in ("trojan","hysteria2"):
        n["password"]=user+(":"+unquote(u.password) if u.password is not None else "")
    elif kind=="vless":
        if q.get("security","none") not in ("none","tls","reality"): raise ValueError()
        n["uuid"]=user
        if q.get("encryption"): n["encryption"]=q["encryption"]
    elif user: n.update(username=user,password=unquote(u.password or ""))
    if u.scheme=="https" or q.get("security") in ("tls","reality"): n["tls"]=True
    for key,field in [("flow","flow"),("fp","client-fingerprint"),("sni","servername" if kind=="vless" else "sni"),("obfs","obfs"),("obfs-password","obfs-password"),("pinSHA256","fingerprint"),("mport","ports")]:
        if q.get(key): n[field]=q[key]
    if q.get("alpn"):
        alpn = [x.strip() for x in q["alpn"].split(",") if x.strip()]
        if alpn: n["alpn"] = alpn
    if q.get("security")=="reality":
        n["reality-opts"]={"public-key":q["pbk"],"short-id":q.get("sid","")}
    if q.get("type") in ("ws","httpupgrade"):
        n.update(network=q["type"],**{"ws-opts":{"path":q.get("path","/"),"headers":{"Host":q.get("host") or u.hostname}}})
    if q.get("type")=="grpc":
        n.update(network="grpc",**{"grpc-opts":{"grpc-service-name":q.get("serviceName","")}})
    return n

def clean(row):
    if not isinstance(row,dict): raise ValueError()
    row=dict(row)
    kind=str(row.get("type","")).lower()
    row["type"]={"hy2":"hysteria2","socks":"socks5","https":"http","shadowsocks":"ss"}.get(kind,kind)
    if kind=="https": row["tls"]=True
    if row["type"] not in TYPES or row.get("plugin"): raise ValueError()
    for alias,key in (("method","cipher"),("alter-id","alterId"),("pinSHA256","fingerprint"),
                      ("pin-sha256","fingerprint"),("server-name","servername")):
        if alias in row:
            if key in row and row[key]!=row[alias]: raise ValueError()
            row[key]=row.pop(alias)
    if row["type"]=="vmess" and str(row.get("alterId"))=="0": row["alterId"]=0
    if isinstance(row.get("alpn"),str): row["alpn"]=[s.strip() for s in row["alpn"].split(",")]
    if row["type"]=="hysteria2" and "auth" in row:
        if row.get("password",row["auth"])!=row["auth"]: raise ValueError()
        row["password"]=row.pop("auth")
    if isinstance(row.get("smux"),dict) and row["smux"].get("enabled") is False: row.pop("smux")
    if row.get("ip-version")=="dual": row.pop("ip-version")
    if row.get("packet-encoding")=="": row.pop("packet-encoding")
    if any(str(row.get(k,"")).lower() not in ("","0","false") for k in ("allowInsecure","insecure")):
        raise ValueError()
    if any(k in row for k in ("dialer-proxy","smux","plugin-opts","packet-encoding","ip-version")):
        raise ValueError()
    node={k:v for k,v in row.items() if k in FIELDS}
    if node.get("skip-cert-verify"): raise ValueError()
    host=node["server"]
    if not isinstance(host,str): raise ValueError()
    if ":" in host:
        if "%" in host: raise ValueError()
        if host.startswith("[") and host.endswith("]"): host=host[1:-1]
        node["server"]=str(ipaddress.IPv6Address(host))
        node["port"]=endpoint(f'localhost:{node["port"]}')[1]
    else:
        node["server"],node["port"]=endpoint(f'{host}:{node["port"]}')
    for key in {"ss":["password","cipher"],"vmess":["uuid"],"vless":["uuid"],"trojan":["password"],"hysteria2":["password"]}.get(node["type"],[]):
        if not node.get(key): raise ValueError()
    node["name"]=str(row.get("name") or node["server"])[:90]
    json.dumps(node,allow_nan=False)
    return node

def parse(text):
    entries,counts=parse_report(text)
    return entries,sum(counts.values())


def parse_report(text):
    text=text.lstrip("\ufeff").strip()
    if len(text.encode())>LIMIT: raise ValueError("订阅超过 1 MiB")
    if not any(c in text for c in ":[{"):
        text=decode("".join(text.split()))
    if text.startswith(("{","[","- ")) or any(line.strip().startswith("proxies:") for line in text.splitlines()):
        if any(isinstance(t,(yaml.tokens.AnchorToken,yaml.tokens.AliasToken)) for t in yaml.scan(text)):
            raise ValueError("请使用不含 YAML 锚点的节点列表")
        obj=yaml.safe_load(text)
        rows=obj["proxies"] if isinstance(obj,dict) else obj
    else:
        rows=[s.strip() for s in text.splitlines() if s.strip() and not s.strip().startswith("#")]
    if not isinstance(rows,list) or len(rows)>500: raise ValueError("每次最多 500 个节点")
    result=[]
    counts={"重复":0,"协议不支持":0,"选项或格式不兼容":0}
    for r in rows:
        try:
            item=uri(r) if isinstance(r,str) else r
            if isinstance(item,dict) and str(item.get("type","")).lower() not in TYPES|{"hy2","socks","https","shadowsocks"}:
                counts["协议不支持"]+=1
                continue
            n=clean(item)
            if n not in result: result.append(n)
            else: counts["重复"]+=1
        except (KeyError,ValueError,TypeError,AttributeError,OverflowError):
            counts["选项或格式不兼容"]+=1
    if not result: raise ValueError("没有支持的节点，请检查格式和证书选项")
    return result,counts

class SecureRedirect(url.HTTPRedirectHandler):
    def redirect_request(self,req,fp,code,msg,headers,newurl):
        if urlsplit(newurl).scheme!="https": raise ValueError()
        return super().redirect_request(req,fp,code,msg,headers,newurl)

def fetch(address,proxies=None):
    if urlsplit(address).scheme!="https": raise ValueError()
    req=url.Request(address,headers={"User-Agent":"mihomo/1.19.20"})
    with url.build_opener(url.ProxyHandler(proxies or {}),SecureRedirect()).open(req,timeout=12) as resp:
        return resp.read(LIMIT+1).decode("utf-8-sig")
