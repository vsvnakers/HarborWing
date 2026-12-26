"""Read node data only. Never execute subscription rules, providers or scripts."""
import base64
import json
import urllib.request as url
from urllib.parse import urlsplit, unquote, parse_qs
import yaml
from engine import endpoint

LIMIT=2**20
FIELDS=set("""type server port username password tls sni servername skip-cert-verify udp
cipher uuid alterId network flow encryption client-fingerprint fingerprint alpn
reality-opts ws-opts grpc-opts public-key short-id path headers Host service-name
grpc-service-name obfs obfs-password up down ports auth protocol ip version""".split())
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
        v=json.loads(decode(line[8:]))
        if v.get("net","tcp") not in ("tcp","ws"): raise ValueError()
        n=dict(type=kind,name=v.get("ps"),server=v["add"],port=v["port"],uuid=v["id"],
               alterId=int(v.get("aid",0)),cipher=v.get("scy") or "auto",tls=v.get("tls")=="tls")
        if v.get("net")=="ws":
            n.update(network="ws",**{"ws-opts":{"path":v.get("path") or "/","headers":{"Host":v.get("host") or v["add"]}}})
        if v.get("sni"): n["servername"]=v["sni"]
        return n
    q={k:v[0] for k,v in parse_qs(u.query).items()}
    if "plugin" in q or q.get("type","tcp") not in ("tcp","ws","grpc"): raise ValueError()
    if kind=="ss" and "@" not in u.netloc:
        u=urlsplit("ss://"+decode(u.netloc)+"#"+u.fragment)
    n=dict(type=kind,name=unquote(u.fragment),server=u.hostname,port=u.port)
    user=unquote(u.username or "")
    if kind=="ss":
        n["cipher"],n["password"]=(user,unquote(u.password)) if u.password else decode(user).split(":",1)
    elif kind in ("trojan","hysteria2"): n["password"]=user
    elif kind=="vless": n["uuid"]=user
    elif user: n.update(username=user,password=unquote(u.password or ""))
    if u.scheme=="https" or q.get("security") in ("tls","reality"): n["tls"]=True
    for key,field in [("flow","flow"),("fp","client-fingerprint"),("sni","servername" if kind=="vless" else "sni"),("obfs","obfs"),("obfs-password","obfs-password")]:
        if q.get(key): n[field]=q[key]
    if q.get("security")=="reality":
        n["reality-opts"]={"public-key":q["pbk"],"short-id":q.get("sid","")}
    if q.get("type")=="ws":
        n.update(network="ws",**{"ws-opts":{"path":q.get("path","/"),"headers":{"Host":q.get("host") or u.hostname}}})
    if q.get("type")=="grpc":
        n.update(network="grpc",**{"grpc-opts":{"grpc-service-name":q.get("serviceName","")}})
    return n

def clean(row):
    if not isinstance(row,dict) or row.get("type") not in TYPES or row.get("plugin"): raise ValueError()
    node={k:v for k,v in row.items() if k in FIELDS}
    if node.get("skip-cert-verify"): raise ValueError()
    node["server"],node["port"]=endpoint(f'{node["server"]}:{node["port"]}')
    for key in {"ss":["password","cipher"],"vmess":["uuid"],"vless":["uuid"],"trojan":["password"],"hysteria2":["password"]}.get(node["type"],[]):
        if not node.get(key): raise ValueError()
    node["name"]=str(row.get("name") or node["server"])[:90]
    json.dumps(node,allow_nan=False)
    return node

def parse(text):
    text=text.lstrip("\ufeff").strip()
    if len(text.encode())>LIMIT: raise ValueError("订阅超过 1 MiB")
    if not any(c in text for c in ":[{"):
        text=decode("".join(text.split()))
    if text.startswith(("{","[")) or any(line.startswith("proxies:") for line in text.splitlines()):
        if any(isinstance(t,(yaml.tokens.AnchorToken,yaml.tokens.AliasToken)) for t in yaml.scan(text)):
            raise ValueError("请使用不含 YAML 锚点的节点列表")
        obj=yaml.safe_load(text)
        rows=obj["proxies"] if isinstance(obj,dict) else obj
    else:
        rows=[s.strip() for s in text.splitlines() if s.strip() and not s.strip().startswith("#")]
    if not isinstance(rows,list) or len(rows)>500: raise ValueError("每次最多 500 个节点")
    result=[]
    for r in rows:
        try:
            n=clean(uri(r) if isinstance(r,str) else r)
            if n not in result: result.append(n)
        except (KeyError,ValueError,TypeError,AttributeError,OverflowError): pass
    if not result: raise ValueError("没有支持的节点，请检查格式和证书选项")
    return result,len(rows)-len(result)

class SecureRedirect(url.HTTPRedirectHandler):
    def redirect_request(self,req,fp,code,msg,headers,newurl):
        if urlsplit(newurl).scheme!="https": raise ValueError()
        return super().redirect_request(req,fp,code,msg,headers,newurl)

def fetch(address,proxies=None):
    if urlsplit(address).scheme!="https": raise ValueError()
    req=url.Request(address,headers={"User-Agent":"mihomo/1.19.20"})
    with url.build_opener(url.ProxyHandler(proxies or {}),SecureRedirect()).open(req,timeout=12) as resp:
        return resp.read(LIMIT+1).decode("utf-8-sig")
