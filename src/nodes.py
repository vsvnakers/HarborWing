"""Read node data only. Never execute subscription rules, providers or scripts."""
import base64
import gzip
import json
import ipaddress
import re
import urllib.error
import urllib.request as url
from urllib.parse import urlsplit, unquote, parse_qs
import zlib
import yaml
from engine import endpoint

LIMIT=8*2**20
FIELDS=set("""type server port username password tls sni servername skip-cert-verify udp
cipher uuid alterId network flow encryption client-fingerprint fingerprint alpn
reality-opts ws-opts grpc-opts h2-opts http-opts xhttp-opts ech-opts public-key short-id
path headers Host service-name grpc-service-name obfs obfs-password obfs-param
up down ports hop-interval auth auth-str auth_str protocol protocol-param ip version
packet-encoding ip-version tfo mptcp congestion-controller udp-relay-mode reduce-rtt
disable-sni heartbeat-interval request-timeout max-udp-relay-packet-size token
idle-session-check-interval idle-session-timeout min-idle-session
private-key pre-shared-key reserved mtu ipv6 remote-dns-resolve dns
fast-open recv-window-conn recv-window disable_mtu_discovery""".split())
TYPES={"http","socks5","ss","ssr","vmess","vless","trojan","hysteria","hysteria2","tuic","anytls","wireguard"}
TYPE_ALIASES={"hy2":"hysteria2","hy":"hysteria","socks":"socks5","https":"http","shadowsocks":"ss","wg":"wireguard"}
UTLS_FINGERPRINTS={"chrome","chrome_auto","firefox","firefox_auto","safari","safari_auto","ios","android","edge","360","qq","random","randomized"}
_INFO_RE=re.compile(r"(剩余流量|套餐到期|过期时间|到期时间|无法使用|请升级|官网|最新地址|失联|重置流量|流量重置|过滤掉|公告|客服|expire|traffic\s*left|remaining)",re.I)
_HTTPS_URL_RE=re.compile(r"https://[A-Za-z0-9\-._~:/?#\[\]@!$&'()*+,;=%]+",re.I)


def _norm_path(raw):
    s=str(raw or "").strip()
    if not s:
        return "/"
    return s if s.startswith("/") else "/"+s


def is_info_node(node):
    name=str(node.get("name","") if isinstance(node,dict) else node)
    return bool(_INFO_RE.search(name))


def extract_subscribe_url(raw):
    text=str(raw or "").strip()
    if not text:
        return ""
    low=text.lower()
    if low.startswith("sub://"):
        try:
            cand=decode(text.split("://",1)[1].split("#",1)[0]).strip()
            if urlsplit(cand).scheme=="https":
                return cand
        except Exception:
            pass
    if low.startswith(("clash://","clashmeta://","mihomo://","shadowrocket://","sing-box://")):
        q=parse_qs(urlsplit(text).query)
        for key in ("url","sub","link"):
            vals=q.get(key)
            if vals and vals[0].strip():
                cand=unquote(vals[0].strip())
                if urlsplit(cand).scheme=="https":
                    return cand
    if urlsplit(text).scheme!="https":
        m=_HTTPS_URL_RE.search(text)
        if m:
            return m.group(0).rstrip(".,;:)）]】》>\"'")
    return text


def _as_bool(val,default=False):
    if isinstance(val,bool): return val
    if val is None or val=="": return default
    if isinstance(val,(int,float)): return bool(val)
    s=str(val).strip().lower()
    if s in ("true","1","yes","on","tls"): return True
    if s in ("false","0","no","off","none"): return False
    raise ValueError()


def decode(s):
    s="".join(str(s).split())
    pad="="*(-len(s)%4)
    try:
        return base64.b64decode(s+pad,altchars=b"-_",validate=True).decode("utf-8","strict")
    except Exception:
        return base64.b64decode(s+pad).decode("utf-8","strict")


def _single_params(query):
    params=parse_qs(query,keep_blank_values=True)
    out={}
    for k,v in params.items():
        uniq=list(dict.fromkeys(v))
        if len(uniq)>1:
            non_empty=[x for x in uniq if x]
            if len(non_empty)>1: raise ValueError()
            out[k]=non_empty[0] if non_empty else ""
        else:
            out[k]=uniq[0]
    return out


def uri(line,allow_insecure=False):
    if "://" not in line:
        h,p=endpoint(line)
        return dict(type="http",server=h,port=p)
    u=urlsplit(line)
    scheme=u.scheme.lower()
    kind=TYPE_ALIASES.get(scheme,scheme)
    if kind=="vmess":
        body,_,tag=line.split("://",1)[1].partition("#")
        v=json.loads(decode(unquote(body)))
        insecure=any(str(v.get(k,"")).lower() not in ("","0","false") for k in ("allowInsecure","skip-cert-verify","insecure"))
        if insecure and not allow_insecure:
            raise ValueError("SKIP_CERT_VERIFY")
        if tag and not v.get("ps"): v["ps"]=unquote(tag)
        net=str(v.get("net") or "tcp").lower()
        if net=="splithttp": net="xhttp"
        if net not in ("tcp","ws","grpc","httpupgrade","h2","http","xhttp"): raise ValueError()
        tls_raw=str(v.get("tls") or "").lower()
        if tls_raw not in ("","none","tls","0","1","true","false"): raise ValueError()
        n=dict(type=kind,name=v.get("ps"),server=v["add"],port=v["port"],uuid=v["id"],
               alterId=int(v.get("aid") or 0),cipher=v.get("scy") or "auto",tls=tls_raw in ("tls","1","true"))
        if insecure: n["skip-cert-verify"]=True
        if net=="grpc":
            n.update(network="grpc",**{"grpc-opts":{"grpc-service-name":str(v.get("path") or "").lstrip("/")}})
        elif net in ("ws","httpupgrade"):
            raw_host=v.get("host")
            if isinstance(raw_host,list): raw_host=next((str(x).strip() for x in raw_host if str(x).strip()),"")
            else: raw_host=str(raw_host or "").split(",",1)[0].strip()
            n.update(network=net,**{"ws-opts":{"path":_norm_path(v.get("path")),"headers":{"Host":raw_host or v["add"]}}})
        elif net=="h2":
            raw_host=v.get("host") or v["add"]
            hosts=[str(h).strip() for h in (raw_host if isinstance(raw_host,list) else str(raw_host).split(",")) if str(h).strip()]
            n.update(network="h2",**{"h2-opts":{"path":_norm_path(v.get("path")),"host":hosts}})
        elif net=="http":
            raw_host=v.get("host") or v["add"]
            hosts=[str(h).strip() for h in (raw_host if isinstance(raw_host,list) else str(raw_host).split(",")) if str(h).strip()]
            n.update(network="http",**{"http-opts":{"path":[_norm_path(v.get("path"))],"headers":{"Host":hosts}}})
        elif net=="xhttp":
            n.update(network="xhttp",**{"xhttp-opts":{"path":_norm_path(v.get("path")),"mode":v.get("type") or "auto"}})
        if v.get("sni"): n["servername"]=v["sni"]
        if v.get("alpn"): n["alpn"]=v["alpn"]
        if v.get("fp"): n["client-fingerprint"]=v["fp"]
        return n
    q=_single_params(u.query)
    insecure=any(q.get(k,"").lower() not in ("","0","false") for k in ("insecure","allowInsecure","skip-cert-verify"))
    if insecure and not allow_insecure:
        raise ValueError("SKIP_CERT_VERIFY")
    net=str(q.get("type","tcp") or "tcp").lower()
    if net=="splithttp": net="xhttp"
    if "plugin" in q or net not in ("tcp","ws","grpc","httpupgrade","h2","http","xhttp"): raise ValueError()
    if kind=="ss" and "@" not in u.netloc:
        u=urlsplit("ss://"+decode(u.netloc)+"#"+u.fragment)
    n=dict(type=kind,name=unquote(u.fragment),server=u.hostname,port=u.port)
    if insecure: n["skip-cert-verify"]=True
    user=unquote(u.username or "")
    pwd=unquote(u.password) if u.password is not None else None
    if kind=="ss":
        n["cipher"],n["password"]=(user,pwd) if pwd is not None else decode(user).split(":",1)
    elif kind in ("trojan","hysteria2","anytls"):
        n["password"]=user+(":"+pwd if pwd is not None else "")
    elif kind=="tuic":
        n["uuid"]=user
        if pwd is not None: n["password"]=pwd
        elif q.get("token"): n["token"]=q["token"]
        n["tls"]=True
    elif kind=="hysteria":
        if q.get("auth"): n["auth-str"]=q["auth"]
        if q.get("upmbps"): n["up"]=q["upmbps"]
        if q.get("downmbps"): n["down"]=q["downmbps"]
        if q.get("protocol"): n["protocol"]=q["protocol"]
        n["tls"]=True
    elif kind=="vless":
        sec=q.get("security","none").lower()
        if sec not in ("none","tls","reality",""): raise ValueError()
        n["uuid"]=user
        if q.get("encryption"): n["encryption"]=q["encryption"]
    elif user: n.update(username=user,password=pwd or "")
    if scheme=="https" or q.get("security","").lower() in ("tls","reality"): n["tls"]=True
    for key,field in [
        ("flow","flow"),("fp","client-fingerprint"),
        ("sni","servername" if kind=="vless" else "sni"),
        ("peer","servername" if kind=="vless" else "sni"),
        ("obfs","obfs"),("obfs-password","obfs-password"),("pinSHA256","fingerprint"),
        ("mport","ports"),("upmbps","up"),("downmbps","down"),
        ("congestion_control","congestion-controller"),("udp_relay_mode","udp-relay-mode"),
    ]:
        if q.get(key) and field not in n: n[field]=q[key]
    if q.get("alpn"):
        alpn=[x.strip() for x in q["alpn"].split(",") if x.strip()]
        if alpn: n["alpn"]=alpn
    if q.get("disable_sni","").lower() in ("1","true"): n["disable-sni"]=True
    if q.get("reduce_rtt","").lower() in ("1","true"): n["reduce-rtt"]=True
    if q.get("security","").lower()=="reality":
        n["reality-opts"]={"public-key":q["pbk"],"short-id":q.get("sid","")}
        if q.get("spx"): n["reality-opts"]["spider-x"]=q["spx"]
    if net in ("ws","httpupgrade"):
        n.update(network=net,**{"ws-opts":{"path":_norm_path(q.get("path")),"headers":{"Host":q.get("host") or u.hostname}}})
    elif net=="grpc":
        n.update(network="grpc",**{"grpc-opts":{"grpc-service-name":q.get("serviceName") or q.get("path") or ""}})
    elif net=="h2":
        n.update(network="h2",**{"h2-opts":{"path":_norm_path(q.get("path")),"host":[q.get("host") or u.hostname]}})
    elif net=="http":
        n.update(network="http",**{"http-opts":{"path":[_norm_path(q.get("path"))],"headers":{"Host":[q.get("host") or u.hostname]}}})
    elif net=="xhttp":
        n.update(network="xhttp",**{"xhttp-opts":{"path":_norm_path(q.get("path")),"mode":q.get("mode") or "auto"}})
    return n


def clean(row,allow_insecure=False):
    if not isinstance(row,dict): raise ValueError()
    row=dict(row)
    kind=str(row.get("type","")).lower().strip()
    row["type"]=TYPE_ALIASES.get(kind,kind)
    if kind=="https": row["tls"]=True
    if row["type"] not in TYPES or row.get("plugin"): raise ValueError()
    for alias,key in (("method","cipher"),("alter-id","alterId"),("pinSHA256","fingerprint"),
                      ("pin-sha256","fingerprint"),("server-name","servername")):
        if alias in row:
            if key in row and row[key]!=row[alias]: raise ValueError()
            row[key]=row.pop(alias)
    if row["type"]=="vmess":
        if row.get("alterId") in ("",None,"0",0): row["alterId"]=0
    if isinstance(row.get("alpn"),str):
        row["alpn"]=[s.strip() for s in row["alpn"].split(",") if s.strip()]
    if row["type"]=="hysteria2" and "auth" in row:
        if row.get("password",row["auth"])!=row["auth"]: raise ValueError()
        row["password"]=row.pop("auth")
    if isinstance(row.get("smux"),dict) and row["smux"].get("enabled") is False: row.pop("smux")
    if row.get("packet-encoding")=="": row.pop("packet-encoding")
    insecure=any(str(row.get(k,"")).lower() not in ("","0","false","none") for k in ("allowInsecure","insecure","skip-cert-verify"))
    if insecure and not allow_insecure:
        raise ValueError("SKIP_CERT_VERIFY")
    if any(k in row for k in ("dialer-proxy","smux","plugin-opts")):
        raise ValueError()
    node={k:v for k,v in row.items() if k in FIELDS}
    for bk in ("tls","udp","skip-cert-verify","tfo","mptcp","reduce-rtt","disable-sni","fast-open","remote-dns-resolve"):
        if bk in node:
            node[bk]=_as_bool(node[bk])
    if insecure and allow_insecure:
        node["skip-cert-verify"]=True
    elif node.get("skip-cert-verify"):
        raise ValueError("SKIP_CERT_VERIFY")
    fp=node.get("fingerprint")
    if isinstance(fp,str) and fp.strip().lower() in UTLS_FINGERPRINTS:
        if not node.get("client-fingerprint"):
            node["client-fingerprint"]=fp.strip().lower()
        node.pop("fingerprint",None)
    if isinstance(node.get("reality-opts"),dict):
        ro=dict(node["reality-opts"])
        if "short-id" in ro and ro["short-id"] is not None and not isinstance(ro["short-id"],str):
            ro["short-id"]=str(ro["short-id"])
        node["reality-opts"]=ro
    if isinstance(node.get("ws-opts"),dict):
        wo=dict(node["ws-opts"])
        wo["path"]=_norm_path(wo.get("path"))
        node["ws-opts"]=wo
    for opt_k in ("sni","servername","client-fingerprint","fingerprint","flow","obfs"):
        if node.get(opt_k)=="":
            node.pop(opt_k,None)
    if node.get("alpn")==[]:
        node.pop("alpn",None)
    host=node.get("server")
    if not isinstance(host,str) or not host.strip(): raise ValueError()
    host=host.strip()
    if ":" in host:
        if "%" in host: raise ValueError()
        if host.startswith("[") and host.endswith("]"): host=host[1:-1]
        node["server"]=str(ipaddress.IPv6Address(host))
        node["port"]=endpoint(f'localhost:{node["port"]}')[1]
    else:
        node["server"],node["port"]=endpoint(f'{host}:{node["port"]}')
    required={
        "ss":["password","cipher"],
        "ssr":["password","cipher","protocol","obfs"],
        "vmess":["uuid"],
        "vless":["uuid"],
        "trojan":["password"],
        "hysteria2":["password"],
        "anytls":["password"],
        "wireguard":["private-key","public-key"],
    }.get(node["type"],[])
    for key in required:
        if not node.get(key): raise ValueError()
    if node["type"]=="tuic" and not (node.get("token") or (node.get("uuid") and node.get("password"))):
        raise ValueError()
    if node["type"]=="hysteria" and not (node.get("auth-str") or node.get("auth_str") or node.get("auth")):
        raise ValueError()
    node["name"]=str(row.get("name") or node["server"])[:90]
    json.dumps(node,allow_nan=False)
    return node


def parse(text,allow_insecure=False):
    entries,counts=parse_report(text,allow_insecure=allow_insecure)
    return entries,sum(counts.values())


def _extract_proxies_yaml(text):
    lines=text.splitlines()
    start=None
    for idx,line in enumerate(lines):
        if line.startswith("proxies:"):
            start=idx
            break
    if start is None:
        return text
    if lines[start].strip()!="proxies:":
        return lines[start]
    out=[lines[start]]
    for line in lines[start+1:]:
        if line and not line[0].isspace() and not line.startswith("#") and not line.startswith("-"):
            break
        out.append(line)
    return "\n".join(out)


def _extract_json_nodes(obj):
    """Adapt SIP008 ({servers:[...]}) and sing-box ({outbounds:[...]}) JSON configs into Clash proxy dicts."""
    if not isinstance(obj,dict):
        return None
    if isinstance(obj.get("servers"),list):
        out=[]
        for s in obj["servers"]:
            if not isinstance(s,dict) or not s.get("server") or not s.get("server_port"):
                continue
            item={"type":"ss","name":s.get("remarks") or s.get("server"),
                  "server":s["server"],"port":s["server_port"],
                  "cipher":s.get("method",""),"password":s.get("password","")}
            if s.get("plugin"): item["plugin"]=s["plugin"]
            out.append(item)
        return out
    if isinstance(obj.get("outbounds"),list):
        out=[]
        for ob in obj["outbounds"]:
            if not isinstance(ob,dict) or not ob.get("server") or not ob.get("server_port"):
                continue
            t=str(ob.get("type","")).lower().strip()
            if t in ("direct","block","dns","selector","urltest"):
                continue
            item={"type":TYPE_ALIASES.get(t,t),"name":ob.get("tag") or ob.get("server"),
                  "server":ob["server"],"port":ob["server_port"]}
            for src_k,dst_k in (("method","cipher"),("password","password"),("uuid","uuid"),
                                ("alter_id","alterId"),("security","cipher"),("flow","flow"),
                                ("username","username"),("congestion_control","congestion-controller"),
                                ("udp_relay_mode","udp-relay-mode")):
                if src_k in ob and ob[src_k] not in (None,""):
                    item[dst_k]=ob[src_k]
            tls=ob.get("tls")
            if isinstance(tls,dict) and tls.get("enabled"):
                item["tls"]=True
                if tls.get("server_name"): item["servername"]=tls["server_name"]
                if tls.get("insecure"): item["skip-cert-verify"]=True
                if tls.get("alpn"): item["alpn"]=tls["alpn"]
                utls=tls.get("utls")
                if isinstance(utls,dict) and utls.get("fingerprint"):
                    item["client-fingerprint"]=utls["fingerprint"]
                real=tls.get("reality")
                if isinstance(real,dict) and real.get("enabled"):
                    item["reality-opts"]={"public-key":real.get("public_key",""),"short-id":real.get("short_id","")}
            tr=ob.get("transport")
            if isinstance(tr,dict) and tr.get("type"):
                nt=str(tr["type"]).lower()
                if nt in ("ws","httpupgrade"):
                    item["network"]=nt
                    item["ws-opts"]={"path":_norm_path(tr.get("path")),"headers":tr.get("headers") or {}}
                elif nt=="grpc":
                    item["network"]="grpc"
                    item["grpc-opts"]={"grpc-service-name":tr.get("service_name") or ""}
            if isinstance(ob.get("obfs"),dict) and ob["obfs"].get("type"):
                item["obfs"]=ob["obfs"]["type"]
                if ob["obfs"].get("password"): item["obfs-password"]=ob["obfs"]["password"]
            out.append(item)
        return out
    return None


def parse_report(text,allow_insecure=False):
    text=text.lstrip("\ufeff").strip()
    if not text:
        raise ValueError("订阅内容为空，请检查链接或重试")
    if len(text.encode())>LIMIT: raise ValueError("订阅文件超过 8 MiB 上限")
    head=text[:512].lower()
    if head.startswith(("<!doctype html","<html","<head","<title")) or "<html" in head:
        raise ValueError("订阅地址返回了网页内容而非节点配置，请检查链接是否失效或被拦截")
    if not any(c in text for c in ":[{"):
        text=decode("".join(text.split()))
    lines=text.splitlines()
    has_proxies_key=any(line.startswith("proxies:") for line in lines)
    if not has_proxies_key and any(line.startswith("proxy-providers:") for line in lines):
        raise ValueError("该订阅使用远程 proxy-providers 嵌套源，请复制里面的订阅链接直接导入")
    if text.startswith(("{","[","- ")) or has_proxies_key:
        target=_extract_proxies_yaml(text) if has_proxies_key else text
        if any(isinstance(t,(yaml.tokens.AnchorToken,yaml.tokens.AliasToken)) for t in yaml.scan(target)):
            raise ValueError("节点列表包含不支持的 YAML 锚点")
        obj=yaml.safe_load(target)
        if isinstance(obj,dict) and not obj.get("proxies") and obj.get("proxy-providers"):
            raise ValueError("该订阅使用远程 proxy-providers 嵌套源，请复制里面的订阅链接直接导入")
        if isinstance(obj,dict) and "proxies" in obj:
            rows=obj["proxies"]
        elif isinstance(obj,dict):
            rows=_extract_json_nodes(obj)
        else:
            rows=obj
    else:
        rows=[s.strip() for s in lines if s.strip() and not s.strip().startswith("#")]
    if not isinstance(rows,list) or not rows:
        if any(line.startswith("proxy-providers:") for line in lines):
            raise ValueError("该订阅使用远程 proxy-providers 嵌套源，请复制里面的订阅链接直接导入")
        raise ValueError("未在订阅中发现任何节点，请检查格式或订阅状态")
    if len(rows)>1500: raise ValueError("单次最多导入 1500 个节点")
    result=[]
    counts={"重复":0,"协议不支持":0,"证书跳过校验":0,"选项或格式不兼容":0}
    valid_types=TYPES|set(TYPE_ALIASES)
    for r in rows:
        try:
            item=uri(r,allow_insecure=allow_insecure) if isinstance(r,str) else r
            if isinstance(item,dict) and str(item.get("type","")).lower().strip() not in valid_types:
                counts["协议不支持"]+=1
                continue
            n=clean(item,allow_insecure=allow_insecure)
            if n not in result: result.append(n)
            else: counts["重复"]+=1
        except ValueError as exc:
            if str(exc)=="SKIP_CERT_VERIFY":
                counts["证书跳过校验"]+=1
            else:
                counts["选项或格式不兼容"]+=1
        except (KeyError,TypeError,AttributeError,OverflowError):
            counts["选项或格式不兼容"]+=1
    if not result:
        detail="、".join(f"{k} {v} 个" for k,v in counts.items() if v)
        raise ValueError("没有可导入的节点"+(f"（已跳过：{detail}）" if detail else "，请检查订阅格式"))
    return result,counts


class SecureRedirect(url.HTTPRedirectHandler):
    def redirect_request(self,req,fp,code,msg,headers,newurl):
        if urlsplit(newurl).scheme!="https": raise ValueError()
        return super().redirect_request(req,fp,code,msg,headers,newurl)


def parse_userinfo(header_value):
    if not header_value:
        return None
    out={}
    for part in str(header_value).split(";"):
        if "=" not in part:
            continue
        k,v=part.split("=",1)
        k=k.strip().lower()
        if k in ("upload","download","total","expire"):
            try:
                num=int(float(v.strip()))
                if num>=0:
                    out[k]=num
            except (ValueError,OverflowError):
                pass
    if not out or ("total" not in out and "upload" not in out and "download" not in out and "expire" not in out):
        return None
    return {
        "upload":out.get("upload",0),
        "download":out.get("download",0),
        "total":out.get("total",0),
        "expire":out.get("expire",0),
    }


def infer_userinfo_from_names(entries):
    remain_txt=""
    expire_txt=""
    for item in entries or ():
        name=str(item.get("name","") if isinstance(item,dict) else item)
        if not remain_txt:
            m=re.search(r"(?:剩余流量|可用流量|流量剩余)\s*[:：]?\s*([0-9.]+\s*[KMGTP]?i?B)",name,re.I)
            if m:
                remain_txt=m.group(1).strip()
        if not expire_txt:
            m=re.search(r"(?:到期|过期|有效期)\s*[:：]?\s*([0-9]{4}[-/.][0-9]{1,2}[-/.][0-9]{1,2}|长期有效|永不过期)",name,re.I)
            if m:
                expire_txt=m.group(1).strip()
    if not remain_txt and not expire_txt:
        return None
    return {"remainText":remain_txt,"expireText":expire_txt}


_LAST_USERINFO={}


def last_userinfo(address):
    return _LAST_USERINFO.pop(address,None)


def _decode_response_bytes(raw,encoding_hdr=""):
    enc=str(encoding_hdr or "").lower()
    if raw[:2]==b"\x1f\x8b" or "gzip" in enc:
        raw=gzip.decompress(raw)
    elif "deflate" in enc:
        try: raw=zlib.decompress(raw)
        except zlib.error: raw=zlib.decompress(raw,-zlib.MAX_WBITS)
    if len(raw)>LIMIT:
        raise ValueError("订阅文件超过 8 MiB 上限")
    return raw.decode("utf-8-sig")


def _looks_html(text):
    head=text.lstrip("\ufeff").strip()[:512].lower()
    return head.startswith(("<!doctype html","<html","<head","<title")) or "<html" in head


def fetch_with_meta(address,proxies=None,user_agent=""):
    address=extract_subscribe_url(address)
    if urlsplit(address).scheme!="https": raise ValueError()
    opener=url.build_opener(url.ProxyHandler(proxies or {}),SecureRedirect())
    last_text=""
    last_info=None
    last_err=None
    default_uas=("clash.meta/1.19.20","ClashVerge/2.2.3","Shadowrocket/2199","v2rayN/7.0")
    custom_ua="".join(ch for ch in str(user_agent or "").strip() if 32<=ord(ch)<=126)[:120]
    uas=(custom_ua,)+tuple(u for u in default_uas if u!=custom_ua) if custom_ua else default_uas
    for ua in uas:
        req=url.Request(address,headers={"User-Agent":ua,"Accept-Encoding":"gzip, deflate, identity"})
        try:
            with opener.open(req,timeout=12) as resp:
                raw=resp.read(LIMIT+1)
                text=_decode_response_bytes(raw,resp.headers.get("Content-Encoding",""))
                info=parse_userinfo(resp.headers.get("Subscription-Userinfo") or resp.headers.get("subscription-userinfo"))
            last_text,last_info=text,info
            if text.strip() and not _looks_html(text):
                return text,{"userinfo":info}
        except urllib.error.HTTPError as exc:
            last_err=exc
            if exc.code not in (403,406,415,429):
                raise
        except Exception as exc:
            last_err=exc
            if ua==uas[-1] and not last_text:
                raise
    if last_text:
        return last_text,{"userinfo":last_info}
    if last_err:
        raise last_err
    return "",{"userinfo":None}


def fetch(address,proxies=None,user_agent=""):
    text,meta=fetch_with_meta(address,proxies=proxies,user_agent=user_agent)
    if meta.get("userinfo"):
        _LAST_USERINFO[address]=meta["userinfo"]
    else:
        _LAST_USERINFO.pop(address,None)
    return text
