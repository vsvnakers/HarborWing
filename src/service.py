"""Native desktop IPC. Only public display fields leave the Python process."""
import asyncio as aio
import base64
import copy
import json
import hashlib
import os
import re
import secrets
from engine import pump
import subprocess
import sys
import time
from urllib.parse import urlsplit
import apphost
import bridge as b
import clinic
import cores
import diagnose
import filters
import geodata
import health
import inherit
import messages
import migrate
import nodes
import processes
import snapshots
import takeover
import traffic_history
import updater

ROOT=b.ROOT
DEFAULT="https://www.gstatic.com/generate_204"
MODES=("follow","local","system","tun")
DEFAULT_EXTENSIONS={"globe":True,"miniGlobe":False,"privacy":False,"commandPalette":True,"floatBar":False}
DEFAULT_HOME_LAYOUT={
    "order":["traffic","widgets","miniGlobe","recent"],
    "show":{"traffic":True,"widgets":True,"recent":True},
    "widgets":{"subUsage":True,"favNodes":True,"aiQuick":False,"healthMini":False},
}
SCENE_IDS=("daily","dev","ai","game","media","eco")

def normalize_extensions(raw):
    out=dict(DEFAULT_EXTENSIONS)
    if isinstance(raw,dict):
        for k in DEFAULT_EXTENSIONS:
            if k in raw:
                out[k]=bool(raw[k])
    return out

def normalize_home_layout(raw):
    base_order=list(DEFAULT_HOME_LAYOUT["order"])
    out={
        "order":list(base_order),
        "show":dict(DEFAULT_HOME_LAYOUT["show"]),
        "widgets":dict(DEFAULT_HOME_LAYOUT["widgets"]),
    }
    if not isinstance(raw,dict): return out
    if isinstance(raw.get("order"),list):
        seen=[]
        for k in raw["order"]:
            if k in base_order and k not in seen: seen.append(k)
        for k in base_order:
            if k not in seen: seen.append(k)
        out["order"]=seen
    if isinstance(raw.get("show"),dict):
        for k in out["show"]:
            if k in raw["show"]: out["show"][k]=bool(raw["show"][k])
    if isinstance(raw.get("widgets"),dict):
        for k in out["widgets"]:
            if k in raw["widgets"]: out["widgets"][k]=bool(raw["widgets"][k])
    return out

def startup_modes():
    return ("manual","last","follow","local","system","tun") if b.WINDOWS else ("manual","last","follow","local")
PREF=b.HOME/"appearance.txt"
APPEARANCE_FILE=b.HOME/"appearance.json"
WALLPAPER_FILE=b.HOME/"wallpaper.img"
UI_STYLES=("harbor","aurora","sakura","forest","cyber","minimal")
BG_PRESETS=("none","mesh","waves","grid","sunset","custom")
RADIUS_MODES=("sharp","standard","round")
FONT_STYLES=("system","modern","dengxian","simhei","rounded","serif","fangsong","kaiti","xingkai","mono")
BG_DATA_RE=re.compile(r"^data:image/(png|jpeg|webp);base64,([A-Za-z0-9+/=]+)$")
MAX_BG_BYTES=1572864
_INFO_NODE_RE=re.compile(r"(?i)(剩余|流量|过期|到期|官网|网址|通知|套餐|重置|订阅|traffic|expire|renew|notice|status|website|channel)")


def _pick_real_node(pool):
    for idx, n in enumerate(pool):
        name = str(n.get("name") or "")
        if name and not _INFO_NODE_RE.search(name):
            return idx
    return 0


def _remove_node_index(d, i, empty_default="BLOCK"):
    d["nodes"].pop(i)
    if len(d["nodes"]) < 2:
        d["automatic"] = False
        d["autoFast"] = False
    if i <= d["selected"]:
        d["selected"] = max(0, d["selected"] - 1)
    if not d["nodes"] and d["default"] == "PROXY":
        d["default"] = empty_default
    for ch in d.get("channels", ()):
        ex = str(ch.get("exit", ""))
        if ex.startswith("N") and ex[1:].isdigit():
            idx = int(ex[1:])
            if idx == i:
                ch["exit"] = "PROXY"
                if not d["nodes"]:
                    ch["enabled"] = False
            elif idx > i:
                ch["exit"] = f"N{idx-1}"
        elif not d["nodes"] and ex not in ("DIRECT", "BLOCK"):
            ch["enabled"] = False
    reindexed = []
    for raw_ln in d.get("lines", "").splitlines():
        stripped = raw_ln.strip()
        prefix = ""
        body = stripped
        if stripped.startswith("#"):
            prefix = "# "
            body = stripped[1:].strip()
        parts = body.split()
        if len(parts) == 2 and filters.is_node_action(parts[0].upper()):
            idx = int(parts[0][1:])
            if idx == i:
                reindexed.append(f"{prefix}PROXY {parts[1]}")
            elif idx > i:
                reindexed.append(f"{prefix}N{idx-1} {parts[1]}")
            else:
                reindexed.append(raw_ln)
        else:
            reindexed.append(raw_ln)
    d["lines"] = "\n".join(reindexed)


UI_LANGUAGES = messages.LANGUAGES

def _default_appearance():
    return dict(style="harbor",bgPreset="none",bgOpacity=55,bgBlur=6,cardOpacity=86,radius="standard",font="system",hasBg=False,bgMime="",lang="zh",themeSchedule="off",themeLightHour=7,themeDarkHour=19,reduceMotion=False)


def _validate_image_magic(mime,raw):
    if mime=="png": return raw.startswith(b"\x89PNG\r\n\x1a\n")
    if mime=="jpeg": return raw.startswith(b"\xff\xd8\xff")
    if mime=="webp": return len(raw)>=12 and raw[:4]==b"RIFF" and raw[8:12]==b"WEBP"
    return False

class Service:
    def __init__(self,send):
        self.send=send
        self.data=dict(engine=cores.DEFAULT_ENGINE,dnsMode="off",dnsPort=1053,doh="",nodes=[],selected=0,port=7890,portMode="auto",speedRegion="",default="DIRECT",lines="BLOCK ads.example.org",
                       auto=False,automatic=False,autoFast=False,fallback=True,autoTakeover=False,autostartSilent=True,startupMode="manual",lastActiveMode="",target=DEFAULT,sources=[],activeSource="",ruleSources=[],pins=[],
                       bypass=list(inherit.DEFAULT_BYPASS),
                       channels=[dict(c) for c in filters.DEFAULT_CHANNELS],
                       advanced=copy.deepcopy(b.DEFAULT_ADVANCED),
                       extensions=dict(DEFAULT_EXTENSIONS),
                       activeScene="",
                       homeLayout=copy.deepcopy(DEFAULT_HOME_LAYOUT))
        self.data.update(b.load())
        self.data["advanced"]=b.normalize_advanced(self.data.get("advanced"))
        self.data["extensions"]=normalize_extensions(self.data.get("extensions"))
        self.data["homeLayout"]=normalize_home_layout(self.data.get("homeLayout"))
        if self.data.get("activeScene") not in SCENE_IDS:
            self.data["activeScene"]=""
        self.data.pop("manualTakeover", None)
        self.data["autoTakeover"]=bool(self.data.get("autoTakeover",False))
        self.data["autostartSilent"]=bool(self.data.get("autostartSilent",True))
        if self.data["startupMode"] not in startup_modes():
            self.data["startupMode"]="manual"
        if self.data.get("lastActiveMode","") not in MODES:
            self.data["lastActiveMode"]=""
        self.autostart_elevated=False
        self._pending_boot_mode=""
        self._boot_net_timeout=10.0
        self.temp_pause=None
        self.temp_rules=[]
        self.temp_node=None
        if not isinstance(self.data.get("pins"), list):
            self.data["pins"]=[]
        self._last_resume=0.0
        if not isinstance(self.data.get("bypass"), list):
            self.data["bypass"]=list(inherit.DEFAULT_BYPASS)
        self.data["engine"]=cores.preferred_engine(self.data["engine"])
        if not isinstance(self.data.get("channels"), list) or not self.data["channels"]:
            self.data["channels"]=[dict(c) for c in filters.DEFAULT_CHANNELS]
        else:
            filters.complete_channels(self.data["channels"])
        if not isinstance(self.data.get("ruleSources"), list):
            self.data["ruleSources"]=[]
        if not self.data["nodes"] and self.data.get("server"):
            self.data["nodes"]=nodes.parse(self.data["server"])[0]
        self._normalize_sources(self.data)
        self.data["port"]=int(self.data["port"])
        self._checked_nodes=None
        self._client_candidates={}
        self.ports=inherit.PortHistory()
        self.port_target=self.data["port"]
        self.speed_done=self.speed_total=0
        self.speed_task=None
        self.speed_scope=""
        self.manual_takeover=bool(self.data["autoTakeover"])
        self.platform=cores.platform_status()
        self.management_port=None
        self.leases=[]
        self.lease_time=0
        self.mode=("system" if b.WINDOWS else "local") if self.data["nodes"] else "follow"
        self.core=self.guard=self.snapshot=None
        self.system=self.testing=self.busy=False
        self.port=0
        self.upstream=""
        self.bypass_count=0
        self.names={}
        self.delays={}
        self.probe_times={}
        self.selection_undo=None
        self.route_revision=0
        self.compiled_regions={}
        self.checking_service=False
        self._undo_revision=-1
        self.probe_issues={}
        self.channel_tracker=processes.ChannelTracker()
        self.history=traffic_history.History(b.HOME,b.RUST_ONLY)
        self.usage_session=None
        self.detail_views={}
        self.clinic_views={}
        self.node_stats=health.NodeStats()
        self.next_test=self.next_follow=self.next_refresh=0
        self.next_geo_sync=0
        self.geo_sync_task=None
        self.retries=0
        self.guard_task=None
        self.lock=aio.Lock()
        self.tasks=set()
        self.closing=False
        self.started=0
        self.health_msg=""
        self.theme="auto"
        self.appearance=_default_appearance()
        self.wallpaper_uri=""
        self._wallpaper_sent=False
        self._load_appearance()

    def _load_appearance(self):
        if PREF.exists():
            self.theme={"深色":"dark","浅色":"light"}.get(PREF.read_text("utf8").strip(),"auto")
        if APPEARANCE_FILE.exists():
            try:
                saved=json.loads(APPEARANCE_FILE.read_text("utf8"))
                if isinstance(saved,dict):
                    if saved.get("theme") in ("auto","light","dark"): self.theme=saved["theme"]
                    if saved.get("style") in UI_STYLES: self.appearance["style"]=saved["style"]
                    if saved.get("bgPreset") in BG_PRESETS: self.appearance["bgPreset"]=saved["bgPreset"]
                    if saved.get("radius") in RADIUS_MODES: self.appearance["radius"]=saved["radius"]
                    _f = "modern" if saved.get("font") == "clean" else saved.get("font")
                    if _f in FONT_STYLES: self.appearance["font"]=_f
                    if saved.get("lang") in UI_LANGUAGES: self.appearance["lang"]=saved["lang"]
                    for k,lo,hi in (("bgOpacity",10,100),("bgBlur",0,32),("cardOpacity",10,100),("themeLightHour",4,12),("themeDarkHour",15,23)):
                        if k in saved:
                            self.appearance[k]=max(lo,min(hi,int(saved[k])))
                    if saved.get("themeSchedule") in ("off","auto"):
                        self.appearance["themeSchedule"]=saved["themeSchedule"]
                    if "reduceMotion" in saved:
                        self.appearance["reduceMotion"]=bool(saved["reduceMotion"])
                    if saved.get("bgMime") in ("png","jpeg","webp"):
                        self.appearance["bgMime"]=saved["bgMime"]
            except Exception:
                pass
        if WALLPAPER_FILE.is_file() and self.appearance.get("bgMime") in ("png","jpeg","webp"):
            try:
                raw=WALLPAPER_FILE.read_bytes()
                if 0<len(raw)<=MAX_BG_BYTES and _validate_image_magic(self.appearance["bgMime"],raw):
                    b64=base64.b64encode(raw).decode("ascii")
                    self.wallpaper_uri=f"data:image/{self.appearance['bgMime']};base64,{b64}"
                    self.appearance["hasBg"]=True
                else:
                    self.appearance["hasBg"]=False
            except OSError:
                self.appearance["hasBg"]=False
        else:
            self.appearance["hasBg"]=False
            if self.appearance["bgPreset"]=="custom": self.appearance["bgPreset"]="none"

    def _save_appearance(self):
        payload=dict(self.appearance,theme=self.theme)
        tmp=APPEARANCE_FILE.with_suffix(".tmp")
        tmp.write_text(json.dumps(payload,ensure_ascii=False),encoding="utf8")
        tmp.replace(APPEARANCE_FILE)
        PREF.write_text({"auto":"跟随系统","dark":"深色","light":"浅色"}[self.theme],encoding="utf8")

    def send_wallpaper(self):
        self._wallpaper_sent=True
        self.send(dict(event="wallpaper",data=self.wallpaper_uri))

    def task(self,coro):
        if self.closing:
            coro.close()
            return
        task=aio.create_task(coro)
        self.tasks.add(task)
        task.add_done_callback(self.tasks.discard)
        return task

    @property
    def language(self):
        return self.appearance.get("lang","zh")

    def log(self,msg,kind="info"):
        # Retain translations only in the bounded UI log, never in history storage.
        labels=msg if isinstance(msg,dict) else {l:messages.localize(l,msg) for l in UI_LANGUAGES}
        self.send(dict(event="notice",message=labels[self.language],translations=labels,
                       kind=kind,time=time.strftime("%H:%M:%S")))

    def _system_proxy_owner(self):
        if self.system or not b.WINDOWS:
            return ""
        try:
            raw, _, pac, auto = inherit.read_system()
            if pac or (auto and not raw):
                return "PAC"
            return str(raw or "").strip()
        except OSError:
            return ""

    def _public_proxy_owner(self):
        owner=self._system_proxy_owner()
        return "手动代理" if any(x in owner for x in ("@", "?", "#")) else owner

    def _own_pids(self):
        proc=getattr(self.core,"proc",None) if self.core else None
        pid=getattr(proc,"pid",None) if proc else None
        return [pid] if pid else []

    def _port_occupant(self,refresh=False):
        if not b.WINDOWS:
            return None
        now=time.monotonic()
        cache=getattr(self,"_occ_cache",None)
        if not refresh and cache and now-cache[0]<1.5:
            return cache[1]
        target=None
        if self.core and self.port!=self.port_target and self.port_target:
            target=self.port_target
        elif not self.system:
            try: target=inherit.system_port(inherit.read_system())
            except OSError: target=None
            if not target and (not self.core or self.port!=self.data["port"]):
                if inherit._port_in_use(self.data["port"]):
                    target=self.data["port"]
        occ=None
        if target:
            info=takeover.inspect_port(target,exclude_pids=self._own_pids())
            if info:
                occ={k:info[k] for k in ("port","app","names","pids","stoppable","reason")}
        self._occ_cache=(now,occ)
        return occ

    def state(self):
        d=self.data
        if self._checked_nodes is not d["nodes"]:
            self._issues=[cores.node_issue(n) for n in d["nodes"]]
            self._checked_nodes=d["nodes"]
        pinned=set(d.get("pins",()))
        resolved=self.compiled_regions if self.core and self.mode!="follow" else self.region_choices(d)
        run_enabled=b.autostart_get()
        self.send(dict(event="state",routeRevision=self.route_revision,canUndo=self._can_undo(),
            regionChoices=resolved,probeTimes=self.probe_times,systemActive=self.system,platform=self.platform,rustOnly=b.RUST_ONLY,doh=d.get("doh",""),dnsMode=d["dnsMode"],dnsPort=d["dnsPort"],engine=d["engine"],rustAvailable=bool(cores.rust_binary()),mode=self.mode,running=bool(self.core),started=self.started,
            port=self.port,upstream=self.upstream,bypassCount=self.bypass_count,
            systemProxyOwner=self._public_proxy_owner(),
            portOccupant=self._port_occupant(),
            portMode=d["portMode"],inheritedPort=self.ports.last,portTarget=self.port_target,
            manualTakeover=self.manual_takeover,
            portShifted=bool(self.core and self.port!=self.port_target),
            speedScope=messages.scope(self.language,self.speed_scope,filters.REGION_LABELS),speedRegion=d["speedRegion"],speedDone=self.speed_done,speedTotal=self.speed_total,
            busy=self.busy,testing=self.testing,theme=self.theme,
            appearance={k:v for k,v in self.appearance.items() if k!="bgMime"},
            advanced=b.normalize_advanced(d.get("advanced")),
            extensions=normalize_extensions(d.get("extensions")),
            activeScene=d.get("activeScene",""),
            homeLayout=normalize_home_layout(d.get("homeLayout")),
            snapshots=snapshots.list_public(),
            tempOps=self._temp_ops_state(),
            preferred=d["selected"],active=self.guard.active if self.guard else d["selected"],
            appVersion=updater.current_version(),
            recovery=b.BACKUP.exists() and not self.system,health=messages.localize(self.language,self.health_msg),
            nodes=[dict(name=n["name"],type=n["type"],server=n["server"],port=n["port"],rustIssue=messages.localize(self.language,issue),
                        eligible=filters.eligible(n) and not (d["engine"]=="rust" and issue),
                        aiEligible=filters.ai_eligible(n),pinned=self._node_key(n) in pinned,info=nodes.is_info_node(n))
                   for n,issue in zip(d["nodes"],self._issues)],
            regions=filters.available_regions(d["nodes"]),
            delays=self.delays,probeIssues=self.probe_issues,nodeHealth=self.node_stats.snapshot(),
            autostart=bool(run_enabled or self.autostart_elevated),
            autostartSilent=bool(d.get("autostartSilent",True)),
            autostartElevated=bool(self.autostart_elevated),
            autostartBlocked=bool(run_enabled and not self.autostart_elevated and not b.autostart_approved()),
            lastActiveMode=d.get("lastActiveMode",""),
            appHost=apphost.public_state(),
            geoStatus=geodata.geo_status(),
            ruleSources=[dict(id=r["id"],name=r["name"],domain=urlsplit(r["url"]).hostname or "",action=r["action"],
                              enabled=bool(r.get("enabled",True)),auto=bool(r.get("auto",True)),
                              updated=int(r.get("updated",0)),count=int(r.get("count",0)))
                         for r in d.get("ruleSources",[]) if isinstance(r,dict) and r.get("id")],
            sources=[dict(
                id=s.get("id",""),
                name=s.get("name") or (urlsplit(s.get("url","")).hostname or "本地配置"),
                domain=urlsplit(s.get("url","")).hostname or "",
                hasUrl=bool(s.get("url")),
                updated=int(s.get("updated",0)),
                count=len(s["nodes"]) if isinstance(s.get("nodes"),list) else len(s.get("names",[])),
                preview=self._source_preview(s),
                auto=bool(s.get("auto",False)),
                usage=s.get("usage"),
                active=bool(s.get("id") and s.get("id")==d.get("activeSource")),
            ) for s in d["sources"]],
            activeSource=d.get("activeSource",""),
            channels=d["channels"],
            bypass=d.get("bypass",list(inherit.DEFAULT_BYPASS)),
            activePreset=(ap:=diagnose.detect_rule_preset(d["lines"],d["default"],bool(d["nodes"]))),
            cnDirectRisk=bool(d["nodes"]) and d.get("default")=="PROXY" and ap!="global_clean" and not diagnose.has_cn_direct(d["lines"],d["default"]),
            **{k:d[k] for k in ("auto","automatic","autoFast","lines","target","default")},fallback=bool(d.get("fallback",True)),autoTakeover=bool(d.get("autoTakeover",False)),startupMode=d["startupMode"],managementPort=self.management_port,preferredPort=d["port"]))
        if not self._wallpaper_sent and self.wallpaper_uri:
            self.send_wallpaper()

    def _plan_port(self,mode,d,snap,claimed=None):
        blocked={self.management_port}
        if d["engine"]=="rust" and d["dnsMode"]!="off":
            blocked.add(int(d["dnsPort"]))
        # A temporarily idle system endpoint is still reserved for its owner.
        if snap and snap[0]:
            try:
                reserved=inherit.local_ports(inherit.parse_servers(snap[0]).values())
            except ValueError:
                if mode=="follow": raise
                reserved={inherit.system_port(snap)}
            blocked.update(port for port in reserved if port!=claimed)
        if mode!="follow":
            blocked.update(inherit.local_ports(d["nodes"]))
        owned={self.port} if self.core and self.port else set()
        original=inherit.system_port(snap)
        if original in owned: original=None
        target,listen=self.ports.choose(d["portMode"],int(d["port"]),blocked,owned)
        return target,listen,original

    @staticmethod
    def policy_nodes(d):
        if d["engine"]!="rust":
            return d["nodes"]
        return [dict(n,type="disabled") if cores.node_issue(n) else n for n in d["nodes"]]

    def region_choices(self,d):
        groups=[c for c in d["channels"] if c.get("enabled") and filters.is_region_action(c.get("exit"))]
        if not groups:
            return {}
        pool=self.policy_nodes(d)
        return {c["id"]:filters.resolve_region(c["exit"][7:],pool,self.delays,self.node_stats,c.get("regionNode"))
                for c in groups}

    def config(self,mode,d,port=None,snapshot=None):
        port=int(d["port"]) if port is None else int(port)
        if not 1<=port<=65535: raise ValueError("端口范围为 1–65535")
        if mode!="follow" and port==self.management_port: raise ValueError("代理端口不能与管理端口相同")
        if mode=="follow":
            snap=snapshot if snapshot is not None else inherit.read_system()
            owned={self.port} if self.core and self.port else set()
            cfg,_=inherit.follow(port,snap,owned,planned=snapshot is not None)
            servers=inherit.parse_servers(snap[0])
            if self.core and self.mode=="follow" and self.port in inherit.local_ports(servers.values()):
                raise ValueError("系统代理指向本工作台，已阻止转发回环")
            label=" · ".join(("" if k=="all" else k.upper()+" ")+f'{v["server"]}:{v["port"]}' for k,v in servers.items())
            return cfg,snap,label or "系统直连"
        pool=self.policy_nodes(d)
        usable_cnt=sum(n.get("type")!="disabled" for n in pool)
        dynamic=health.GROUP if (d["automatic"] or d.get("autoFast")) and usable_cnt>=2 else None
        temp_prefix="\n".join(f"{r['action']} {r['target']}" for r in self._active_temp_rules())
        effective_lines=(temp_prefix+"\n"+d["lines"]) if temp_prefix else d["lines"]
        cfg=b.config(pool,d["selected"],port,d["default"],effective_lines,mode=="tun",d.get("channels",()),delays=self.delays,stats=self.node_stats,rule_sources=d.get("ruleSources",()),strict_exits=d["engine"]=="rust",bypass=d.get("bypass",()),dynamic_group=dynamic,advanced=d.get("advanced"))
        if d["engine"]=="rust" and cfg["proxies"]:
            bad_idx={i for i,n in enumerate(pool) if n.get("type")=="disabled"}
            if bad_idx:
                referenced=set()
                for rule in cfg["rules"]:
                    parts=rule.split(",")
                    act=parts[-2] if parts[-1]=="no-resolve" else parts[-1]
                    act=act.rsplit(":",1)[-1]
                    if len(act)>1 and act[0]=="N" and act[1:].isdigit():
                        referenced.add(int(act[1:]))
                for ri in sorted(referenced):
                    if ri in bad_idx:
                        raise ValueError(cores.node_issue(d["nodes"][ri]))
                if len(bad_idx)==len(d["nodes"]):
                    raise ValueError(cores.node_issue(d["nodes"][d["selected"]]))
                for bi in bad_idx:
                    cfg["proxies"][bi]={"name":f"N{bi}","type":"disabled"}
        if dynamic and any(rule.removesuffix(",no-resolve").endswith(","+dynamic) for rule in cfg["rules"]):
            health.enable(cfg,d["selected"],d["target"],explicit_group=True)
        return cfg,None,""

    async def stop(self):
        if self.guard_task:
            self.guard_task.cancel()
            await aio.gather(self.guard_task,return_exceptions=True)
            self.guard_task=None
        if isinstance(self.core,cores.RustCore) and getattr(self.core,"fake_dns",False):
            try:
                self.leases=await self.core.request("leases")
                self.lease_time=time.monotonic()
            except Exception:
                self.leases=[]
                self.log("未能保留 Fake-IP 映射，请刷新应用 DNS 缓存")
        core,session=self.core,self.usage_session
        if core and session:
            try:
                await aio.wait_for(aio.to_thread(session.poll,core,True,self.data.get("channels",()),True),4)
            except Exception:
                await aio.to_thread(session.sample,{},True)
        self.core=self.usage_session=None
        self.compiled_regions={}
        self.guard=None
        self.channel_tracker.reset()
        self.started=self.port=self.bypass_count=0
        self.upstream=self.health_msg=""
        try:
            if self.system: b.restore()
        finally:
            self.system=False
            b.update_instance_mode("")
            try: await aio.to_thread(apphost.on_service_stop)
            except Exception: pass
            if core:
                cleanup=aio.create_task(core.stop())
                try: await aio.shield(cleanup)
                except aio.CancelledError:
                    await cleanup
                    raise

    def _auto_recover_stale_backup(self):
        """Auto-restore a leftover system-proxy backup from an abnormal exit without clobbering other apps."""
        if not b.BACKUP.exists() or self.system:
            return
        try:
            try:
                snap=inherit.read_system()
                ports=inherit.local_ports(inherit.parse_servers(snap[0]).values())
            except (OSError,ValueError):
                self.log("无法确认系统代理，已暂停自动恢复")
                return
            if snap[2] or any(inherit._port_in_use(port) for port in ports):
                self.log("系统代理端口正在使用，已暂停自动恢复，请手动检查代理设置")
                return
            b.restore()
            self.log("已自动恢复上次异常退出残留的系统代理设置")
        except (ValueError, KeyError, TypeError):
            try:
                b.BACKUP.unlink(missing_ok=True)
            except OSError:
                pass
            self.log("已清理损坏的系统代理备份文件")
        except RuntimeError as exc:
            self.log(str(exc), "error")
        except OSError:
            pass

    async def start(self,mode,d,*,expected_owner=None,claimed=None,clear_pac=False):
        if mode not in MODES: raise ValueError("入口不可用")
        if b.BACKUP.exists() and not self.system:
            self._auto_recover_stale_backup()
        if b.BACKUP.exists() and not self.system: raise RuntimeError("请先恢复上次系统代理")
        if mode=="tun" and not (b.WINDOWS or b.MAC_APP):
            raise RuntimeError("当前平台还不支持 TUN")
        if mode=="tun" and b.WINDOWS and not b.ct.windll.shell32.IsUserAnAdmin():
            raise RuntimeError("TUN 需要管理员权限。普通模式请使用跟随系统或本地代理。")
        if mode=="tun" and b.WINDOWS and d["engine"]=="rust" and not cores.wintun_binary():
            raise ValueError("Rust TUN 需要 wintun.dll（可用 HARBORWING_WINTUN 指定可信 DLL 的绝对路径）")
        if self.system and mode=="follow":
            await self.stop()
        source=None
        if not self.system:
            try: source=inherit.read_system()
            except OSError:
                if mode=="follow": raise
        preferred,listen_port,original=self._plan_port(mode,d,source,claimed)
        cfg,snap,label=self.config(mode,d,port=listen_port,snapshot=source)
        regions=self.region_choices(d) if mode!="follow" else {}
        cores.validate(d["engine"],cfg)
        if (d["engine"]=="rust" and any(rule.startswith("PROCESS-NAME,") for rule in cfg["rules"])
                and not cores.process_tables_available()):
            raise RuntimeError("当前环境无法读取进程表，请检查权限或停用进程规则。配置尚未应用")
        dns=d["engine"]=="rust" and d["dnsMode"]!="off"
        if dns and d["dnsPort"] in (cfg["mixed-port"],self.management_port):
            raise ValueError("DNS 端口与代理或管理端口冲突")
        await self.stop()
        if dns:
            cfg["dns"]={"enable":True,"listen":"127.0.0.1:"+str(d["dnsPort"]),"enhanced-mode":d["dnsMode"]}
        if d["engine"]=="rust" and d.get("doh") and "dns" in cfg:
            cfg["dns"]["nameserver"]=[d["doh"]]
        if d["engine"]=="rust" and mode!="follow":
            cfg["fallback"]=bool(d.get("fallback",True))
        # TUN has an internal resolver even with the standalone DNS listener off.
        fake_dns=d["engine"]=="rust" and cfg.get("dns",{}).get("enhanced-mode")=="fake-ip"
        if fake_dns and time.monotonic()-self.lease_time<300:
            cfg["dns"]["leases"]=self.leases
        self.mode=mode
        core=cores.create(d["engine"])
        core.fake_dns=fake_dns
        await core.start(cfg)
        self.core=core
        self.compiled_regions=regions
        self.usage_session=traffic_history.Session(self.history,d["nodes"],mode=="follow")
        self.started=time.time()
        self.port=cfg["mixed-port"]
        self.port_target=preferred
        self.ports.remember(original,self.port)
        b.update_instance_mode(mode)
        try: await aio.to_thread(apphost.sync_active_port,self.port)
        except Exception: pass
        self.names={f"N{i}":n["name"] for i,n in enumerate(d["nodes"])} if snap is None else {n["name"]:n["server"]+":"+str(n["port"]) for n in cfg["proxies"]}
        self.snapshot,self.upstream=snap,label
        self.bypass_count=len(inherit.bypass_rules(snap[1])) if snap and snap[1] else 0
        occupied_msg=""
        if mode=="system":
            self.system=True
            try:
                force=bool(expected_owner is not None or clear_pac)
                b.system_on(self.port,force=force,expected_owner=expected_owner,
                            clean_restore=bool(claimed),bypass=d.get("bypass",()),clear_pac=bool(clear_pac))
            except b.ProxyOccupied as exc:
                self.system=False
                self.mode="local"
                b.update_instance_mode("local")
                occupied_msg=str(exc) or "已保留现有系统代理或 PAC，HarborWing 仅提供本地端口"
            except Exception:
                await self.stop()
                raise
        if cfg.get("proxy-groups"):
            eligible=[i for i,n in enumerate(cfg["proxies"]) if n.get("type")!="disabled" and filters.eligible(d["nodes"][i])]
            pr_adv=b.normalize_advanced(d.get("advanced")).get("probe",{})
            pr_on=bool(pr_adv.get("enabled"))
            self.guard=health.Guard(
                core,d["selected"],len(d["nodes"]),d["target"],stats=self.node_stats,
                auto_fast=bool(d.get("autoFast")),eligible=eligible,
                fail_threshold=pr_adv.get("failThreshold",2) if pr_on else 2,
                cooldown_sec=pr_adv.get("cooldownSec",90) if pr_on else 90,
                auto_fast_delta=pr_adv.get("autoFastDeltaMs",35) if pr_on else 35,
            )
        if self.port!=preferred:
            self.log(messages.variants("port_changed",preferred,self.port))
        self.log({lang:messages.text(lang,"started",cores.LABELS[d["engine"]],self.port,
                                " → "+messages.localize(lang,label) if label else "") for lang in UI_LANGUAGES})
        if occupied_msg:
            self.log(occupied_msg,"error")

    async def update_rules(self, data):
        core = self.core
        if not isinstance(core, cores.RustCore) or core.current_rules is None:
            return False
        mutable = {"lines", "default", "channels", "ruleSources", "bypass"}
        if any(data.get(k) != self.data.get(k) for k in data.keys() | self.data.keys() if k not in mutable):
            return False
        cfg, _, _ = self.config(self.mode, data, port=self.port)
        if bool(cfg.get("proxy-groups")) != bool(self.guard):
            return False
        regions=self.region_choices(data)
        previous = core.current_rules
        try:
            await core.reload_rules(cfg["rules"])
            b.save(data)
        except Exception as exc:
            # Rejected tables never replace the live snapshot.
            if isinstance(exc, ValueError) and core.current_rules is previous:
                raise
            # A lost acknowledgement may mean that the swap already happened.
            try:
                await core.reload_rules(previous)
            except Exception:
                await self.stop()
            raise
        self.data = data
        self.compiled_regions=regions
        self.route_revision+=1
        self.log("分流规则已热更新，现有连接继续运行")
        return True

    def _active_temp_rules(self):
        now=time.monotonic()
        return [r for r in self.temp_rules if not r["until"] or r["until"]>now]

    def _temp_ops_state(self):
        now=time.monotonic()
        pause=None
        if self.temp_pause and (not self.temp_pause["until"] or self.temp_pause["until"]>now):
            pause={k:self.temp_pause[k] for k in ("expiresAt","minutes","resumeMode")}
        rules=[{k:r[k] for k in ("id","action","target","expiresAt","minutes")} for r in self._active_temp_rules()]
        tnode=None
        if self.temp_node and (not self.temp_node["until"] or self.temp_node["until"]>now):
            tnode={k:self.temp_node[k] for k in ("origIndex","tempIndex","origName","tempName","expiresAt","minutes")}
        return {"pause":pause,"rules":rules,"node":tnode}

    async def _reload_temp_rules(self):
        if not self.core or self.mode=="follow":
            self.route_revision+=1
            return
        core=self.core
        if isinstance(core,cores.RustCore) and core.current_rules is not None:
            cfg,_,_=self.config(self.mode,self.data,port=self.port)
            await core.reload_rules(cfg["rules"])
            self.route_revision+=1
        else:
            await self.start(self.mode,self.data)
            self.route_revision+=1

    def _capture_snapshot_if_needed(self, old, new, reason="auto"):
        watched=("lines","default","bypass","channels","nodes","port","portMode","startupMode","advanced")
        if any(old.get(k)!=new.get(k) for k in watched):
            try: snapshots.capture(old, reason=reason)
            except OSError: pass

    async def commit(self,d,mode=None,reload=True,*,snapshot_reason="auto",skip_snapshot=False):
        old=self.data
        previous=self.mode
        was_running=bool(self.core)
        apply=mode is not None or (reload and was_running and self.mode!="follow")
        if apply and mode is None and await self.update_rules(d):
            if not skip_snapshot:
                self._capture_snapshot_if_needed(old, d, reason=snapshot_reason)
            return
        try:
            before=self.core
            if apply: await self.start(mode or previous,d)
            if not skip_snapshot:
                self._capture_snapshot_if_needed(old, d, reason=snapshot_reason)
            b.save(d)
        except Exception:
            if apply and self.core is not before:
                if was_running: await self.start(previous,old)
                elif self.core: await self.stop()
            raise
        if any(old[k]!=d[k] for k in ("engine","nodes","target")):
            self.cancel_speed()
            self.clear_probes()
            self.node_stats.clear()
        self.data=d
        self.route_revision+=1
        self._checked_nodes=None

    def clear_probes(self):
        self.delays.clear()
        self.probe_issues.clear()
        self.probe_times.clear()

    def record_probe(self,i,ms,issue):
        if issue:
            self.probe_issues[i]=issue
        else:
            self.probe_issues.pop(i,None)
        if issue!="unsupported":
            self.node_stats.record(i,ms)
        self.probe_times[i]=int(time.time())
        self.delays[i]=ms or -1
        self.speed_done+=1
        self.send(dict(event="delay",index=i,at=self.probe_times[i],delay=self.delays[i],issue=issue,
                       health=self.node_stats.summary(i),speedDone=self.speed_done))

    def queue_speed(self,indices=None,region=""):
        if self.speed_task and not self.speed_task.done(): return
        # Reserve the slot synchronously, including the gap before the task starts.
        self.speed_task=self.task(self.speed(indices,region))

    def cancel_speed(self):
        if self.speed_task and not self.speed_task.done() and not self.speed_task.cancelling():
            self.speed_task.cancel()

    def test_indices(self, region="", indices=None):
        pool=self.data["nodes"]
        if region and region not in filters.REGION_LABELS:
            raise ValueError("未知测速地区")
        if indices is None: indices=list(range(len(pool)))
        if not isinstance(indices,list) or any(type(i)!=int or not 0<=i<len(pool) for i in indices):
            raise ValueError("节点列表已更新，请重新筛选")
        return [i for i in dict.fromkeys(indices)
                if not region or (filters.ai_eligible(pool[i]) if region=="AI" else
                                  (filters.node_region(pool[i]["name"]) or ("",))[0]==region)]

    async def speed(self, indices=None, region=""):
        if self.testing or not self.data["nodes"]: return
        self.next_test=time.monotonic()+300
        chosen=self.test_indices(region,indices)
        if not chosen: return
        self.testing=True
        self.speed_task=aio.current_task()
        self.speed_done=0
        self.speed_total=len(chosen)
        self.speed_scope=filters.REGION_LABELS.get(region,"全部" if indices is None else "筛选")
        d=self.data
        guard=self.guard
        runner=None
        try:
            self.state()
            runner=cores.create(d["engine"])
            probe_chosen=list(chosen)
            if d["engine"]=="rust":
                compat=[]
                for i in chosen:
                    if cores.node_issue(d["nodes"][i]):
                        self.record_probe(i,None,"unsupported")
                    else:
                        compat.append(i)
                probe_chosen=compat
            if not probe_chosen:
                self.log(messages.variants("skipped",len(chosen)))
                return
            pool=[d["nodes"][i] for i in probe_chosen]
            await runner.start(b.config(pool,0,0,"DIRECT",""))
            pr_adv=b.normalize_advanced(d.get("advanced")).get("probe",{})
            pr_on=bool(pr_adv.get("enabled"))
            conc=int(pr_adv.get("concurrency",10)) if pr_on else 10
            probe_to=(int(pr_adv.get("timeoutMs",3500))/1000.0) if pr_on else 0.0
            delta_ms=int(pr_adv.get("autoFastDeltaMs",35)) if pr_on else 35
            cool_s=int(pr_adv.get("cooldownSec",90)) if pr_on else 90
            sem=aio.Semaphore(max(3,min(20,conc)))
            async def one(slot,i):
                async with sem:
                    # Retry a fast disconnect once on the same node and target.
                    # Never double a full timeout or count the retry as a second sample.
                    started=time.monotonic()
                    for attempt in range(2):
                        try:
                            coro=runner.probe_delay(slot,d["target"])
                            val,issue=await (aio.wait_for(coro,timeout=probe_to) if probe_to>0 else coro)
                        except TimeoutError:
                            val,issue=None,"timeout"
                        except (OSError,ValueError,RuntimeError): val,issue=None,"failed"
                        if self.speed_task.cancelling(): return
                        if (attempt or issue not in ("connect","response","failed")
                                or time.monotonic()-started>=1): break
                        await aio.sleep(0.2)
                    self.record_probe(i,val,issue)
            async with aio.TaskGroup() as group:
                for slot,i in enumerate(probe_chosen):
                    group.create_task(one(slot,i))
            ok=sum(self.delays.get(i,-1)>0 for i in chosen)
            skipped=len(chosen)-len(probe_chosen)
            def summary(lang):
                scope=messages.scope(lang,self.speed_scope,filters.REGION_LABELS)
                parts=[messages.text(lang,"probe_result",scope,ok,len(probe_chosen))]
                if skipped: parts.append(messages.text(lang,"skipped",skipped))
                if not ok: parts.append(messages.text(lang,"probe_hint"))
                return " · ".join(parts)
            self.log({l:summary(l) for l in UI_LANGUAGES})
            # A scoped probe never changes the active route. Manual selection wins.
            if d.get("autoFast") and indices is None and not region and guard:
                async with self.lock:
                    if (self.data is not d or self.guard is not guard or guard.busy
                            or self.mode=="follow" or d["default"]!="PROXY"): return
                    valid=[(self.node_stats.score(i,self.delays[i]),self.delays[i],i)
                           for i in chosen if self.delays.get(i,-1)>0]
                    if not valid: return
                    score,ms,best=min(valid)
                    current=self.delays.get(guard.active,-1)
                    if best!=guard.active and (current<=0 or score+delta_ms<self.node_stats.score(guard.active,current)):
                        await aio.to_thread(health.select,self.core,best)
                        guard.active=best
                        guard.failed=0
                        guard.cooldown=time.monotonic()+cool_s
                        self.health_msg=f"测速自动优选 · {ms} ms · 仅影响新连接"
                        self.log(messages.variants("best",d["nodes"][best]["name"],ms))
        except aio.CancelledError:
            if not self.closing: self.log("已停止本轮测速，代理继续使用当前配置")
            raise
        except Exception: self.log("测速失败，请检查节点参数和内核","error")
        finally:
            try:
                if runner: await runner.stop()
            finally:
                self.speed_task=None
                self.testing=False
                self.state()

    @staticmethod
    def _node_key(node):
        return f"{node.get('type','')}|{node.get('server','')}|{node.get('port','')}|{node.get('name','')}"

    @staticmethod
    def _node_fp(node):
        return hashlib.sha256(json.dumps(node,sort_keys=True).encode()).hexdigest()

    @classmethod
    def _normalize_sources(cls,d):
        if not isinstance(d.get("sources"), list):
            d["sources"]=[]
        pool=d.get("nodes") or []
        fp_map={cls._node_fp(n):n for n in pool if isinstance(n,dict)}
        for idx,s in enumerate(d["sources"]):
            if not isinstance(s,dict): continue
            url=str(s.get("url") or "")
            s["url"]=url
            if not s.get("id"):
                seed=url or str(s.get("name") or f"src-{idx}")
                s["id"]="sub-"+hashlib.sha256(seed.encode("utf8")).hexdigest()[:10]
            if not s.get("name"):
                s["name"]=(urlsplit(url).hostname if url else "") or f"订阅 {idx+1}"
            if not isinstance(s.get("nodes"), list):
                owned=set(s.get("owned") or [])
                matched=[fp_map[fp] for fp in (s.get("owned") or []) if fp in fp_map]
                if not matched and len(d["sources"])==1 and pool:
                    matched=list(pool)
                s["nodes"]=matched
            s["names"]=[n.get("name","") for n in s["nodes"] if isinstance(n,dict)]
            if "updated" not in s: s["updated"]=0
            if "auto" not in s: s["auto"]=bool(url)
        active=str(d.get("activeSource") or "")
        valid_ids={s["id"] for s in d["sources"] if isinstance(s,dict) and s.get("id")}
        if active not in valid_ids:
            d["activeSource"]=d["sources"][0]["id"] if len(d["sources"])==1 and pool else ""

    async def merge(self,d,msg):
        url=nodes.extract_subscribe_url(msg.get("url",""))
        src=None
        meta={}
        if msg["cmd"]=="refresh":
            src=d["sources"][msg["i"]]
            url=nodes.extract_subscribe_url(src.get("url",""))
            if not url: raise ValueError("本地配置没有订阅地址，无法在线刷新")
        allow_insecure=bool(msg.get("allowInsecure") or (src and src.get("allowInsecure")))
        if msg.get("offlineText") is not None:
            raw=msg["offlineText"]
        elif url:
            if self.system and self.mode=="follow":
                raise ValueError("请先退出跟随系统代理模式再更新订阅，避免本机转发回环")
            # Try direct first when HarborWing is running (no loopback); if blocked, fallback to our own proxy.
            attempts=[]
            if self.core and self.port and self.mode!="follow":
                attempts=[{},{"https":f"http://127.0.0.1:{self.port}"}]
            else:
                ext=inherit.subscription_proxy()
                attempts=[ext,{}] if ext else [{}]
            sub_adv=b.normalize_advanced(d.get("advanced")).get("subscription",{})
            sub_ua=""
            if sub_adv.get("enabled"):
                ua_key=sub_adv.get("userAgent","auto")
                sub_ua={"flclash":"FlClash/0.8.90 clash-verge mihomo/1.19.20","clash_verge":"ClashVerge/2.2.3","mihomo":"clash.meta/1.19.20","custom":sub_adv.get("customUa","")}.get(ua_key,"")
            raw=None
            for px in attempts:
                try:
                    raw=await (aio.to_thread(nodes.fetch,url,px,user_agent=sub_ua) if sub_ua else aio.to_thread(nodes.fetch,url,px))
                    meta={"userinfo":nodes.last_userinfo(url)}
                    break
                except Exception:
                    continue
            if raw is None:
                raise ValueError("订阅获取失败，请检查网络、代理状态和 HTTPS 地址") from None
        else: raw=msg["text"]
        try: entries,counts=await aio.to_thread(nodes.parse_report,raw,allow_insecure)
        except ValueError as exc:
            if src and src.get("nodes"):
                raise ValueError("订阅返回为空或格式异常，已自动保留原有可用节点") from None
            raise ValueError(str(exc)[:140] or "没有可导入的节点，请检查订阅格式") from None
        except Exception:
            if src and src.get("nodes"):
                raise ValueError("订阅解析异常，已自动保留原有可用节点") from None
            raise ValueError("没有可导入的节点，请检查订阅格式或文件大小限制") from None
        if not entries:
            if src and src.get("nodes"):
                raise ValueError("订阅返回为空或无有效节点，已自动保留原有可用节点")
            raise ValueError("没有可导入的节点，请检查订阅格式")
        sub_adv=b.normalize_advanced(d.get("advanced")).get("subscription",{})
        if sub_adv.get("enabled"):
            excl=[x.strip().lower() for x in str(sub_adv.get("excludeKeywords") or "").splitlines() if x.strip()]
            if excl:
                kept=[n for n in entries if not any(k in str(n.get("name","")).lower() for k in excl)]
                if kept:
                    dropped=len(entries)-len(kept)
                    if dropped: counts["过滤"]=counts.get("过滤",0)+dropped
                    entries=kept
            strips=[x.strip() for x in str(sub_adv.get("stripPrefixes") or "").splitlines() if x.strip()]
            if strips:
                for n in entries:
                    nm=str(n.get("name",""))
                    for pref in strips:
                        if nm.startswith(pref) and len(nm)>len(pref):
                            nm=nm[len(pref):].lstrip(" -_|·")
                    if nm: n["name"]=nm[:90]
        if len(entries)>1500: raise ValueError("最多支持 1500 个节点")
        usage=meta.get("userinfo") or msg.get("usage") or nodes.infer_userinfo_from_names(entries)
        had_nodes=bool(d["nodes"])
        profile_name=str(msg.get("profileName") or "").strip()[:48]
        create_profile=bool(src or (url and msg.get("remember")) or profile_name)
        added=updated=removed_sub=0
        if create_profile:
            new_fps={self._node_fp(n) for n in entries}
            if not src:
                if url:
                    src=next((s for s in d["sources"] if s.get("url")==url),None)
                if not src and profile_name:
                    src=next((s for s in d["sources"] if not s.get("url") and s.get("name")==profile_name),None)
                if not src and new_fps:
                    # Upgrade any previously imported numeric-ID local card with the exact same nodes in place.
                    src=next((s for s in d["sources"] if not s.get("url") and str(s.get("name","")).isdigit()
                              and {self._node_fp(n) for n in (s.get("nodes") or [])}==new_fps),None)
            is_new=src is None
            if is_new:
                label=profile_name or (urlsplit(url).hostname if url else "") or f"订阅 {len(d['sources'])+1}"
                src=dict(id="sub-"+secrets.token_hex(6),name=label,url=url if (url and msg.get("remember",True)) else "",
                         nodes=[],names=[],owned=[],auto=bool(url and msg.get("remember",True)),updated=0)
                d["sources"].append(src)
            else:
                if src.get("nodes"):
                    try: snapshots.capture(self.data, reason="sub_refresh")
                    except Exception: pass
                if profile_name and (not src.get("name") or str(src.get("name","")).isdigit()):
                    src["name"]=profile_name
                if url and msg.get("remember",True) and not src.get("url"):
                    src["url"]=url
                    src["auto"]=True
            old_fps={self._node_fp(n) for n in (src.get("nodes") or [])}
            old_keys={self._node_key(n):self._node_fp(n) for n in (src.get("nodes") or [])}
            removed_sub=len(old_fps-new_fps) if not is_new else 0
            for n in entries:
                fp=self._node_fp(n)
                if fp in old_fps:
                    counts["重复"]+=1
                elif self._node_key(n) in old_keys:
                    updated+=1
                else:
                    added+=1
            src["nodes"]=list(entries)
            src["names"]=[x["name"] for x in entries]
            src["owned"]=sorted({self._node_fp(n) for n in entries})
            src["updated"]=int(msg.get("updated") or time.time())
            if allow_insecure: src["allowInsecure"]=True
            if usage: src["usage"]=usage
            activate=(msg["cmd"]=="import" and not msg.get("mergeIntoCurrent")) or (
                msg["cmd"]=="refresh" and (src["id"]==d.get("activeSource") or len(d["sources"])==1)
            )
            if activate:
                prev_key=self._node_key(d["nodes"][d["selected"]]) if 0<=d["selected"]<len(d["nodes"]) else ""
                d["activeSource"]=src["id"]
                d["nodes"]=list(entries)
                matched_sel=next((idx for idx,nd in enumerate(entries) if self._node_key(nd)==prev_key and not nodes.is_info_node(nd)),None)
                if matched_sel is not None:
                    d["selected"]=matched_sel
                else:
                    d["selected"]=_pick_real_node(entries)
                if msg["cmd"]=="import":
                    added=len(entries)
        else:
            pool=d["nodes"]
            for n in entries:
                if n in pool:
                    counts["重复"]+=1
                    continue
                pool.append(n)
                added+=1
            if len(pool)>1500: raise ValueError("最多支持 1500 个节点")
            if pool and (not had_nodes or not 0<=d["selected"]<len(pool) or nodes.is_info_node(pool[d["selected"]])):
                d["selected"]=_pick_real_node(pool)
            act_src=next((s for s in d["sources"] if s.get("id")==d.get("activeSource")),None)
            if act_src is not None:
                act_src["nodes"]=list(pool)
                act_src["names"]=[x["name"] for x in pool]
        if not had_nodes and d["nodes"] and d.get("lines")=="BLOCK ads.example.org" and d.get("default")=="DIRECT":
            tpl=diagnose.RULE_PRESETS["cn_smart"]
            d["lines"]=tpl["lines"]
            d["default"]=tpl["default"]
        if d["nodes"] and not self.core and self.mode=="follow":
            self.mode="system" if b.WINDOWS else "local"
        await self.commit(d,reload=bool(added or updated or (create_profile and msg["cmd"]=="import")))
        if added or updated or (create_profile and msg["cmd"]=="import"): self.clear_probes()
        extra_delta=[]
        if removed_sub: extra_delta.append(f"移除失效 {removed_sub}")
        if msg["cmd"]=="refresh" and create_profile: extra_delta.append(f"当前共 {len(entries)} 个")
        reasons="，".join([f"{key} {value}" for key,value in counts.items() if value]+extra_delta)
        labels=messages.variants("import",added,updated)
        if reasons:
            for lang in labels:
                labels[lang]+= "，跳过 "+reasons if lang=="zh" else " · "+messages.text(lang,"import_skip",sum(counts.values()))
        self.log(labels)
        if msg["cmd"]=="import": self.send({"event":"imported"})
        if added or updated: self.next_test=0

    def _can_undo(self):
        return self.selection_undo is not None and self._undo_revision==self.route_revision

    async def _apply_main(self,d,launch=False):
        # A choice made while stopped or following the system only updates preferences.
        if launch and (not self.core or self.mode=="follow"):
            await self.commit(d,mode="local")
        elif not self.core or self.mode=="follow":
            await self.commit(d,reload=False)
        elif self.guard and not self.guard.busy and self.data["default"]==d["default"]=="PROXY":
            previous=self.guard.active
            await aio.to_thread(health.select,self.core,d["selected"])
            try:
                await self.commit(d,reload=False)
            except Exception:
                await aio.to_thread(health.select,self.core,previous)
                raise
            self.guard.active=d["selected"]
            self.guard.failed=0
            self.guard.cooldown=time.monotonic()+90
        else:
            await self.commit(d,mode=self.mode)

    async def change_selection(self,d,msg):
        if msg.get("revision",self.route_revision)!=self.route_revision:
            raise ValueError("配置已变更，请重新选择")
        if msg["cmd"]=="undoSelection":
            if not self._can_undo():
                raise ValueError("配置已变更，请重新选择")
            previous=self.selection_undo
            d.update(previous)
            if "channels" in previous:
                await self.commit(d)
            else:
                await self._apply_main(d)
            self.selection_undo=None
            self.log("已撤销节点切换")
            return
        cid=msg.get("id") if msg.get("scope")=="channel" else None
        group=next((c for c in d["channels"] if c.get("id")==cid),None) if cid else None
        if msg.get("scope")=="channel" and not group:
            raise ValueError("未找到频道")
        auto=msg.get("strategy") in ("smart","latency")
        rotate=msg["cmd"]=="rotate"
        pool=self.policy_nodes(d)
        active=self.guard.active if self.guard else d["selected"]
        policy=group.get("exit") if group and group.get("enabled") else "PROXY"
        region=policy[7:] if filters.is_region_action(policy) else ""
        current=active
        if region:
            # A fresh probe alone does not alter the route already compiled into the engine.
            if cid in self.compiled_regions:
                current=self.compiled_regions[cid]
            else:
                current=filters.resolve_region(region,pool,self.delays,self.node_stats,group.get("regionNode"))
        elif filters.is_node_action(policy):
            current=int(policy[1:])
        if rotate or auto:
            allowed=set(self.test_indices("",msg["indices"])) if auto and "indices" in msg else None
            choices=[i for i,n in enumerate(pool) if filters.eligible(n,region)
                     and (not rotate or i!=current) and (allowed is None or i in allowed)
                     and (not auto or self.delays.get(i,-1)>0)]
            if not choices:
                raise ValueError("没有符合条件的可用节点，已保留原选择")
            if rotate and not region and current is not None and 0<=current<len(pool):
                reg=filters.node_region(pool[current]["name"])
                choices=[i for i in choices if reg and filters.node_region(pool[i]["name"])==reg] or choices
            def rank(i):
                delay=self.delays.get(i,0)
                if delay<=0:
                    return (2 if i in self.delays else 1,0,i)
                return (0,delay if msg.get("strategy")=="latency" else self.node_stats.score(i,delay),i)
            idx=min(choices,key=rank)
        else:
            idx=msg.get("i")
            if type(idx) is not int or not 0<=idx<len(pool) or not filters.eligible(pool[idx]):
                raise ValueError("未选择节点或节点不可用")
        if group:
            previous=dict(channels=self.data["channels"])
            if region and (rotate or auto):
                # A preference survives index changes, never a change of policy/eligibility.
                group["regionNode"]=filters.node_id(pool[idx])
            else:
                group.pop("regionNode",None)
                group["exit"]=f"N{idx}"
            group["enabled"]=True
            await self.commit(d)
        else:
            previous=dict(selected=d["selected"],default=d["default"])
            d.update(selected=idx,default="PROXY")
            await self._apply_main(d,msg.get("launch") is True)
        self.selection_undo=previous
        self._undo_revision=self.route_revision
        self.log(("分组出口" if group else "已选择主节点")+" · "+pool[idx]["name"])

    async def action(self,msg):
        op=msg["cmd"]
        if op=="theme":
            if msg.get("value") not in ("auto","light","dark"): raise ValueError("无效颜色模式")
            self.theme=msg["value"]
            if self.theme!="auto" and self.appearance.get("themeSchedule")=="auto":
                self.appearance["themeSchedule"]="off"
            self._save_appearance()
            return
        if op=="appearance":
            if msg.get("reset"):
                self.appearance=dict(_default_appearance(),lang=self.appearance["lang"])
                self.wallpaper_uri=""
                WALLPAPER_FILE.unlink(missing_ok=True)
                self._save_appearance()
                self.send_wallpaper()
                self.log("已恢复默认界面外观")
                return
            if msg.get("clearBg"):
                self.wallpaper_uri=""
                self.appearance["hasBg"]=False
                self.appearance["bgMime"]=""
                if self.appearance["bgPreset"]=="custom": self.appearance["bgPreset"]="none"
                WALLPAPER_FILE.unlink(missing_ok=True)
                self._save_appearance()
                self.send_wallpaper()
                self.log("已清除自定义背景图片")
                return
            if "bgData" in msg:
                uri=str(msg["bgData"])
                if len(uri)>2200000: raise ValueError("背景图片过大，请选择 1.5 MiB 以内的图片")
                m=BG_DATA_RE.match(uri)
                if not m: raise ValueError("仅支持 PNG、JPG、WebP 格式的背景图片")
                mime,b64=m.group(1),m.group(2)
                try: raw=base64.b64decode(b64,validate=True)
                except Exception: raise ValueError("图片数据格式无效") from None
                if not 0<len(raw)<=MAX_BG_BYTES or not _validate_image_magic(mime,raw):
                    raise ValueError("背景图片无效或超过 1.5 MiB 限制")
                tmp=WALLPAPER_FILE.with_suffix(".tmp")
                tmp.write_bytes(raw)
                tmp.replace(WALLPAPER_FILE)
                self.wallpaper_uri=uri
                self.appearance["hasBg"]=True
                self.appearance["bgMime"]=mime
                self.appearance["bgPreset"]="custom"
                self._save_appearance()
                self.send_wallpaper()
                self.log("自定义背景图片已应用")
                return
            if "theme" in msg:
                if msg["theme"] not in ("auto","light","dark"): raise ValueError("无效颜色模式")
                self.theme=msg["theme"]
            if "style" in msg:
                if msg["style"] not in UI_STYLES: raise ValueError("未知界面风格")
                self.appearance["style"]=msg["style"]
            if "bgPreset" in msg:
                bp=msg["bgPreset"]
                if bp not in BG_PRESETS: raise ValueError("未知背景预设")
                if bp=="custom" and not self.appearance["hasBg"]: raise ValueError("请先上传自定义背景图片")
                self.appearance["bgPreset"]=bp
            if "radius" in msg:
                if msg["radius"] not in RADIUS_MODES: raise ValueError("未知圆角风格")
                self.appearance["radius"]=msg["radius"]
            if "font" in msg:
                _f = "modern" if msg["font"] == "clean" else msg["font"]
                if _f not in FONT_STYLES: raise ValueError("未知字体风格")
                self.appearance["font"]=_f
            if "lang" in msg:
                if msg["lang"] not in UI_LANGUAGES: raise ValueError("不支持的界面语言")
                self.appearance["lang"]=msg["lang"]
            for k,lo,hi in (("bgOpacity",10,100),("bgBlur",0,32),("cardOpacity",10,100),("themeLightHour",4,12),("themeDarkHour",15,23)):
                if k in msg:
                    self.appearance[k]=max(lo,min(hi,int(msg[k])))
            if "themeSchedule" in msg:
                ts=str(msg["themeSchedule"])
                if ts not in ("off","auto"): raise ValueError("无效定时主题策略")
                self.appearance["themeSchedule"]=ts
                if ts=="auto": self.theme="auto"
            if "reduceMotion" in msg:
                self.appearance["reduceMotion"]=bool(msg["reduceMotion"])
            self._save_appearance()
            return
        if op=="ruleSet":
            lines=await aio.to_thread(filters.import_ruleset,msg["text"],msg["action"])
            self.send(dict(event="ruleSet",lines=lines))
            return
        if op=="preview":
            text=filters.preview_detail(msg["lines"],msg["host"],msg["default"],
                channels=self.data.get("channels",()),nodes=self.data.get("nodes",()),
                selected=self.guard.active if self.guard else self.data.get("selected",0),
                delays=self.delays,stats=self.node_stats,lang=self.language)
            matched_line=None
            try:
                raw_host=str(msg.get("host","")).strip()
                in_channel=False
                if not raw_host.lower().startswith(("proc:","process:","network:","port:")):
                    h=filters.host_of(raw_host)
                    for ch in self.data.get("channels",()):
                        if isinstance(ch,dict) and ch.get("enabled"):
                            doms=list(filters.CHANNEL_DOMAINS.get(ch.get("preset") or "",()))+filters.parse_domain_list(ch.get("domains") or "")
                            if any(h==dm or h.endswith("."+dm) for dm in doms):
                                in_channel=True; break
                if not in_channel:
                    matched_line,_,_=filters.preview(msg["lines"],msg["host"],msg["default"])
            except Exception:
                matched_line=None
            if any(f"{kind}:" in msg["lines"].lower() and geodata.dat_tags(kind)
                   for kind in geodata.DAT_FILES):
                text+=" · "+messages.text(self.language,"dat")
            self.send(dict(event="preview",text=text,line=matched_line))
            return
        if op=="speed":
            if msg.get("cancel"):
                self.cancel_speed()
                return
            if not self.data["nodes"]: raise ValueError("请先导入节点")
            if self.testing: return
            region=msg.get("region","")
            indices=msg.get("indices")
            if not self.test_indices(region,indices): raise ValueError("没有匹配的节点")
            self.queue_speed(indices,region)
            return
        if op=="sync":
            self._wallpaper_sent=False
            self.state()
            return
        if op=="extensions":
            d=copy.deepcopy(self.data)
            if msg.get("reset"):
                d["extensions"]=dict(DEFAULT_EXTENSIONS)
            else:
                cur=normalize_extensions(d.get("extensions"))
                for k in DEFAULT_EXTENSIONS:
                    if k in msg:
                        cur[k]=bool(msg[k])
                d["extensions"]=cur
            await self.commit(d, reload=False, skip_snapshot=True)
            self.log("功能扩展设置已更新")
            return
        if op=="homeLayout":
            d=copy.deepcopy(self.data)
            if msg.get("reset"):
                d["homeLayout"]=copy.deepcopy(DEFAULT_HOME_LAYOUT)
            else:
                d["homeLayout"]=normalize_home_layout(msg.get("layout"))
            await self.commit(d, reload=False, skip_snapshot=True)
            self.log("概览卡片布局已更新")
            return
        if op=="scene":
            act=str(msg.get("action","apply"))
            sid=str(msg.get("id",""))
            if act=="clear":
                d=copy.deepcopy(self.data)
                d["activeScene"]=""
                await self.commit(d, reload=False, skip_snapshot=True)
                self.log("已退出固定场景模式")
                return
            if sid not in SCENE_IDS: raise ValueError("未知场景模式")
            cand,changes=self._build_scene_plan(self.data, sid)
            if act=="preview":
                self.send({"event":"scenePreview","id":sid,"changes":changes})
                return
            if act=="apply":
                try: snapshots.capture(self.data, reason=f"scene_{sid}")
                except Exception: pass
                await self.commit(cand, reload=bool(self.core and self.mode!="follow"), skip_snapshot=True)
                if sid=="eco":
                    self.appearance["reduceMotion"]=True
                    self._save_appearance()
                self.log(f"已切换场景模式：{sid}（已自动保存配置快照）")
                return
            raise ValueError("未知场景操作")
        if op=="snapshot":
            act=str(msg.get("action",""))
            if act=="create":
                reason=str(msg.get("reason","manual"))[:48]
                snapshots.capture(self.data, reason=reason)
                self.log("已保存配置快照")
                return
            if act=="diff":
                info=snapshots.diff_snapshot(msg.get("id",""), self.data)
                if info is None: raise ValueError("未找到指定配置快照")
                self.send({"event":"snapshotDiff",**info})
                return
            if act=="delete":
                snapshots.delete_snapshot(msg.get("id",""))
                self.log("已删除配置快照")
                return
            if act=="restore":
                snap_data=snapshots.get_data(msg.get("id",""))
                if snap_data is None: raise ValueError("未找到指定配置快照")
                try: snapshots.capture(self.data, reason="before_rollback")
                except OSError: pass
                d=copy.deepcopy(self.data)
                for k,v in snap_data.items():
                    d[k]=v
                d["advanced"]=b.normalize_advanced(d.get("advanced"))
                d["extensions"]=normalize_extensions(d.get("extensions"))
                if isinstance(d.get("channels"),list) and d["channels"]:
                    filters.complete_channels(d["channels"])
                else:
                    d["channels"]=[dict(c) for c in filters.DEFAULT_CHANNELS]
                if d.get("startupMode") not in startup_modes():
                    d["startupMode"]="manual"
                if d.get("nodes"):
                    d["selected"]=min(max(0,int(d.get("selected",0))),len(d["nodes"])-1)
                else:
                    d["selected"]=0
                await self.commit(d, skip_snapshot=True)
                self.log("已回滚至所选配置快照")
                return
            raise ValueError("未知快照操作")
        if op=="lintRules":
            self.send({"event":"ruleLint","issues":filters.lint_rules(msg.get("lines",""))})
            return
        if op=="tempPause":
            minutes=int(msg.get("minutes",15))
            if minutes<0 or minutes>240: raise ValueError("暂停时长需在 0–240 分钟之间")
            resume_mode=(self.temp_pause or {}).get("resumeMode") or (self.mode if self.core else "")
            if self.core:
                await self.stop()
            now_m,now_w=time.monotonic(),int(time.time())
            self.temp_pause={
                "until": (now_m+minutes*60) if minutes>0 else 0,
                "expiresAt": (now_w+minutes*60) if minutes>0 else 0,
                "minutes": minutes,
                "resumeMode": resume_mode,
            }
            self.log(f"已临时暂停代理 {minutes} 分钟（到期自动恢复）" if minutes>0 else "已临时暂停代理（仅本次运行，可随时恢复）")
            return
        if op=="cancelTempPause":
            tp=self.temp_pause
            self.temp_pause=None
            if tp and tp.get("resumeMode") and not self.core:
                await self.action(dict(cmd="start",mode=tp["resumeMode"]))
            else:
                self.log("已取消临时暂停")
            return
        if op=="tempRule":
            act=str(msg.get("action","")).upper()
            target=str(msg.get("target","")).strip()
            if act not in ("DIRECT","PROXY","BLOCK") or not target:
                raise ValueError("临时规则仅支持 DIRECT / PROXY / BLOCK")
            parsed=filters.parse_rules(f"{act} {target}")
            norm_target=parsed[0][2]
            minutes=int(msg.get("minutes",15))
            if minutes<0 or minutes>480: raise ValueError("临时规则时长需在 0–480 分钟之间")
            now_m,now_w=time.monotonic(),int(time.time())
            self.temp_rules=[r for r in self._active_temp_rules() if r["target"].lower()!=norm_target.lower()]
            self.temp_rules.insert(0,{
                "id": secrets.token_hex(4),
                "action": act,
                "target": norm_target,
                "until": (now_m+minutes*60) if minutes>0 else 0,
                "expiresAt": (now_w+minutes*60) if minutes>0 else 0,
                "minutes": minutes,
            })
            await self._reload_temp_rules()
            dur=f"{minutes} 分钟" if minutes>0 else "本次运行"
            self.log(f"已添加临时规则：{act} {norm_target}（{dur}）")
            return
        if op=="cancelTempRule":
            if msg.get("all"):
                self.temp_rules=[]
            else:
                rid=str(msg.get("id",""))
                self.temp_rules=[r for r in self._active_temp_rules() if r["id"]!=rid]
            await self._reload_temp_rules()
            self.log("已结束临时分流规则")
            return
        if op=="tempNode":
            idx=int(msg.get("index",-1))
            if not (0<=idx<len(self.data["nodes"])): raise ValueError("节点不存在")
            minutes=int(msg.get("minutes",15))
            if minutes<0 or minutes>480: raise ValueError("临时切节点时长需在 0–480 分钟之间")
            orig_idx=self.temp_node["origIndex"] if self.temp_node else self.data["selected"]
            orig_idx=orig_idx if 0<=orig_idx<len(self.data["nodes"]) else 0
            orig_name=self.data["nodes"][orig_idx]["name"]
            temp_name=self.data["nodes"][idx]["name"]
            now_m,now_w=time.monotonic(),int(time.time())
            d=copy.deepcopy(self.data)
            d["selected"]=idx
            await self.commit(d, reload=bool(self.core and self.mode!="follow"), skip_snapshot=True)
            self.temp_node={
                "origIndex": orig_idx, "tempIndex": idx,
                "origName": orig_name, "tempName": temp_name,
                "until": (now_m+minutes*60) if minutes>0 else 0,
                "expiresAt": (now_w+minutes*60) if minutes>0 else 0,
                "minutes": minutes,
            }
            dur=f"{minutes} 分钟" if minutes>0 else "本次运行"
            self.log(f"已临时切换节点至 {temp_name}（{dur} 后自动切回 {orig_name}）")
            return
        if op=="cancelTempNode":
            tn=self.temp_node
            self.temp_node=None
            if tn and 0<=tn["origIndex"]<len(self.data["nodes"]):
                d=copy.deepcopy(self.data)
                d["selected"]=tn["origIndex"]
                await self.commit(d, reload=bool(self.core and self.mode!="follow"), skip_snapshot=True)
                self.log(f"已切回原节点 {tn['origName']}")
            return
        if op=="trayAction":
            act=str(msg.get("action",""))
            if act=="power":
                if self.core:
                    await self.action(dict(cmd="stop"))
                elif self.mode=="tun" and b.WINDOWS and not self.platform.get("admin"):
                    self.send("restore")
                else:
                    await self.action(dict(cmd="start",mode=self.mode))
            elif act=="system":
                if self.core and self.mode=="system":
                    await self.action(dict(cmd="start",mode="follow"))
                else:
                    await self.action(dict(cmd="start",mode="system"))
            elif act=="tun":
                if self.core and self.mode=="tun":
                    await self.action(dict(cmd="start",mode="follow"))
                elif b.WINDOWS and not self.platform.get("admin"):
                    self.send("restore")
                else:
                    await self.action(dict(cmd="start",mode="tun"))
            elif act=="selectNode":
                idx=int(msg.get("index",-1))
                if 0<=idx<len(self.data["nodes"]):
                    await self.action(dict(cmd="select",index=idx))
            elif act=="pickFastest":
                if self.data["nodes"]:
                    await self.action(dict(cmd="select",strategy="smart"))
            elif act=="policy":
                pol=str(msg.get("value",""))
                if pol in ("DIRECT","PROXY","BLOCK") and self.mode!="follow" and pol!=self.data.get("default"):
                    await self.action(dict(cmd="rules",lines=self.data.get("lines",""),default=pol))
            elif act=="tempPause":
                await self.action(dict(cmd="tempPause",minutes=int(msg.get("minutes",15))))
            elif act=="cancelTempPause":
                await self.action(dict(cmd="cancelTempPause"))
            return
        if op=="stop":
            await self.stop()
            self._pending_boot_mode=""
            if self.data.get("lastActiveMode"):
                self.data["lastActiveMode"]=""
                try: b.save(self.data)
                except OSError: pass
            self.log("转发已停止")
            return
        if op=="restore":
            if not self.system: b.restore()
            self.log("上次代理设置已恢复")
            return
        if op=="autostart":
            d=copy.deepcopy(self.data)
            if msg.get("unblock"):
                await aio.to_thread(b.autostart_unblock)
                self.log("已恢复 Windows 任务管理器中的开机自启状态")
                return
            if "silent" in msg:
                d["autostartSilent"]=bool(msg.get("silent"))
            silent=bool(d.get("autostartSilent",True))
            cur_run=b.autostart_get()
            cur_elev=bool(self.autostart_elevated)
            cur_enabled=cur_run or cur_elev
            promoted=False
            if "elevated" in msg:
                want_elev=bool(msg["elevated"])
                if want_elev:
                    await aio.to_thread(b.autostart_elevated_set, True, silent)
                    self.autostart_elevated=True
                    if not cur_enabled and d.get("startupMode","manual")=="manual" and d.get("nodes"):
                        d["startupMode"]="system"
                        promoted=True
                    if d!=self.data:
                        await self.commit(d)
                    self.log("已开启最高权限开机自启（免 UAC，支持开机自动开启 TUN）")
                else:
                    await aio.to_thread(b.autostart_elevated_set, False, silent)
                    self.autostart_elevated=False
                    if cur_enabled and msg.get("keepStandard", True):
                        b.autostart_set(True, silent=silent)
                    if d!=self.data:
                        await self.commit(d)
                    self.log("已切换回普通用户权限开机自启")
                return
            enabled=bool(msg["enabled"]) if "enabled" in msg else cur_enabled
            if "enabled" in msg:
                if enabled:
                    if not cur_elev:
                        b.autostart_set(True, silent=silent)
                else:
                    if cur_run:
                        b.autostart_set(False, silent=silent)
                    if cur_elev:
                        await aio.to_thread(b.autostart_elevated_set, False, silent)
                        self.autostart_elevated=False
            elif enabled and "silent" in msg:
                if cur_elev:
                    await aio.to_thread(b.autostart_elevated_set, True, silent)
                else:
                    b.autostart_set(True, silent=silent)
            if "startupMode" in msg:
                sm=str(msg.get("startupMode",""))
                if sm not in startup_modes():
                    raise ValueError("请选择可用的启动方式")
                d["startupMode"]=sm
            elif enabled and not cur_enabled and d.get("startupMode","manual")=="manual" and d.get("nodes"):
                d["startupMode"]="system" if b.WINDOWS else "local"
                promoted=True
            if d!=self.data:
                await self.commit(d)
            if "enabled" in msg:
                if enabled and promoted:
                    self.log("已开启开机自启，并同步设为启动时自动开启系统代理" if b.WINDOWS else "已开启登录自启，并同步设为启动时自动开启本地代理")
                else:
                    self.log("已开启登录时启动" if enabled else "已关闭登录时启动")
            elif "silent" in msg:
                self.log("已开启开机自启静默收起到托盘" if silent else "已关闭开机自启静默收起（登录时显示主窗口）")
            elif "startupMode" in msg:
                self.log("启动行为已更新")
            return
        if op=="diagnose":
            report=await diagnose.run(self)
            self.send(report)
            return
        if op=="clinic":
            try:
                report=await clinic.diagnose_url(self,msg.get("target",""))
            except Exception:
                self.send(dict(event="clinic",failed=True))
                raise
            self.send(dict(event="clinic",revision=self.route_revision,**report))
            return
        if op=="incidents":
            self.send(await self.fetch_incidents(msg))
            return
        if op=="appHost":
            act=str(msg.get("action",""))
            live_port=self.port or int(self.data.get("port",7890))
            if act=="scan":
                items=await aio.to_thread(apphost.scan_shortcuts)
                self.send(dict(event="appScan",items=items))
                return
            if act=="add":
                app=await aio.to_thread(
                    apphost.add_app,
                    msg.get("name",""),
                    msg.get("path",""),
                    msg.get("chromium"),
                    bool(msg.get("injectEnv",True)),
                    msg.get("noProxy",apphost.DEFAULT_NO_PROXY),
                    msg.get("extraArgs") if "extraArgs" in msg else None,
                    bool(msg.get("autoHost",True)),
                    bool(msg.get("createDesktopLnk",False)),
                    msg.get("includeAllProxy") if "includeAllProxy" in msg else None,
                )
                route_ex=filters.normalize_action(msg.get("routeExit",""))
                if route_ex and route_ex!="NONE":
                    d=copy.deepcopy(self.data)
                    new_line=f"{route_ex} proc:{app['exeName']}"
                    existing=[ln for ln in d.get("lines","").splitlines() if ln.strip() and ln.strip()!=new_line]
                    merged="\n".join([new_line]+existing)
                    filters.parse_rules(merged)
                    d["lines"]=merged
                    await self.commit(d)
                self.log(("已托管并可直接双击图标启动 · " if app.get("hosted") else "已添加到托管列表 · ")+app["name"])
                return
            if act=="host":
                app=await aio.to_thread(apphost.toggle_host,str(msg.get("id","")),bool(msg.get("enabled")))
                self.log(("已托管原快捷方式 · " if app["hosted"] else "已还原原快捷方式 · ")+app["name"])
                return
            if act=="update":
                app=await aio.to_thread(
                    apphost.update_app,
                    str(msg.get("id","")),
                    msg.get("chromium"),
                    msg.get("injectEnv"),
                    msg.get("noProxy"),
                    msg.get("extraArgs"),
                    msg.get("includeAllProxy"),
                )
                self.log("托管选项已更新 · "+app["name"])
                return
            if act=="cmdPreview":
                script,file_name=await aio.to_thread(apphost.preview_cmd_script,str(msg.get("id","")))
                self.send(dict(event="appCmdPreview",id=str(msg.get("id","")),script=script,fileName=file_name))
                return
            if act=="exportCmd":
                file_name=await aio.to_thread(apphost.export_cmd_script,str(msg.get("id","")))
                self.log("已导出动态启动脚本到桌面 · "+file_name)
                return
            if act=="launch":
                name=await aio.to_thread(apphost.launch_now,str(msg.get("id","")),live_port)
                self.log("已带代理启动 · "+name)
                return
            if act=="remove":
                await aio.to_thread(apphost.remove_app,str(msg.get("id","")))
                self.log("已移除托管并还原原快捷方式")
                return
            if act=="env":
                ecfg=await aio.to_thread(
                    apphost.set_user_env,
                    bool(msg.get("enabled")),
                    live_port,
                    msg.get("noProxy"),
                    msg.get("autoClear"),
                    msg.get("includeAllProxy"),
                )
                self.log("已开启用户级代理环境变量（直接双击 .exe 与新开终端均自动生效）" if ecfg["enabled"] else "已还原用户级代理环境变量")
                return
            if act=="tool":
                entry=await aio.to_thread(apphost.tool_sync,str(msg.get("id","")),bool(msg.get("enabled")),live_port)
                self.log("已同步工具代理设置" if entry["enabled"] else "已还原工具原代理设置")
                return
            raise ValueError("未知应用托管操作")
        d=copy.deepcopy(self.data)
        if op=="start":
            self.temp_pause=None
            previous=self.mode
            running=bool(self.core)
            self._occ_cache=None
            owner=None
            clear_pac=False
            claimed_port=None
            if msg.get("mode")=="system" and b.WINDOWS and not self.system:
                sys_snap=inherit.read_system()
                sys_owner=sys_snap[0].strip() if sys_snap and sys_snap[0] else ""
                has_pac=bool(sys_snap and sys_snap[2])
                if msg.get("force"):
                    if msg.get("startup") and not d.get("autoTakeover"):
                        raise ValueError("未开启自动接管，已保留原代理")
                    if has_pac and not d.get("autoTakeover"):
                        raise ValueError("检测到 PAC，请在设置中开启完全接管或手动关闭 PAC")
                    if not has_pac and (not sys_owner or sys_owner!=msg.get("expectedOwner")):
                        raise ValueError("系统代理已变化，请重新确认")
                    owner=sys_owner if sys_owner else None
                    clear_pac=bool(has_pac and d.get("autoTakeover"))
                elif d.get("autoTakeover") and not msg.get("noTakeover"):
                    # User explicitly enabled complete takeover in Settings: stop any known competing
                    # proxy on the target port or current system-proxy port, override PAC/ProxyServer cleanly.
                    target_port=int(d.get("port") or 7890)
                    extra_ports=set()
                    if sys_owner:
                        try:
                            extra_ports=inherit.local_ports(inherit.parse_servers(sys_owner).values())
                        except ValueError:
                            pass
                    stopped_any=False
                    for p in dict.fromkeys([*sorted(extra_ports), target_port]):
                        occ=takeover.inspect_port(p,exclude_pids=self._own_pids())
                        if occ and occ["stoppable"] and occ["pids"]:
                            if p==target_port and not has_pac:
                                await self.action(dict(cmd="takeover",port=target_port,mode="system",
                                                       importNodes=not bool(d["nodes"]),
                                                       expectedOwner=sys_owner,expectedApp=occ["app"],
                                                       expectedPids=occ["pids"],_auto=True))
                                return
                            try:
                                await aio.to_thread(takeover.stop_occupant,p,self._own_pids(),
                                                    expected_app=occ["app"],expected_pids=occ["pids"])
                                stopped_any=True
                                if p==target_port: claimed_port=target_port
                            except Exception:
                                pass
                    if stopped_any and claimed_port is None:
                        claimed_port=target_port
                    owner=sys_owner if sys_owner else None
                    clear_pac=True
            try: await self.start(msg["mode"],d,expected_owner=owner,claimed=claimed_port,clear_pac=clear_pac)
            except Exception:
                if msg.get("changed") and self.core: await self.stop()
                if running and not self.core and previous=="follow" and b.MAC_APP and msg["mode"]=="tun":
                    await self.start(previous,d)
                if running and not self.core and previous=="local" and previous!=msg["mode"]:
                    await self.start(previous,d)
                raise
            if self.mode in MODES and self.data.get("lastActiveMode")!=self.mode:
                self.data["lastActiveMode"]=self.mode
                try: b.save(self.data)
                except OSError: pass
            return
        if op=="takeover":
            if not b.WINDOWS: raise RuntimeError("当前平台不支持自动关闭原代理内核")
            if msg.get("startup") and not d.get("autoTakeover"):
                raise ValueError("未开启自动接管，请在设置或弹窗中确认接管")
            self._occ_cache=None
            target_port=int(msg.get("port") or 0)
            if not 1<=target_port<=65535 or target_port==self.management_port:
                raise ValueError("目标接管端口无效")
            mode=msg.get("mode","system")
            if mode not in ("system","local"): raise ValueError("接管入口仅支持系统代理或本地代理")
            sys_snap=inherit.read_system()
            owner=sys_snap[0].strip()
            if (sys_snap[2] or (sys_snap[3] and not owner) or self.system
                    or owner!=msg.get("expectedOwner") or (owner and
                    (mode!="system" or inherit.system_port(sys_snap)!=target_port))):
                raise RuntimeError("系统代理已变化或不属于目标端口，请重新确认")
            live=takeover.inspect_port(target_port,exclude_pids=self._own_pids())
            if (not live or not live["stoppable"] or not live["pids"]
                    or live["app"]!=msg.get("expectedApp") or live["pids"]!=msg.get("expectedPids")):
                raise RuntimeError("端口占用已变化，请重新确认接管")
            if msg.get("rememberTakeover"):
                d["autoTakeover"]=True
                self.manual_takeover=True
            app_hint=live["app"]
            # Prune stale loopback nodes pointing to target_port (e.g. previously imported
            # "系统继承 · 127.0.0.1:7890"), which would otherwise block port 7890 and loop back.
            stale_loopbacks=[
                idx for idx,n in enumerate(d["nodes"])
                if int(n.get("port") or 0)==target_port
                and str(n.get("server","")).strip("[]").lower() in ("127.0.0.1","localhost","::1","0.0.0.0")
            ]
            for idx in reversed(stale_loopbacks):
                _remove_node_index(d,idx,empty_default="DIRECT")
            # Preserve any custom system ProxyOverride domains (e.g. from FlClash) when bypass is still default.
            if sys_snap and sys_snap[1] and d.get("bypass")==inherit.DEFAULT_BYPASS:
                try:
                    merged_bp=inherit.normalize_bypass_list(list(d["bypass"])+sys_snap[1].split(";"))
                    if merged_bp: d["bypass"]=merged_bp
                except ValueError:
                    pass
            imported_count=0
            imported_app=""
            if msg.get("importNodes") and not d["nodes"]:
                try:
                    pub_items,sec_map=await aio.to_thread(migrate.scan_clients)
                    chosen=None
                    if app_hint:
                        matched=[c for c in pub_items if app_hint.lower() in c["app"].lower() and c["count"]>0]
                        if matched: chosen=max(matched,key=lambda c:c["count"])
                    if chosen and chosen["id"] in sec_map:
                        raw,_=await aio.to_thread(migrate.read_candidate,sec_map[chosen["id"]])
                        parsed,_=nodes.parse_report(raw)
                        if parsed:
                            d["nodes"]=parsed
                            d["selected"]=_pick_real_node(parsed)
                            d["default"]="PROXY"
                            if d.get("lines","").strip()=="BLOCK ads.example.org" and "cn_smart" in filters.RULE_PRESETS:
                                d["lines"]=filters.RULE_PRESETS["cn_smart"]["lines"]
                            imported_count=len(parsed)
                            imported_app=chosen["app"]
                except Exception:
                    pass
            previous_mode=self.mode
            was_running=bool(self.core)
            await self.stop()
            try:
                if inherit.read_system()!=sys_snap:
                    raise RuntimeError("系统代理已变化，请重新确认")
                stopped=await aio.to_thread(takeover.stop_occupant,target_port,self._own_pids(),
                                            expected_app=live["app"],expected_pids=live["pids"])
            except Exception as exc:
                # If the competing core is hosted by a Windows SYSTEM service (e.g. FlClashHelperService)
                # and normal-privilege HarborWing gets Access Denied, seamlessly take over the Windows
                # System Proxy on an adjacent port (e.g. 7891) instead of blocking the user.
                if mode=="system" and "管理员权限" in str(exc):
                    self._occ_cache=None
                    await self.start("system",d,expected_owner=owner,claimed=None,clear_pac=bool(d.get("autoTakeover")))
                    self.data=d
                    self.route_revision+=1
                    b.save(d)
                    app_name=live["app"] or app_hint or "原代理"
                    self.log(f"{app_name} 核心由系统服务/管理员运行，已自动改用 {self.port} 端口并接管系统代理；如需收回 {target_port}，请在托盘退出 {app_name} 后点端口重试")
                    if imported_count and d["nodes"] and not self.testing:
                        self.queue_speed()
                    return
                if was_running:
                    try: await self.start(previous_mode,self.data)
                    except Exception: pass
                raise
            d["port"]=target_port
            if d.get("portMode")=="inherit":
                d["portMode"]="auto"
            self._occ_cache=None
            await self.start(mode,d,expected_owner=owner,claimed=target_port)
            self.data=d
            self.route_revision+=1
            b.save(d)
            procs="、".join(stopped["stopped"])
            app_name=stopped["app"] or app_hint or imported_app or "原代理"
            def takeover_notice(lang):
                entry=messages.text(lang,"system_mode" if self.system else "local_mode")
                parts=[messages.text(lang,"closed",app_name,procs)] if procs else []
                parts.append(messages.text(lang,"started",entry,self.port,""))
                if imported_count: parts.append(messages.text(lang,"node_count",imported_count))
                return " · ".join(parts)
            self.log({l:takeover_notice(l) for l in UI_LANGUAGES})
            if imported_count and d["nodes"] and not self.testing:
                self.queue_speed()
            return
        if op=="resolver":
            port=int(msg["port"])
            if d["engine"]!="rust" or msg["mode"] not in ("off","redir-host","fake-ip"):
                raise ValueError("无效 DNS 模式")
            if not 1<=port<=65535 or (msg["mode"]!="off" and port in (d["port"],self.management_port)):
                raise ValueError("请使用独立的 DNS 端口（1–65535）")
            doh=msg.get("doh",d.get("doh","")).strip()
            if doh:
                try:
                    addr=urlsplit(doh)
                    if (not doh.startswith("https://") or not addr.hostname or addr.username is not None
                        or addr.port==0 or addr.path in ("","/") or len(doh)>2048 or not doh.isascii()
                        or any(c in doh for c in ("?","#",chr(92))) or not all(33<=ord(c)<=126 for c in doh)):
                        raise ValueError()
                except ValueError:
                    raise ValueError("请填写不含账号、查询参数和片段的 HTTPS 解析地址，例如 https://dns.example/dns-query") from None
            d.update(dnsMode=msg["mode"],dnsPort=port,doh=doh)
            await self.commit(d,mode=self.mode if self.core else None)
            return
        if op=="engine":
            engine=msg.get("engine")
            if engine not in cores.LABELS: raise ValueError("未知内核")
            if engine==d["engine"]: return
            d["engine"]=engine
            skipped_rust=0
            if engine=="rust" and d["nodes"]:
                compat=[i for i,n in enumerate(d["nodes"]) if not cores.node_issue(n)]
                skipped_rust=len(d["nodes"])-len(compat)
                if compat and d["selected"] not in compat:
                    d["selected"]=next((i for i in compat if not nodes.is_info_node(d["nodes"][i])),compat[0])
            if not self.core: cores.validate(engine,self.config("local",d)[0])
            await self.commit(d,mode=self.mode if self.core else None)
            self.clear_probes()
            self.node_stats.clear()
            self.next_test=0
            labels=messages.variants("engine",cores.LABELS[engine])
            if skipped_rust:
                for lang in labels:
                    labels[lang]+=" · "+messages.text(lang,"skipped",skipped_rust)
            self.log(labels)
            return
        if op in ("import","refresh"):
            await self.merge(d,msg)
            return
        if op=="source":
            idx=int(msg["i"])
            if msg.get("remove"):
                removed=d["sources"].pop(idx)
                if removed.get("id") and removed.get("id")==d.get("activeSource"):
                    if d["sources"]:
                        nxt=d["sources"][0]
                        d["activeSource"]=nxt["id"]
                        d["nodes"]=list(nxt.get("nodes") or [])
                        d["selected"]=_pick_real_node(d["nodes"])
                        await self.commit(d,reload=bool(self.core and self.mode!="follow"))
                        self.clear_probes()
                        return
                    d["activeSource"]=""
                await self.commit(d,reload=False)
            else:
                d["sources"][idx]["auto"]=bool(msg["auto"])
                await self.commit(d,reload=False)
            return
        if op=="selectSource":
            sid=str(msg.get("id",""))
            src=next((s for s in d["sources"] if s.get("id")==sid),None)
            if src is None and "i" in msg:
                i=int(msg["i"])
                if 0<=i<len(d["sources"]): src=d["sources"][i]
            if not src: raise ValueError("未找到目标订阅配置")
            if not src.get("nodes"): raise ValueError("该订阅暂无可用节点，请先刷新")
            d["activeSource"]=src["id"]
            d["nodes"]=list(src["nodes"])
            d["selected"]=_pick_real_node(d["nodes"])
            if d.get("default")=="DIRECT" and d.get("lines","").strip()=="BLOCK ads.example.org":
                tpl=diagnose.RULE_PRESETS["cn_smart"]
                d["lines"]=tpl["lines"]
                d["default"]=tpl["default"]
            if not self.core and self.mode=="follow":
                self.mode="system" if b.WINDOWS else "local"
            await self.commit(d,reload=bool(self.core and self.mode!="follow"))
            self.clear_probes()
            self.next_test=0
            self.log(f"已切换订阅 · {src.get('name','订阅')}（{len(d['nodes'])} 个节点）")
            return
        if op=="renameSource":
            sid=str(msg.get("id",""))
            src=next((s for s in d["sources"] if s.get("id")==sid),None)
            if not src: raise ValueError("未找到目标订阅配置")
            name=str(msg.get("name","")).strip()[:48]
            if not name: raise ValueError("订阅名称不能为空")
            src["name"]=name
            await self.commit(d,reload=False)
            self.log(f"订阅已重命名为 · {name}")
            return
        if op=="getSourceUrl":
            sid=str(msg.get("id",""))
            src=next((s for s in d["sources"] if s.get("id")==sid),None)
            if src is None and "i" in msg:
                i=int(msg["i"])
                if 0<=i<len(d["sources"]): src=d["sources"][i]
            if not src or not src.get("url"): raise ValueError("该配置为本地导入，没有原订阅链接")
            self.send(dict(event="sourceUrl",id=src["id"],name=src.get("name",""),url=src["url"]))
            return
        if op=="pin":
            i=int(msg.get("i",-1))
            if not 0<=i<len(d["nodes"]): raise ValueError("未找到目标节点")
            key=self._node_key(d["nodes"][i])
            pins=list(d.get("pins",[]))
            if key in pins:
                pins=[p for p in pins if p!=key]
                note="已取消收藏 · "+d["nodes"][i]["name"]
            else:
                pins.insert(0,key)
                note="已置顶收藏 · "+d["nodes"][i]["name"]
            valid={self._node_key(n) for n in d["nodes"]}
            d["pins"]=[p for p in pins if p in valid]
            await self.commit(d,reload=False)
            self.log(note)
            return
        if op=="resume":
            now=time.monotonic()
            if now-self._last_resume<3.0: return
            self._last_resume=now
            if self._pending_boot_mode and not self.core and not b.BACKUP.exists():
                if await aio.to_thread(inherit.network_ready):
                    pending=self._pending_boot_mode
                    self._pending_boot_mode=""
                    await self._auto_start_mode(pending)
                    return
            repaired=[]
            if self.core and self.mode=="system" and b.WINDOWS:
                try:
                    snap=inherit.read_system()
                    cur_srv=snap[0]
                    if not snap[1] or f"127.0.0.1:{self.port}" not in cur_srv:
                        if not inherit.other_proxy(snap,{self.port}):
                            b.set_system(self.port,bypass=d.get("bypass",inherit.DEFAULT_BYPASS))
                            repaired.append("已恢复系统代理")
                except OSError:
                    pass
            if self.core and self.guard and not self.guard.busy:
                self.guard.next_check=0
                self.task(self.probe(self.guard))
                repaired.append("已触发连通性复检")
            if repaired:
                self.log({l:" · ".join([messages.text(l,"wake")]+[messages.localize(l,r) for r in repaired]) for l in UI_LANGUAGES})
            return
        if op=="checkUpdate":
            proxies=None
            if self.core and self.port:
                p_url=f"http://127.0.0.1:{self.port}"
                proxies={"http":p_url,"https":p_url}
            else:
                proxies=inherit.subscription_proxy()
            try:
                info=await aio.to_thread(updater.check_updates,proxies)
            except Exception:
                info=await aio.to_thread(updater.check_updates,None)
            self.send({"event":"updateInfo",**info})
            if info["hasStableUpdate"]:
                self.log(messages.variants("new_stable",info["latestStable"],info["current"]))
            elif info["hasBetaUpdate"]:
                self.log(messages.variants("new_beta",info["latestBeta"],info["current"]))
            else:
                self.log(messages.variants("latest",info["current"]))
            return
        if op=="openRelease":
            updater.open_release_url(msg.get("url"))
            return
        if op=="exportBackup":
            inc_nodes=bool(msg.get("includeNodes",True))
            payload={
                "format":"harborwing-backup-v1",
                "exportedAt":int(time.time()),
                "appVersion":updater.current_version(),
                "default":d["default"],
                "lines":d["lines"],
                "bypass":list(d.get("bypass",inherit.DEFAULT_BYPASS)),
                "channels":copy.deepcopy(d.get("channels",[])),
                "settings":{k:d[k] for k in ("portMode","port","target","speedRegion","auto","automatic","autoFast","fallback","autostartSilent") if k in d},
                "advanced":b.normalize_advanced(d.get("advanced")),
                "extensions":normalize_extensions(d.get("extensions")),
                "homeLayout":normalize_home_layout(d.get("homeLayout")),
                "appearance":{k:v for k,v in self.appearance.items() if k not in ("bgMime","hasBg")},
                "theme":self.theme,
                "pins":list(d.get("pins",[])),
            }
            if inc_nodes:
                payload["nodes"]=copy.deepcopy(d["nodes"])
                payload["selected"]=d["selected"]
            content=json.dumps(payload,ensure_ascii=False,indent=2)
            stamp=time.strftime("%Y%m%d-%H%M")
            self.send({"event":"backupData","filename":f"harborwing-backup-{stamp}.json","content":content})
            self.log("已导出配置备份"+("（含节点）" if inc_nodes else "（仅规则与设置）"))
            return
        if op=="importBackup":
            raw=str(msg.get("content",""))
            if len(raw.encode("utf-8"))>2*1024*1024: raise ValueError("备份文件超过 2 MiB 限制")
            try: parsed=json.loads(raw)
            except Exception: raise ValueError("备份文件不是有效的 JSON") from None
            if not isinstance(parsed,dict) or parsed.get("format")!="harborwing-backup-v1":
                raise ValueError("不支持的备份格式，请选择 HarborWing 导出的备份文件")
            if isinstance(parsed.get("nodes"),list):
                cleaned=[]
                for item in parsed["nodes"][:500]:
                    try: cleaned.append(nodes.clean(item))
                    except Exception: pass
                if cleaned:
                    d["nodes"]=cleaned
                    sel=int(parsed.get("selected",0))
                    d["selected"]=sel if 0<=sel<len(cleaned) else 0
            if isinstance(parsed.get("lines"),str):
                default_act=parsed.get("default",d["default"])
                if default_act not in ("DIRECT","PROXY","BLOCK"): raise ValueError("备份中的默认出口无效")
                filters.parse_rules(parsed["lines"])
                d["lines"]=parsed["lines"]
                d["default"]=default_act
            if isinstance(parsed.get("bypass"),list):
                d["bypass"]=inherit.normalize_bypass_list(parsed["bypass"])
            if isinstance(parsed.get("channels"),list) and parsed["channels"]:
                d["channels"]=parsed["channels"][:48]
                filters.complete_channels(d["channels"])
            if isinstance(parsed.get("pins"),list):
                valid={self._node_key(n) for n in d["nodes"]}
                d["pins"]=[str(p) for p in parsed["pins"] if str(p) in valid]
            st=parsed.get("settings")
            if isinstance(st,dict):
                if st.get("portMode") in inherit.PORT_MODES: d["portMode"]=st["portMode"]
                if isinstance(st.get("port"),int) and 1<=st["port"]<=65535: d["port"]=st["port"]
                if isinstance(st.get("target"),str) and urlsplit(st["target"]).scheme=="https": d["target"]=st["target"]
                if st.get("speedRegion","")=="" or st.get("speedRegion") in filters.REGION_LABELS: d["speedRegion"]=st.get("speedRegion","")
                for bk in ("auto","automatic","autoFast","fallback","autostartSilent"):
                    if bk in st: d[bk]=bool(st[bk])
                if len(d["nodes"])<2:
                    d["automatic"]=False; d["autoFast"]=False
            if isinstance(parsed.get("advanced"),dict):
                d["advanced"]=b.normalize_advanced(parsed["advanced"])
            if isinstance(parsed.get("extensions"),dict):
                d["extensions"]=normalize_extensions(parsed["extensions"])
            if isinstance(parsed.get("homeLayout"),dict):
                d["homeLayout"]=normalize_home_layout(parsed["homeLayout"])
            app_cfg=parsed.get("appearance")
            if isinstance(app_cfg,dict):
                if app_cfg.get("style") in UI_STYLES: self.appearance["style"]=app_cfg["style"]
                if app_cfg.get("radius") in ("sharp","standard","round"): self.appearance["radius"]=app_cfg["radius"]
                _f = "modern" if app_cfg.get("font") == "clean" else app_cfg.get("font")
                if _f in FONT_STYLES: self.appearance["font"]=_f
                if app_cfg.get("lang") in UI_LANGUAGES: self.appearance["lang"]=app_cfg["lang"]
                if app_cfg.get("bgPreset") in BG_PRESETS and app_cfg.get("bgPreset")!="custom":
                    self.appearance["bgPreset"]=app_cfg["bgPreset"]
                if app_cfg.get("themeSchedule") in ("off","auto"):
                    self.appearance["themeSchedule"]=app_cfg["themeSchedule"]
                if isinstance(app_cfg.get("themeLightHour"),int):
                    self.appearance["themeLightHour"]=max(4,min(12,app_cfg["themeLightHour"]))
                if isinstance(app_cfg.get("themeDarkHour"),int):
                    self.appearance["themeDarkHour"]=max(15,min(23,app_cfg["themeDarkHour"]))
                if "reduceMotion" in app_cfg:
                    self.appearance["reduceMotion"]=bool(app_cfg["reduceMotion"])
                self._save_appearance()
            if parsed.get("theme") in ("auto","light","dark"):
                self.theme=parsed["theme"]
                self._save_appearance()
            await self.commit(d,reload=bool(self.core))
            self.clear_probes()
            self.log("已从备份恢复配置并生效")
            return
        if op in ("select","rotate","undoSelection"):
            self.temp_node=None
            await self.change_selection(d,msg)
            return
        if op=="advanced":
            if msg.get("reset"):
                d["advanced"]=copy.deepcopy(b.DEFAULT_ADVANCED)
                await self.commit(d)
                self.log("进阶配置已全部恢复默认")
                return
            cur=b.normalize_advanced(d.get("advanced"))
            sec=str(msg.get("section",""))
            if sec in cur and isinstance(msg.get("data"),dict):
                cur[sec].update(msg["data"])
            elif isinstance(msg.get("advanced"),dict):
                for k,v in msg["advanced"].items():
                    if k in cur and isinstance(v,dict):
                        cur[k].update(v)
            else:
                raise ValueError("未知进阶配置项")
            d["advanced"]=b.normalize_advanced(cur,strict=True)
            need_reload=sec not in ("probe","subscription")
            await self.commit(d,reload=bool(self.core and self.mode!="follow" and need_reload))
            if self.guard:
                pr=d["advanced"].get("probe",{})
                pr_on=bool(pr.get("enabled"))
                self.guard.fail_threshold=int(pr.get("failThreshold",2)) if pr_on else 2
                self.guard.cooldown_sec=int(pr.get("cooldownSec",90)) if pr_on else 90
                self.guard.auto_fast_delta=int(pr.get("autoFastDeltaMs",35)) if pr_on else 35
            self.log("进阶配置已保存并生效")
            return
        if op=="bypass":
            act=str(msg.get("action",""))
            cur=list(d.get("bypass",inherit.DEFAULT_BYPASS))
            if act=="add":
                raw=msg.get("value","")
                incoming=inherit.normalize_bypass_list(raw)
                if not incoming: raise ValueError("请输入要排除的域名、通配符或 IP 段")
                d["bypass"]=inherit.normalize_bypass_list(incoming+cur)
                note=messages.variants("bypass_add",len(incoming))
            elif act=="remove":
                if "index" in msg:
                    idx=int(msg["index"])
                    if not 0<=idx<len(cur): raise ValueError("未找到对应的排除项")
                    removed=cur.pop(idx)
                else:
                    val=str(msg.get("value","")).strip().lower()
                    cur=[x for x in cur if x.lower()!=val]
                    removed=val
                d["bypass"]=cur
                note=messages.variants("bypass_remove",removed)
            elif act=="preset_cn":
                d["bypass"]=inherit.normalize_bypass_list(inherit.COMMON_CN_BYPASS+cur+inherit.DEFAULT_BYPASS)
                note=messages.variants("bypass_preset",len(d["bypass"]))
            elif act=="preset_game":
                d["bypass"]=inherit.normalize_bypass_list(inherit.GAME_CN_BYPASS+cur+inherit.DEFAULT_BYPASS)
                note=messages.variants("bypass_game",len(d["bypass"]))
            elif act=="import_system":
                snap=inherit.read_system()
                if not snap[1]: raise ValueError("当前系统代理未设置排除域名")
                d["bypass"]=inherit.normalize_bypass_list(snap[1].split(";")+cur)
                note=messages.variants("bypass_merge",len(d["bypass"]))
            elif act=="reset":
                d["bypass"]=list(inherit.DEFAULT_BYPASS)
                note="已恢复默认排除域名列表"
            elif act=="replace":
                d["bypass"]=inherit.normalize_bypass_list(msg.get("text",""))
                note=messages.variants("bypass_update",len(d["bypass"]))
            else:
                raise ValueError("未知排除域名操作")
            await self.commit(d)
            if self.system:
                try: b.update_system_bypass(d["bypass"])
                except OSError: pass
            self.log(note)
            return
        if op=="rulePreset":
            key=str(msg.get("preset",""))
            if key=="ensure_cn":
                d["lines"]=diagnose.merge_cn_direct_lines(d.get("lines",""))
                await self.commit(d)
                self.log("已补齐「常用服务直连」保护（保留原有自定义规则），匹配的服务将自动直连")
                return
            tpl=diagnose.RULE_PRESETS.get(key)
            if not tpl: raise ValueError("未知推荐分流方案")
            d["lines"]=tpl["lines"]
            d["default"]=tpl["default"] if (tpl["default"]!="PROXY" or d["nodes"]) else "DIRECT"
            await self.commit(d)
            self.log({l:messages.text(l,"preset_set")+" · "+(tpl["name"] if l=="zh" else key) for l in UI_LANGUAGES})
            return
        if op=="rename":
            name=msg["name"].strip()[:90]
            if not name: raise ValueError("名称不能为空")
            index=msg["i"]
            old=self.data["nodes"][index]
            d["nodes"][index]["name"]=name
            await self.commit(d,reload=False)
            try:
                await aio.to_thread(self.history.rename,self.usage_session,index,old,d["nodes"][index])
            except Exception:
                self.log("节点已更名，历史流量暂未合并","error")
            if self.mode!="follow": self.names["N"+str(msg["i"])]=name
            return
        if op=="pruneNodes":
            rm_dup=bool(msg.get("removeDuplicates"))
            rm_fail=bool(msg.get("removeFailed"))
            rm_info=bool(msg.get("removeInfo"))
            pool=d["nodes"]
            seen_ep=set()
            drop=set()
            dup_n=fail_n=info_n=0
            for idx,nd in enumerate(pool):
                if rm_info and nodes.is_info_node(nd):
                    drop.add(idx); info_n+=1; continue
                ep=(str(nd.get("type","")).lower(),str(nd.get("server","")).lower(),int(nd.get("port") or 0))
                if rm_dup and ep in seen_ep:
                    drop.add(idx); dup_n+=1; continue
                seen_ep.add(ep)
                if rm_fail and self.delays.get(idx)==-1:
                    drop.add(idx); fail_n+=1
            if not drop:
                self.log("没有符合清理条件的节点")
                return
            try: snapshots.capture(self.data, reason="prune_nodes")
            except Exception: pass
            kept=[i for i in range(len(pool)) if i not in drop]
            old_to_new={old_i:new_i for new_i,old_i in enumerate(kept)}
            d["nodes"]=[pool[i] for i in kept]
            old_sel=d.get("selected",0)
            if old_sel in old_to_new:
                d["selected"]=old_to_new[old_sel]
            else:
                d["selected"]=_pick_real_node(d["nodes"])
            if len(d["nodes"])<2:
                d["automatic"]=False
                d["autoFast"]=False
            if not d["nodes"] and d["default"]=="PROXY":
                d["default"]="BLOCK"
            for ch in d["channels"]:
                ex=str(ch.get("exit",""))
                if ex.startswith("N") and ex[1:].isdigit():
                    idx=int(ex[1:])
                    if idx in old_to_new:
                        ch["exit"]=f"N{old_to_new[idx]}"
                    else:
                        ch["exit"]="PROXY"
                        if not d["nodes"]: ch["enabled"]=False
                elif not d["nodes"] and ex not in ("DIRECT","BLOCK"):
                    ch["enabled"]=False
            reindexed=[]
            for raw_ln in d.get("lines","").splitlines():
                stripped=raw_ln.strip()
                prefix=""
                body=stripped
                if stripped.startswith("#"):
                    prefix="# "
                    body=stripped[1:].strip()
                parts=body.split()
                if len(parts)==2 and filters.is_node_action(parts[0].upper()):
                    idx=int(parts[0][1:])
                    if idx in old_to_new:
                        reindexed.append(f"{prefix}N{old_to_new[idx]} {parts[1]}")
                    else:
                        reindexed.append(f"{prefix}PROXY {parts[1]}")
                else:
                    reindexed.append(raw_ln)
            d["lines"]="\n".join(reindexed)
            act_src=next((s for s in d.get("sources",[]) if s.get("id")==d.get("activeSource")),None)
            if act_src is not None:
                act_src["nodes"]=list(d["nodes"])
                act_src["names"]=[x["name"] for x in d["nodes"]]
            self.clear_probes()
            self.node_stats.clear()
            await self.commit(d, reload=bool(self.core and self.mode!="follow"), skip_snapshot=True)
            parts=[]
            if dup_n: parts.append(f"重复 {dup_n}")
            if fail_n: parts.append(f"超时 {fail_n}")
            if info_n: parts.append(f"提示 {info_n}")
            self.log(f"已整理节点：清理 {len(drop)} 个（{' / '.join(parts)}），剩余 {len(d['nodes'])} 个（已自动创建快照）")
            return
        if op=="remove":
            i=msg["i"]
            d["nodes"].pop(i)
            if len(d["nodes"])<2:
                d["automatic"]=False
                d["autoFast"]=False
            if i<=d["selected"]: d["selected"]=max(0,d["selected"]-1)
            if not d["nodes"] and d["default"]=="PROXY": d["default"]="BLOCK"
            for ch in d["channels"]:
                ex=str(ch.get("exit",""))
                if ex.startswith("N") and ex[1:].isdigit():
                    idx=int(ex[1:])
                    if idx==i:
                        ch["exit"]="PROXY"
                        if not d["nodes"]: ch["enabled"]=False
                    elif idx>i:
                        ch["exit"]=f"N{idx-1}"
                elif not d["nodes"] and ex not in ("DIRECT","BLOCK"):
                    ch["enabled"]=False
            reindexed=[]
            for raw_ln in d.get("lines","").splitlines():
                stripped=raw_ln.strip()
                prefix=""
                body=stripped
                if stripped.startswith("#"):
                    prefix="# "
                    body=stripped[1:].strip()
                parts=body.split()
                if len(parts)==2 and filters.is_node_action(parts[0].upper()):
                    idx=int(parts[0][1:])
                    if idx==i:
                        reindexed.append(f"{prefix}PROXY {parts[1]}")
                    elif idx>i:
                        reindexed.append(f"{prefix}N{idx-1} {parts[1]}")
                    else:
                        reindexed.append(raw_ln)
                else:
                    reindexed.append(raw_ln)
            d["lines"]="\n".join(reindexed)
            self.clear_probes()
            self.node_stats.clear()
        elif op=="channel":
            act=msg.get("action","update")
            chs=d["channels"]
            if act=="aiSmart":
                if not any(map(filters.ai_eligible,self.policy_nodes(d))):
                    raise ValueError("暂无可用的 AI 优选节点，请先导入非香港、非澳门的支持地区节点")
                cid=msg.get("id") or "ai"
                ch=next((c for c in chs if c["id"]==cid),None)
                if not ch: raise ValueError("未找到频道")
                ch.pop("regionNode",None)
                ch.update(enabled=True,exit="REGION:AI")
                if cid=="ai":
                    # Specific presets precede the umbrella. Preserve explicit
                    # direct, blocked and safe pinned routes.
                    for item in chs:
                        if not item.get("enabled") or item.get("preset") not in ("openai","gemini","antigravity","claude","copilot"):
                            continue
                        ex=item.get("exit","PROXY")
                        if ex in ("PROXY","REGION:HK","REGION:MO") or (filters.is_node_action(ex)
                                and int(ex[1:])<len(d["nodes"])
                                and (filters.node_region(d["nodes"][int(ex[1:])]["name"]) or ("",))[0] in ("HK","MO")):
                            item["exit"]="REGION:AI"
            elif act=="add":
                name=str(msg.get("name","")).strip()[:40]
                doms=str(msg.get("domains","")).strip()
                if not name: raise ValueError("频道名称不能为空")
                parsed=filters.parse_domain_list(doms)
                if not parsed: raise ValueError("请至少填写一个有效域名")
                ex=filters.normalize_action(msg.get("exit","PROXY"))
                if not ex or (filters.is_node_action(ex) and not 0<=int(ex[1:])<len(d["nodes"])):
                    raise ValueError("无效出口节点")
                if len(chs)>=48: raise ValueError("最多创建 48 个分流频道")
                cid="custom-"+hashlib.sha256((name+str(time.time())).encode()).hexdigest()[:8]
                chs.append(dict(id=cid,name=name,preset="",domains="\n".join(parsed),exit=ex,enabled=True))
            elif act=="remove":
                cid=str(msg.get("id",""))
                idx=next((k for k,c in enumerate(chs) if c["id"]==cid),None)
                if idx is None or chs[idx].get("preset"): raise ValueError("预设频道不能删除，可关闭开关")
                chs.pop(idx)
            else:
                cid=str(msg.get("id",""))
                ch=next((c for c in chs if c["id"]==cid),None)
                if not ch: raise ValueError("未找到频道")
                if "enabled" in msg: ch["enabled"]=bool(msg["enabled"])
                if "exit" in msg:
                    ex=filters.normalize_action(msg["exit"])
                    if not ex or (filters.is_node_action(ex) and not 0<=int(ex[1:])<len(d["nodes"])):
                        raise ValueError("无效出口节点")
                    ch.pop("regionNode",None)
                    ch["exit"]=ex
                if "domains" in msg:
                    parsed=filters.parse_domain_list(msg["domains"])
                    if not ch.get("preset") and not parsed: raise ValueError("自定义频道至少需要一个域名")
                    ch["domains"]="\n".join(parsed)
                if "name" in msg and not ch.get("preset"):
                    name=str(msg["name"]).strip()[:40]
                    if not name: raise ValueError("频道名称不能为空")
                    ch["name"]=name
                if ch["enabled"] and ch["exit"] not in ("DIRECT","BLOCK") and not d["nodes"]:
                    raise ValueError("启用代理频道前请先导入节点")
        elif op=="quickRule":
            act=filters.normalize_action(msg.get("action",""))
            target=str(msg.get("target","")).strip()
            if not act or not target or any(ch.isspace() for ch in target):
                raise ValueError("无效快捷规则参数")
            if filters.is_node_action(act) and not 0<=int(act[1:])<len(d["nodes"]):
                raise ValueError("指定的代理节点不存在")
            new_line=f"{act} {target}"
            existing=[ln for ln in d.get("lines","").splitlines() if ln.strip() and ln.strip()!=new_line]
            merged="\n".join([new_line]+existing)
            filters.parse_rules(merged)
            d["lines"]=merged
        elif op=="rules":
            filters.parse_rules(msg["lines"])
            d.update(lines=msg["lines"],default=msg["default"])
        elif op=="importSystem":
            if self.system: raise ValueError("请先恢复原系统代理，避免将自己的监听端口导入为上游")
            snap=inherit.read_system()
            if snap[2]: raise ValueError("PAC 为动态选路，无法作为固定节点导入")
            servers=inherit.parse_servers(snap[0])
            if not servers: raise ValueError("当前未检测到可导入的系统手动代理，请确认原机代理已开启")
            added=0
            mapped={}
            for k,srv in servers.items():
                tag="" if k=="all" else f"{k.upper()} "
                node=dict(type=srv["type"],server=srv["server"],port=srv["port"],
                          tls=bool(srv.get("tls",False)),name=f"系统继承 · {tag}{srv['server']}:{srv['port']}")
                found=next((idx for idx,n in enumerate(d["nodes"])
                            if n["type"]==node["type"] and n["server"]==node["server"] and n["port"]==node["port"]
                            and bool(n.get("tls"))==node["tls"] and not n.get("username")),None)
                if found is None:
                    d["nodes"].append(node)
                    last_idx=len(d["nodes"])-1
                    added+=1
                else:
                    last_idx=found
                mapped[k]=last_idx
            fallback=mapped.get("all",mapped.get("socks"))
            d["selected"]=fallback if fallback is not None else next(iter(mapped.values()))
            d["default"]="PROXY" if fallback is not None else "DIRECT"
            bypass_lines=inherit.bypass_to_user_lines(snap[1])
            routes=[f"N{mapped[key]} port:{port}" for key,port in (("http",80),("https",443)) if key in mapped]
            existing=d.get("lines","").splitlines()
            existing_set={ln.strip() for ln in existing if ln.strip()}
            merged_bypass=[ln for ln in bypass_lines if ln not in existing_set]
            prefix=list(dict.fromkeys(bypass_lines+routes))
            d["lines"]="\n".join(prefix+[ln for ln in existing if ln.strip() and ln.strip() not in prefix])
            await self.commit(d,reload=bool(self.core and self.mode!="follow"))
            self.ports.remember(inherit.system_port(snap))
            self.log(messages.variants("imported",added,len(merged_bypass)))
            return
        elif op=="scanClients":
            items,secret_map=await aio.to_thread(migrate.scan_clients)
            self._client_candidates=secret_map
            # Auto-heal previously imported numeric-ID or offline cards with their real names & metadata.
            stem_map={str(v.get("stem") or b.Path(v["path"]).stem):v for v in secret_map.values() if v.get("path") or v.get("stem")}
            sig_map={v["sig"]:v for v in secret_map.values() if v.get("sig")}
            healed=0
            for s in d["sources"]:
                nm=str(s.get("name","")).strip()
                cand=stem_map.get(nm) if nm.isdigit() else None
                if cand is None and (not s.get("url") or nm.isdigit()):
                    snodes=s.get("nodes") if isinstance(s.get("nodes"),list) else []
                    if snodes:
                        ssig=hashlib.sha256(
                            json.dumps([(e.get("type",""),e.get("server",""),e.get("port",0),e.get("name","")) for e in snodes[:40]],sort_keys=True).encode("utf8")
                        ).hexdigest()
                        cand=sig_map.get(ssig)
                if not cand:
                    continue
                changed=False
                if cand.get("name") and not str(cand["name"]).isdigit() and (nm.isdigit() or not nm or nm=="本地配置"):
                    s["name"]=cand["name"]
                    changed=True
                if cand.get("url") and not s.get("url"):
                    s["url"]=cand["url"]
                    s["auto"]=True
                    changed=True
                if cand.get("usage") and not s.get("usage"):
                    s["usage"]=cand["usage"]
                    changed=True
                if cand.get("updated") and not s.get("updated"):
                    s["updated"]=cand["updated"]
                    changed=True
                if changed:
                    healed+=1
            if healed:
                await self.commit(d,reload=False)
            self.send(dict(event="clientScan",items=items))
            if healed:
                self.log(f"已自动匹配并恢复 {healed} 个已有订阅的真实名称与链接")
            elif items:
                self.log(messages.variants("found",len(items)))
            else:
                self.log("未在本机常见代理软件目录中发现可导入的订阅配置")
            return
        elif op=="getClientUrl":
            cid=str(msg.get("id",""))
            cand=self._client_candidates.get(cid)
            if not cand: raise ValueError("迁移项已失效，请重新点击扫描")
            url=migrate._valid_https(cand.get("url") or "")
            if not url: raise ValueError("该配置文件未包含原 HTTPS 订阅链接（仅含本地节点）")
            self.send(dict(event="clientUrl",id=cid,name=cand.get("name",""),url=url,fill=bool(msg.get("fill"))))
            return
        elif op=="importClient":
            cid=str(msg.get("id",""))
            cand=self._client_candidates.get(cid)
            if not cand: raise ValueError("迁移项已失效，请重新点击扫描")
            raw,url=await aio.to_thread(migrate.read_candidate,cand)
            save_url=bool(msg.get("saveUrl", True) and url)
            await self.merge(d,dict(cmd="import",offlineText=raw,url=url if save_url else "",remember=save_url,
                                    profileName=cand.get("name",""),usage=cand.get("usage"),updated=cand.get("updated"),
                                    mergeIntoCurrent=bool(msg.get("mergeIntoCurrent"))))
            return
        elif op=="geoUpdate":
            proxy={"https":f"http://127.0.0.1:{self.port}"} if (self.core and self.port) else (
                inherit.subscription_proxy() if not self.system else {})
            dat=msg.get("format")=="dat"
            res=await aio.to_thread(geodata.update_dat if dat else geodata.update_geo_all,proxy or None)
            if self.core and d["engine"]=="rust":
                await self.start(self.mode,d)
            total=sum(res.values())
            self.log(messages.variants("geo" if dat else "geo_text",f"{total:,}"))
            return
        elif op=="ruleSource":
            act=str(msg.get("action",""))
            rs_list=d.setdefault("ruleSources",[])
            proxy={"https":f"http://127.0.0.1:{self.port}"} if (self.core and self.port) else (
                inherit.subscription_proxy() if not self.system else {})
            if act=="add":
                if len(rs_list)>=geodata.MAX_RULE_PROVIDERS: raise ValueError("最多添加 16 个远程规则集")
                name=str(msg.get("name","")).strip()[:40]
                url=str(msg.get("url","")).strip()
                out_act=filters.normalize_action(msg.get("exit","DIRECT"))
                if not name: name=urlsplit(url).hostname or "远程规则集"
                if not out_act: raise ValueError("请选择有效的规则集出口动作")
                lines,skipped=await aio.to_thread(geodata.fetch_ruleset,url,out_act,proxy or None)
                rid=geodata.make_ruleset_id(name,url)
                await aio.to_thread(geodata.save_ruleset_cache,rid,lines)
                rs_list.append(dict(id=rid,name=name[:40],url=url,action=out_act,enabled=True,
                                    auto=bool(msg.get("auto",True)),updated=int(time.time()),count=len(lines)))
                try:
                    await self.commit(d)
                except Exception:
                    await aio.to_thread(geodata.delete_ruleset_cache,rid)
                    raise
                self.log(messages.variants("rule_added",name,len(lines),skipped))
                return
            rid=str(msg.get("id",""))
            idx=next((k for k,r in enumerate(rs_list) if r.get("id")==rid),None)
            if idx is None: raise ValueError("未找到对应远程规则集")
            item=rs_list[idx]
            if act=="refresh":
                lines,skipped=await aio.to_thread(geodata.fetch_ruleset,item["url"],item["action"],proxy or None)
                old_cache=item.get("cacheId") or rid
                cached=await aio.to_thread(geodata.load_ruleset_cache,old_cache)
                if cached.splitlines()==lines:
                    item["updated"]=int(time.time())
                    await self.commit(d,reload=False)
                    return
                cache=geodata.make_ruleset_id(item["name"],item["url"])
                await aio.to_thread(geodata.save_ruleset_cache,cache,lines)
                item.update(cacheId=cache,updated=int(time.time()),count=len(lines))
                try:
                    await self.commit(d)
                except Exception:
                    await aio.to_thread(geodata.delete_ruleset_cache,cache)
                    raise
                await aio.to_thread(geodata.delete_ruleset_cache,old_cache)
                self.log(messages.variants("rule_updated",item["name"],len(lines)))
                return
            if act=="toggle":
                item["enabled"]=not bool(item.get("enabled",True))
            elif act=="auto":
                item["auto"]=not bool(item.get("auto",True))
            elif act=="remove":
                rs_list.pop(idx)
            else:
                raise ValueError("未知规则集操作")
            await self.commit(d)
            if act=="remove":
                await aio.to_thread(geodata.delete_ruleset_cache,item.get("cacheId") or rid)
            self.log("远程规则集已更新")
            return
        elif op=="settings":
            if msg.get("portOnly"):
                msg={**msg, **{k:d[k] for k in ("target","auto","automatic","fallback","autoFast","speedRegion")}}
            u=urlsplit(msg["target"])
            if u.scheme!="https" or not u.hostname or u.username: raise ValueError("测速目标需为 HTTPS 地址")
            raw_port=str(msg.get("port",""))
            if not raw_port.isascii() or not raw_port.isdecimal() or len(raw_port)>5 or not 1<=int(raw_port)<=65535:
                raise ValueError("请输入 1–65535 之间的整数端口")
            port=int(raw_port)
            auto_fast=bool(msg.get("autoFast",d.get("autoFast",False)))
            fallback=bool(msg.get("fallback",d.get("fallback",True)))
            startup=msg.get("startupMode",d["startupMode"])
            if startup not in startup_modes(): raise ValueError("请选择可用的启动方式")
            if (msg["automatic"] or auto_fast) and len(d["nodes"])<2: raise ValueError("智能切换或自动优选至少需要两个节点")
            if msg["target"]!=d["target"] or msg["auto"] and not d["auto"]: self.next_test=0
            if port==self.management_port: raise ValueError("代理端口不能与管理端口相同")
            if d["engine"]=="rust" and d["dnsMode"]!="off" and port==d["dnsPort"]:
                raise ValueError("代理端口不能与 DNS 端口相同")
            d.update(target=msg["target"],auto=msg["auto"],automatic=msg["automatic"],autoFast=auto_fast,fallback=fallback,startupMode=startup,port=port)
            if "autoTakeover" in msg:
                d["autoTakeover"]=bool(msg["autoTakeover"])
                self.manual_takeover=d["autoTakeover"]
            elif "manualTakeover" in msg and b.WINDOWS and msg.get("portOnly"):
                self.manual_takeover=msg["manualTakeover"] is True
            policy=msg.get("portMode",d["portMode"])
            if policy not in inherit.PORT_MODES: raise ValueError("未知端口策略")
            region=msg.get("speedRegion",d["speedRegion"])
            if region and region not in filters.REGION_LABELS: raise ValueError("未知测速地区")
            if region!=self.data["speedRegion"]: self.next_test=0
            d.update(portMode=policy,speedRegion=region)
            changed=int(self.data["port"])!=port or policy!=self.data["portMode"] or bool(msg.get("retryPort"))
            if changed and not self.core and policy=="fixed" and inherit._port_in_use(port):
                raise ValueError(f"固定端口 {port} 已被占用，请更换端口或选择自动避让")
            reload=changed or d["automatic"]!=self.data["automatic"] or d["autoFast"]!=self.data.get("autoFast",False) or d["fallback"]!=self.data.get("fallback",True) or bool(self.guard and d["target"]!=self.data["target"])
            await self.commit(d,mode=self.mode if self.core and changed else None,reload=reload)
            if not self.core: self.port_target=port
            self.log("设置已保存")
            return
        else: return
        await self.commit(d)
        self.log("已保存"+("，跟随系统时沿用上游规则" if self.mode=="follow" else ""))

    def _build_scene_plan(self, cur, sid):
        d=copy.deepcopy(cur)
        has_nodes=bool(d.get("nodes"))
        multi=len(d.get("nodes",[]))>=2
        ai_ok=any(map(filters.ai_eligible,self.policy_nodes(d)))
        changes=[]
        def track(field, before, after):
            if before!=after:
                changes.append({"field":field,"from":before,"to":after})
        def apply_preset(pkey):
            tpl=diagnose.RULE_PRESETS.get(pkey)
            if not tpl: return
            new_def=tpl["default"] if (tpl["default"]!="PROXY" or has_nodes) else "DIRECT"
            new_lines=tpl["lines"]
            track("default", d["default"], new_def)
            if d["lines"]!=new_lines:
                old_c=len([x for x in d["lines"].splitlines() if x.strip() and not x.strip().startswith("#")])
                new_c=len([x for x in new_lines.splitlines() if x.strip() and not x.strip().startswith("#")])
                changes.append({"field":"rules","from":f"{old_c} rules","to":f"{new_c} rules ({pkey})"})
            d["default"]=new_def
            d["lines"]=new_lines
        def set_flag(key, val):
            val=bool(val)
            track(key, bool(d.get(key)), val)
            d[key]=val
        if sid=="daily":
            apply_preset("cn_smart")
            set_flag("auto", True)
            set_flag("automatic", multi)
            set_flag("autoFast", False)
            set_flag("fallback", True)
        elif sid=="dev":
            apply_preset("cn_smart")
            set_flag("auto", True)
            set_flag("automatic", multi)
            set_flag("fallback", True)
            if ai_ok:
                ch=next((c for c in d.get("channels",[]) if c.get("id")=="ai"),None)
                if ch and (not ch.get("enabled") or ch.get("exit")!="REGION:AI"):
                    changes.append({"field":"channel:ai","from":ch.get("exit","PROXY"),"to":"REGION:AI"})
                    ch["enabled"]=True; ch["exit"]="REGION:AI"
        elif sid=="ai":
            apply_preset("ai_light")
            set_flag("auto", True)
            set_flag("automatic", multi)
            set_flag("fallback", True)
            if ai_ok:
                ch=next((c for c in d.get("channels",[]) if c.get("id")=="ai"),None)
                if ch and (not ch.get("enabled") or ch.get("exit")!="REGION:AI"):
                    changes.append({"field":"channel:ai","from":ch.get("exit","PROXY"),"to":"REGION:AI"})
                    ch["enabled"]=True; ch["exit"]="REGION:AI"
        elif sid=="game":
            apply_preset("cn_smart")
            merged=inherit.normalize_bypass_list(list(d.get("bypass",[]))+list(inherit.GAME_CN_BYPASS))
            if len(merged)!=len(d.get("bypass",[])):
                changes.append({"field":"bypass","from":len(d.get("bypass",[])),"to":len(merged)})
                d["bypass"]=merged
            set_flag("auto", True)
            set_flag("automatic", multi)
            set_flag("autoFast", multi)
            set_flag("fallback", True)
        elif sid=="media":
            apply_preset("cn_smart")
            set_flag("auto", True)
            set_flag("automatic", multi)
            set_flag("fallback", True)
            ch=next((c for c in d.get("channels",[]) if c.get("id")=="media"),None)
            if ch and has_nodes and not ch.get("enabled"):
                changes.append({"field":"channel:media","from":"off","to":ch.get("exit","PROXY")})
                ch["enabled"]=True
        elif sid=="eco":
            set_flag("auto", False)
            set_flag("autoFast", False)
            set_flag("fallback", True)
            if not self.appearance.get("reduceMotion"):
                changes.append({"field":"reduceMotion","from":False,"to":True})
        track("scene", d.get("activeScene") or "custom", sid)
        d["activeScene"]=sid
        return d,changes

    def renew_details(self,msg):
        # A visible connections view renews its lease every 10 s. Other tabs
        # cannot revoke it and abandoned views automatically expire.
        view=msg.get("view")
        if msg.get("live") is True and isinstance(view,str) and 0<len(view)<=64:
            now=time.monotonic()
            self.detail_views={k:v for k,v in self.detail_views.items() if v>now}
            if view in self.detail_views or len(self.detail_views)<64:
                self.detail_views[view]=now+15

    async def usage_report(self,msg):
        self.renew_details(msg)
        reply=dict(event="usage",request=msg.get("request"))
        try:
            reply.update(await aio.to_thread(self.history.report,msg,self.data["nodes"],channels=self.data.get("channels",())))
            if reply.get("details"):
                matchers=filters.compile_channel_matchers(self.data.get("channels",()))
                for row in reply["details"]:
                    row["channels"]=filters.match_channel_ids(row["host"],matchers) if row["host"] else []
        except ValueError:
            reply["error"]="range"
        except Exception:
            reply["error"]="storage"
        return reply

    async def service_check(self,key):
        if not isinstance(key,str) or key not in clinic.SERVICE_HOSTS:
            return dict(event="serviceCheck",reason="error")
        reply=dict(event="serviceCheck",service=key)
        if self.checking_service or not self.core:
            return dict(reply,reason="busy" if self.core else "stopped")
        self.checking_service=True
        core,revision=self.core,self.route_revision
        try:
            result=await clinic.check_service(self.port,key)
            if core is not self.core or revision!=self.route_revision:
                result=dict(reason="changed")
            return dict(reply,**result)
        except Exception:
            return dict(reply,reason="error")
        finally:
            self.checking_service=False

    def renew_clinic(self,msg):
        view=msg.get("view")
        if msg.get("active") is True and isinstance(view,str) and 0<len(view)<=64:
            now=time.monotonic()
            self.clinic_views={k:v for k,v in self.clinic_views.items() if v>now}
            if view in self.clinic_views or len(self.clinic_views)<64:
                self.clinic_views[view]=now+15

    async def fetch_incidents(self,msg=None):
        grouped=True if not isinstance(msg,dict) else bool(msg.get("grouped",True))
        rows=[]
        kernel_grouped=False
        core=self.core
        if isinstance(core,cores.RustCore):
            try:
                raw=await core.incidents(grouped=grouped)
                raw_list=(raw or {}).get("incidents",())
                kernel_grouped=any(isinstance(r,dict) and ("count" in r or "firstTs" in r) for r in raw_list)
                rows=clinic.format_incidents(raw_list,self.names,self.language,grouped=grouped)
            except Exception:
                rows=[]
        return dict(event="incidents",rows=rows,grouped=grouped,kernelGrouped=kernel_grouped,capacity=clinic.INCIDENT_GROUP_CAPACITY)

    async def execute(self,msg):
        if msg.get("cmd")=="serviceCheck":
            self.send(await self.service_check(msg.get("service")))
            return
        if msg.get("cmd")=="incidents":
            self.send(await self.fetch_incidents(msg))
            return
        if msg.get("cmd")=="clinicActive":
            self.renew_clinic(msg)
            return
        if msg.get("cmd")=="clinicIdle":
            if isinstance(msg.get("view"),str):
                self.clinic_views.pop(msg["view"],None)
            return
        if msg.get("cmd")=="trafficLive":
            self.renew_details(msg)
            return
        if msg.get("cmd")=="trafficIdle":
            if isinstance(msg.get("view"),str):
                self.detail_views.pop(msg["view"],None)
            return
        if msg.get("cmd")=="usage":
            self.send(await self.usage_report(msg))
            return
        async with self.lock:
            self.busy=True
            self.state()
            try: await self.action(msg)
            except (RuntimeError,ValueError) as exc: self.log(str(exc)[:140],"error")
            except Exception as exc: self.log("操作失败 · "+type(exc).__name__,"error")
            finally:
                self.busy=False
                self.state()

    def refresh_due(self, now=None):
        clock = time.time() if now is None else now
        due = []
        sub_adv = b.normalize_advanced(self.data.get("advanced")).get("subscription", {})
        interval_h = int(sub_adv.get("refreshHours", 6)) if sub_adv.get("enabled") else 6
        if interval_h > 0:
            interval_s = interval_h * 3600
            for i,s in enumerate(self.data.get("sources",[])):
                if s.get("auto") and clock-s["updated"]>=interval_s:
                    due.append(dict(cmd="refresh",i=i))
        for rs in self.data.get("ruleSources",[]):
            if rs.get("enabled") and rs.get("auto") and clock-int(rs.get("updated",0))>=86400:
                due.append(dict(cmd="ruleSource",action="refresh",id=rs["id"]))
        return due

    async def probe(self,g):
        try:
            old=g.active
            note=await g.check(time.monotonic())
            if g is self.guard and note:
                self.health_msg=note
                if old!=g.active or g.failed: self.log(note)
                self.state()
        except Exception: self.log("健康检查未获响应","error")

    async def _bg_geo_sync(self, proxy):
        try:
            res = await aio.to_thread(geodata.update_geo_all, proxy or None)
            if not self.closing and res:
                total = sum(res.values())
                self.log(messages.variants("geo_sync",f"{total:,}"))
                self.state()
        except Exception:
            pass

    @staticmethod
    def _source_preview(src):
        raw_nodes=src.get("nodes") if isinstance(src.get("nodes"),list) else []
        picks=[]
        for n in raw_nodes:
            if isinstance(n,dict) and n.get("name") and not nodes.is_info_node(n):
                picks.append(str(n["name"]).strip())
                if len(picks)>=3:
                    break
        if not picks:
            picks=[str(x).strip() for x in (src.get("names") or [])[:3] if str(x).strip()]
        return " · ".join(picks)[:96]

    def _heal_legacy_sources(self):
        """Auto-restore real names, URLs, and usage for previously imported numeric-ID cards."""
        sources=self.data.get("sources") or []
        numeric_ids=[str(s.get("name","")).strip() for s in sources
                     if isinstance(s,dict) and str(s.get("name","")).strip().isdigit()
                     and len(str(s.get("name","")).strip())>=8]
        if not numeric_ids:
            return False
        try:
            meta=migrate.lookup_profile_metadata(numeric_ids)
        except Exception:
            return False
        if not meta:
            return False
        changed=False
        for s in sources:
            if not isinstance(s,dict): continue
            nm=str(s.get("name","")).strip()
            info=meta.get(nm)
            if not info: continue
            if info.get("name") and not str(info["name"]).isdigit():
                s["name"]=info["name"]
                changed=True
            if info.get("url") and not s.get("url"):
                s["url"]=info["url"]
                s["auto"]=True
                changed=True
            if info.get("usage") and not s.get("usage"):
                s["usage"]=info["usage"]
                changed=True
            if info.get("updated") and not s.get("updated"):
                s["updated"]=info["updated"]
                changed=True
        if changed:
            try:
                b.save(self.data)
            except OSError:
                pass
        return changed

    async def _auto_start_mode(self, mode):
        if mode=="manual" or self.core or b.BACKUP.exists():
            return
        if mode=="tun" and b.WINDOWS and not self.platform.get("admin"):
            self.log("当前非管理员权限，无法开机自动开启 TUN，已自动改用系统代理")
            mode="system"
        if mode=="system":
            try:
                raw,_,pac,automatic=inherit.read_system()
            except OSError:
                self.log("无法确认系统代理状态，请手动启动","error")
                return
            target=self.ports.last if self.data["portMode"]=="inherit" and self.ports.last else self.data["port"]
            busy=bool(raw or pac or automatic or inherit._port_in_use(target))
            if busy:
                if self.data.get("autoTakeover") and b.WINDOWS:
                    await self.execute(dict(cmd="start",mode="system",startup=True))
                    return
                self.log("已保留现有代理或端口，未自动启用系统代理")
                return
        await self.execute(dict(cmd="start",mode=mode))

    async def startup(self):
        self._auto_recover_stale_backup()
        await aio.to_thread(self._heal_legacy_sources)
        try:
            self.autostart_elevated=await aio.to_thread(b.autostart_elevated_get)
        except OSError:
            self.autostart_elevated=False
        try:
            if await aio.to_thread(b.autostart_sync, bool(self.data.get("autostartSilent", True)), self.autostart_elevated):
                self.log("已自动同步开机自启程序路径")
        except OSError:
            pass
        self.state()
        silent_boot=os.environ.pop("HARBORWING_SILENT_BOOT","").strip()=="1"
        if silent_boot:
            self.next_test=max(self.next_test, time.monotonic()+8)
        resume=os.environ.pop("HARBORWING_RESUME_MODE","").strip().lower()
        if resume in ("system","local","follow","tun") and not self.core and not b.BACKUP.exists():
            # Seamless handoff from an older HarborWing instance: wait briefly for its port to drain.
            target=int(self.data.get("port") or 7890)
            for _ in range(16):
                if not inherit._port_in_use(target):
                    break
                await aio.sleep(0.15)
            await self.execute(dict(cmd="start",mode=resume))
            return
        mode=self.data["startupMode"]
        if mode=="last":
            mode=self.data.get("lastActiveMode","") or "manual"
        if mode=="manual" or self.core or b.BACKUP.exists():
            return
        # Zero-gap AppHost port pre-sync so hosted apps launched right after sign-in see the target port.
        try:
            ah=apphost.public_state()
            if ah.get("apps") or ah.get("env",{}).get("enabled"):
                apphost.set_runtime_port(int(self.data.get("port") or 7890))
        except OSError:
            pass
        if silent_boot:
            deadline=time.monotonic()+float(self._boot_net_timeout)
            online=await aio.to_thread(inherit.network_ready)
            while not online and time.monotonic()<deadline:
                await aio.sleep(0.3)
                online=await aio.to_thread(inherit.network_ready)
            if not online:
                self._pending_boot_mode=mode
                self.log("开机时网络尚未就绪，联网后将自动启动代理")
                return
            await aio.sleep(0.4)
        await self._auto_start_mode(mode)

    async def loop(self):
        await self.startup()
        while True:
            now=time.monotonic()
            core=self.core
            if not self.busy:
                if core and core.proc.returncode is not None:
                    self.log("内核意外退出，已停止转发","error")
                    await self.execute(dict(cmd="stop"))
                elif core and self.mode=="tun" and b.MAC_APP and now>=self.next_follow:
                    import mac_tun
                    self.next_follow=now+2
                    try:
                        changed=mac_tun.network()!=core.mac_network
                    except (RuntimeError,OSError):
                        changed=True
                    if changed:
                        self.log("网络出口或 DNS 已变更，已停止 TUN，请重新启用","error")
                        await self.execute(dict(cmd="stop"))
                elif core and self.mode=="follow" and now>=self.next_follow:
                    self.next_follow=now+4
                    try:
                        if inherit.read_system()!=self.snapshot:
                            self.log("检测到系统代理变更，正在刷新")
                            await self.execute(dict(cmd="start",mode="follow",changed=True))
                    except OSError: self.log("暂时无法读取系统代理","error")
                if self.data["auto"] and not self.testing and now>=self.next_test and self.data["nodes"]:
                    self.queue_speed(region=self.data["speedRegion"])
                if now>=self.next_refresh:
                    self.next_refresh=now+900
                    for msg in self.refresh_due():
                        if self.system and self.mode=="follow" and msg["cmd"]!="ruleSource": continue
                        self.task(self.execute(msg))
                if (core and self.started and self.mode!="follow" and now>=self.next_geo_sync
                        and (not self.geo_sync_task or self.geo_sync_task.done())):
                    self.next_geo_sync=now+21600
                    if geodata.geo_needs_refresh():
                        px={"https":f"http://127.0.0.1:{self.port}"} if self.port else None
                        self.geo_sync_task=self.task(self._bg_geo_sync(px))
                g=self.guard
                if g and now>=g.next_at and (not self.guard_task or self.guard_task.done()):
                    self.guard_task=aio.create_task(self.probe(g))
                # Expire temporary operations cleanly without extra background timers.
                if self.temp_pause and self.temp_pause["until"] and now>=self.temp_pause["until"]:
                    tp=self.temp_pause
                    self.temp_pause=None
                    if tp.get("resumeMode") and not self.core:
                        self.log("临时暂停已到期，正在自动恢复转发")
                        self.task(self.execute(dict(cmd="start",mode=tp["resumeMode"])))
                    else:
                        self.state()
                if self.temp_rules and any(r["until"] and now>=r["until"] for r in self.temp_rules):
                    self.temp_rules=self._active_temp_rules()
                    self.log("部分临时分流规则已到期移除")
                    self.task(self.execute(dict(cmd="cancelTempRule",id="")))
                if self.temp_node and self.temp_node["until"] and now>=self.temp_node["until"]:
                    self.log("临时切节点已到期，正在自动切回原节点")
                    self.task(self.execute(dict(cmd="cancelTempNode")))
            if core and self.core is core and not self.busy:
                try:
                    sample=await aio.to_thread(processes.describe,core,self.port,self.names,
                        channels=self.data.get("channels",()),tracker=self.channel_tracker,usage=self.usage_session,
                        compact=time.monotonic()>=max(self.detail_views.values(),default=0))
                    if isinstance(core,cores.RustCore) and self.core is core:
                        metrics=await core.metrics()
                        # Share counters only. Device identifiers and leases stay inside the service.
                        sample["native"]={k:metrics[k] for k in ("activeTcp","activeUdp","udpDrops","failedDials","rejected")}
                        sample["native"]["dialErrors"]=metrics.get("dialErrors",{})
                        sample["native"]["recovered"]=metrics.get("fallbackRecovered",0)
                        sample["native"]["suppressedTargetRetries"]=metrics.get("suppressedTargetRetries",0)
                        sample["native"].update({k:metrics.get(k,0) for k in
                            ("addressRecovered","addressRefresh","addressV4","addressV6","largeRelays")})
                        sample["native"].update({k:metrics["dns"][k] for k in ("hits","misses","activeLeases","upstreamErrors")})
                        if time.monotonic()<max(self.clinic_views.values(),default=0):
                            try:
                                inc=await core.incidents(grouped=True)
                                raw_list=(inc or {}).get("incidents",())
                                sample["incidents"]=clinic.format_incidents(raw_list,self.names,self.language,grouped=True)
                                sample["incidentsGrouped"]=True
                                sample["incidentsCapacity"]=clinic.INCIDENT_GROUP_CAPACITY
                            except Exception:
                                sample["incidents"]=[]
                    if self.core is core: self.send(dict(event="stats",at=time.time(),**sample))
                    self.retries=0
                except Exception:
                    self.retries+=1
                    if self.retries==3: self.log("暂时无法获取连接统计","error")
            await aio.sleep(1)

    async def shutdown(self):
        self.closing=True
        for task in list(self.tasks): task.cancel()
        await aio.gather(*self.tasks,return_exceptions=True)
        await self.stop()
