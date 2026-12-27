"""Native desktop IPC. Only public display fields leave the Python process."""
import asyncio as aio
import base64
import copy
import json
import hashlib
import os
import re
import subprocess
import sys
import time
from urllib.parse import urlsplit
import webbrowser
import apphost
import bridge as b
import cores
import diagnose
import filters
import geodata
import health
import inherit
import migrate
import nodes
import processes

ROOT=b.ROOT
DEFAULT="https://www.gstatic.com/generate_204"
MODES=("follow","local","system","tun")
PREF=b.HOME/"appearance.txt"
APPEARANCE_FILE=b.HOME/"appearance.json"
WALLPAPER_FILE=b.HOME/"wallpaper.img"
UI_STYLES=("harbor","aurora","sakura","forest","cyber","minimal")
BG_PRESETS=("none","mesh","waves","grid","sunset","custom")
RADIUS_MODES=("sharp","standard","round")
BG_DATA_RE=re.compile(r"^data:image/(png|jpeg|webp);base64,([A-Za-z0-9+/=]+)$")
MAX_BG_BYTES=1572864


def _default_appearance():
    return dict(style="harbor",bgPreset="none",bgOpacity=55,bgBlur=6,cardOpacity=86,radius="standard",hasBg=False,bgMime="")


def _validate_image_magic(mime,raw):
    if mime=="png": return raw.startswith(b"\x89PNG\r\n\x1a\n")
    if mime=="jpeg": return raw.startswith(b"\xff\xd8\xff")
    if mime=="webp": return len(raw)>=12 and raw[:4]==b"RIFF" and raw[8:12]==b"WEBP"
    return False

class Service:
    def __init__(self,send):
        self.send=send
        self.data=dict(engine=cores.DEFAULT_ENGINE,dnsMode="off",dnsPort=1053,doh="",nodes=[],selected=0,port=7890,default="DIRECT",lines="BLOCK ads.example.org",
                       auto=False,automatic=False,autoFast=False,fallback=True,target=DEFAULT,sources=[],ruleSources=[],
                       channels=[dict(c) for c in filters.DEFAULT_CHANNELS])
        self.data.update(b.load())
        self.data["engine"]=cores.preferred_engine(self.data["engine"])
        if not isinstance(self.data.get("channels"), list) or not self.data["channels"]:
            self.data["channels"]=[dict(c) for c in filters.DEFAULT_CHANNELS]
        if not isinstance(self.data.get("ruleSources"), list):
            self.data["ruleSources"]=[]
        if not self.data["nodes"] and self.data.get("server"):
            self.data["nodes"]=nodes.parse(self.data["server"])[0]
        self.data["port"]=int(self.data["port"])
        self._checked_nodes=None
        self._client_candidates={}
        self.platform=cores.platform_status()
        self.management_port=None
        self.leases=[]
        self.lease_time=0
        self.mode="follow"
        self.core=self.guard=self.snapshot=None
        self.system=self.testing=self.busy=False
        self.port=0
        self.upstream=""
        self.bypass_count=0
        self.names={}
        self.delays={}
        self.node_stats=health.NodeStats()
        self.next_test=self.next_follow=self.next_refresh=0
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
                    for k,lo,hi in (("bgOpacity",10,100),("bgBlur",0,24),("cardOpacity",55,100)):
                        if k in saved:
                            self.appearance[k]=max(lo,min(hi,int(saved[k])))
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

    def log(self,msg,kind="info"):
        self.send(dict(event="notice",message=msg,kind=kind,time=time.strftime("%H:%M:%S")))

    def _system_proxy_owner(self):
        if self.system or not b.WINDOWS:
            return ""
        try:
            raw, _, pac, _ = inherit.read_system()
            if pac:
                return "PAC"
            return str(raw or "").strip()
        except OSError:
            return ""

    def state(self):
        d=self.data
        if self._checked_nodes is not d["nodes"]:
            self._issues=[cores.node_issue(n) for n in d["nodes"]]
            self._checked_nodes=d["nodes"]
        self.send(dict(event="state",platform=self.platform,rustOnly=b.RUST_ONLY,doh=d.get("doh",""),dnsMode=d["dnsMode"],dnsPort=d["dnsPort"],engine=d["engine"],rustAvailable=bool(cores.rust_binary()),mode=self.mode,running=bool(self.core),started=self.started,
            port=self.port,upstream=self.upstream,bypassCount=self.bypass_count,
            systemProxyOwner=self._system_proxy_owner(),
            portShifted=bool(self.core and self.port!=int(d["port"])),
            busy=self.busy,testing=self.testing,theme=self.theme,
            appearance={k:v for k,v in self.appearance.items() if k!="bgMime"},
            preferred=d["selected"],active=self.guard.active if self.guard else d["selected"],
            recovery=b.BACKUP.exists() and not self.system,health=self.health_msg,
            nodes=[dict(name=n["name"],type=n["type"],server=n["server"],port=n["port"],rustIssue=issue)
                   for n,issue in zip(d["nodes"],self._issues)],
            regions=filters.available_regions(d["nodes"]),
            delays=self.delays,nodeHealth=self.node_stats.snapshot(),
            autostart=b.autostart_get(),
            appHost=apphost.public_state(),
            geoStatus=geodata.geo_status(),
            ruleSources=[dict(id=r["id"],name=r["name"],domain=urlsplit(r["url"]).hostname or "",action=r["action"],
                              enabled=bool(r.get("enabled",True)),auto=bool(r.get("auto",True)),
                              updated=int(r.get("updated",0)),count=int(r.get("count",0)))
                         for r in d.get("ruleSources",[]) if isinstance(r,dict) and r.get("id")],
            sources=[dict(domain=urlsplit(s["url"]).hostname,updated=s["updated"],
            count=len(s["names"]),auto=s["auto"]) for s in d["sources"]],
            channels=d["channels"],
            **{k:d[k] for k in ("auto","automatic","autoFast","lines","target","default")},fallback=bool(d.get("fallback",True)),preferredPort=d["port"]))
        if not self._wallpaper_sent and self.wallpaper_uri:
            self.send_wallpaper()

    def _effective_port(self,mode,d,port):
        if mode=="follow":
            return int(port)
        blocked=set()
        if self.management_port: blocked.add(int(self.management_port))
        if d.get("engine")=="rust" and d.get("dnsMode","off")!="off":
            blocked.add(int(d.get("dnsPort",0)))
        for n in d.get("nodes",[]):
            if str(n.get("server","")).lower() in ("127.0.0.1","localhost","::1"):
                blocked.add(int(n.get("port",0)))
        owned={self.port} if self.core and self.port else set()
        return inherit.available_port(port,blocked,owned)

    def config(self,mode,d,port=None):
        port=int(d["port"]) if port is None else int(port)
        if not 1<=port<=65535: raise ValueError("端口范围为 1–65535")
        if mode!="follow" and port==self.management_port: raise ValueError("代理端口不能与管理端口相同")
        if mode=="follow":
            snap=inherit.read_system()
            owned={self.port} if self.core and self.port else set()
            cfg,_=inherit.follow(port,snap,owned)
            servers=inherit.parse_servers(snap[0])
            for n in servers.values():
                if self.core and self.mode=="follow" and n["port"]==self.port and n["server"] in ("127.0.0.1","localhost"):
                    raise ValueError("系统代理指向本工作台，已阻止转发回环")
            label=" · ".join(("" if k=="all" else k.upper()+" ")+f'{v["server"]}:{v["port"]}' for k,v in servers.items())
            return cfg,snap,label or "系统直连"
        cfg=b.config(d["nodes"],d["selected"],port,d["default"],d["lines"],mode=="tun",d.get("channels",()),delays=self.delays,stats=self.node_stats,rule_sources=d.get("ruleSources",()),strict_exits=d["engine"]=="rust")
        if (d["automatic"] or d.get("autoFast")) and len(d["nodes"])>=2 and any("N"+str(d["selected"]) in rule.split(",") for rule in cfg["rules"]):
            health.enable(cfg,d["selected"],d["target"])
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
        core,self.core=self.core,None
        self.guard=None
        self.started=self.port=self.bypass_count=0
        self.upstream=self.health_msg=""
        try:
            if self.system: b.restore()
        finally:
            self.system=False
            try: await aio.to_thread(apphost.on_service_stop)
            except Exception: pass
            if core:
                cleanup=aio.create_task(core.stop())
                try: await aio.shield(cleanup)
                except aio.CancelledError:
                    await cleanup
                    raise

    async def start(self,mode,d,force=False):
        if mode not in MODES: raise ValueError("入口不可用")
        if b.BACKUP.exists() and not self.system: raise RuntimeError("请先恢复上次系统代理")
        if mode=="tun" and not (b.WINDOWS or b.MAC_APP):
            raise RuntimeError("当前平台还不支持 TUN")
        if mode=="tun" and b.WINDOWS and not b.ct.windll.shell32.IsUserAnAdmin():
            raise RuntimeError("TUN 需要管理员权限。普通模式请使用跟随系统或本地代理。")
        if mode=="tun" and b.WINDOWS and d["engine"]=="rust" and not cores.wintun_binary():
            raise ValueError("Rust TUN 需要 wintun.dll（可用 HARBORWING_WINTUN 指定可信 DLL 的绝对路径）")
        if self.system and mode=="follow":
            await self.stop()
        preferred=int(d["port"])
        listen_port=self._effective_port(mode,d,preferred)
        cfg,snap,label=self.config(mode,d,port=listen_port)
        cores.validate(d["engine"],cfg)
        if (d["engine"]=="rust" and any(rule.startswith("PROCESS-NAME,") for rule in cfg["rules"])
                and not cores.process_tables_available()):
            raise RuntimeError("当前环境无法读取进程表，请检查权限或停用进程规则。配置尚未应用")
        if mode=="follow" and self.core and self.port==int(d["port"]) and self.port not in [n["port"] for n in cfg["proxies"]]:
            cfg["mixed-port"]=self.port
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
            cfg["node-regions"]=[(filters.node_region(n.get("name","")) or ("",))[0] for n in d["nodes"]]
        # TUN has an internal resolver even with the standalone DNS listener off.
        fake_dns=d["engine"]=="rust" and cfg.get("dns",{}).get("enhanced-mode")=="fake-ip"
        if fake_dns and time.monotonic()-self.lease_time<300:
            cfg["dns"]["leases"]=self.leases
        self.mode=mode
        core=cores.create(d["engine"])
        core.fake_dns=fake_dns
        await core.start(cfg)
        self.core=core
        self.started=time.time()
        self.port=cfg["mixed-port"]
        try: await aio.to_thread(apphost.sync_active_port,self.port)
        except Exception: pass
        self.names={f"N{i}":n["name"] for i,n in enumerate(d["nodes"])} if snap is None else {n["name"]:n["server"]+":"+str(n["port"]) for n in cfg["proxies"]}
        self.snapshot,self.upstream=snap,label
        self.bypass_count=len(inherit.bypass_rules(snap[1])) if snap and snap[1] else 0
        occupied_msg=""
        if mode=="system":
            self.system=True
            try: b.system_on(self.port,force=force)
            except b.ProxyOccupied as exc:
                self.system=False
                self.mode="local"
                occupied_msg=str(exc) or "已保留现有系统代理或 PAC，HarborWing 仅提供本地端口"
            except Exception:
                await self.stop()
                raise
        if cfg.get("proxy-groups"):
            self.guard=health.Guard(core,d["selected"],len(d["nodes"]),d["target"],stats=self.node_stats,auto_fast=bool(d.get("autoFast")))
        if self.port!=preferred:
            self.log(f"端口 {preferred} 已被占用，已自动避让到 {self.port}")
        self.log(cores.LABELS[d["engine"]]+" 已启动 127.0.0.1:"+str(self.port)+(" → "+label if label else ""))
        if occupied_msg:
            self.log(occupied_msg,"error")

    async def update_rules(self, data):
        core = self.core
        if not isinstance(core, cores.RustCore) or core.current_rules is None:
            return False
        mutable = {"lines", "default", "channels", "ruleSources"}
        if any(data.get(k) != self.data.get(k) for k in data.keys() | self.data.keys() if k not in mutable):
            return False
        cfg, _, _ = self.config(self.mode, data, port=self.port)
        if bool(cfg.get("proxy-groups")) != bool(self.guard):
            return False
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
        self.log("分流规则已热更新，现有连接继续运行")
        return True

    async def commit(self,d,mode=None,reload=True):
        old=self.data
        previous=self.mode
        was_running=bool(self.core)
        apply=mode is not None or (reload and was_running and self.mode!="follow")
        if apply and mode is None and await self.update_rules(d):
            return
        try:
            before=self.core
            if apply: await self.start(mode or previous,d)
            b.save(d)
        except Exception:
            if apply and self.core is not before:
                if was_running: await self.start(previous,old)
                elif self.core: await self.stop()
            raise
        self.data=d
        self._checked_nodes=None

    async def speed(self):
        if self.testing or not self.data["nodes"]: return
        self.testing=True
        self.next_test=time.monotonic()+300
        self.delays={}
        self.state()
        runner=cores.create(self.data["engine"])
        try:
            d=self.data
            await runner.start(b.config(d["nodes"],d["selected"],0,"DIRECT",""))
            sem=aio.Semaphore(5)
            async def one(i):
                async with sem:
                    val=await runner.delay(i,d["target"])
                    self.node_stats.record(i,val)
                    self.delays[i]=val or -1
                    self.send(dict(event="delay",index=i,delay=self.delays[i]))
            await aio.gather(*(one(i) for i in range(len(d["nodes"]))))
            self.log(f"测速完成，{sum(x>0 for x in self.delays.values())} / {len(self.delays)} 可用")
            if self.guard and d.get("autoFast") and not self.guard.busy and self.mode!="follow" and d["default"]=="PROXY":
                valid=[(self.node_stats.score(i,ms),ms,i) for i,ms in self.delays.items() if ms>0]
                if valid:
                    best_score,best_ms,best_i=min(valid)
                    cur_ms=self.delays.get(self.guard.active,-1)
                    cur_score=self.node_stats.score(self.guard.active,cur_ms) if cur_ms>0 else 10**9
                    if best_i!=self.guard.active and best_score+35<cur_score:
                        try:
                            await aio.to_thread(health.select,self.core,best_i)
                            self.guard.active=best_i
                            self.guard.failed=0
                            self.guard.cooldown=time.monotonic()+90
                            self.health_msg=f"测速自动优选 · {best_ms} ms · 仅影响新连接"
                            self.log(f"测速后自动优选 · {d['nodes'][best_i]['name']} ({best_ms} ms)")
                        except Exception: pass
        except Exception: self.log("测速失败，请检查节点参数和内核","error")
        finally:
            await runner.stop()
            self.testing=False
            self.state()

    async def merge(self,d,msg):
        url=msg.get("url","").strip()
        src=None
        if msg["cmd"]=="refresh":
            src=d["sources"][msg["i"]]
            url=src["url"]
        if msg.get("offlineText") is not None:
            raw=msg["offlineText"]
        elif url:
            if self.system: raise ValueError("请先退出系统代理模式再更新订阅，避免本机转发回环")
            try: raw=await aio.to_thread(nodes.fetch,url,inherit.subscription_proxy())
            except Exception: raise ValueError("订阅获取失败，请检查网络和 HTTPS 地址") from None
        else: raw=msg["text"]
        try: entries,counts=await aio.to_thread(nodes.parse_report,raw)
        except Exception: raise ValueError("没有可导入的节点，请检查格式或 1 MiB 限制") from None
        pool=d["nodes"]
        if url and (src or msg.get("remember")):
            if not src:
                src=next((s for s in d["sources"] if s["url"]==url),None)
            if not src:
                src=dict(url=url,names=[],auto=True)
                d["sources"].append(src)
            src.update(updated=int(time.time()),names=[x["name"] for x in entries])
        def fingerprint(node):
            return hashlib.sha256(json.dumps(node,sort_keys=True).encode()).hexdigest()
        owned=set(src.get("owned",[])) if src else set()
        added=updated=0
        for n in entries:
            if n in pool:
                counts["重复"]+=1
                continue
            old=next((v for v in pool if src and all(v[k]==n[k] for k in ("server","port","name","type")) and fingerprint(v) in owned),None)
            if old:
                owned.discard(fingerprint(old))
                old.clear()
                old.update(n)
                updated+=1
            else:
                pool.append(n)
                added+=1
            if src: owned.add(fingerprint(n))
        if src: src["owned"]=sorted(owned.intersection(map(fingerprint,pool)))
        if len(pool)>500: raise ValueError("最多支持 500 个节点")
        await self.commit(d,reload=bool(added or updated))
        if added or updated: self.delays.clear()
        reasons="，".join(f"{key} {value}" for key,value in counts.items() if value)
        self.log(f"新增 {added} 个，更新 {updated} 个"+("，跳过 "+reasons if reasons else ""))
        if msg["cmd"]=="import": self.send({"event":"imported"})
        if added or updated: self.next_test=0

    async def action(self,msg):
        op=msg["cmd"]
        if op=="theme":
            if msg.get("value") not in ("auto","light","dark"): raise ValueError("无效颜色模式")
            self.theme=msg["value"]
            self._save_appearance()
            return
        if op=="appearance":
            if msg.get("reset"):
                self.appearance=_default_appearance()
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
            for k,lo,hi in (("bgOpacity",10,100),("bgBlur",0,24),("cardOpacity",55,100)):
                if k in msg:
                    self.appearance[k]=max(lo,min(hi,int(msg[k])))
            self._save_appearance()
            return
        if op=="guide":
            webbrowser.open((ROOT/"docs/lab.html").as_uri())
            return
        if op=="ruleSet":
            lines=await aio.to_thread(filters.import_ruleset,msg["text"],msg["action"])
            self.send(dict(event="ruleSet",lines=lines))
            return
        if op=="preview":
            text=filters.preview_detail(msg["lines"],msg["host"],msg["default"],
                channels=self.data.get("channels",()),nodes=self.data.get("nodes",()),
                selected=self.data.get("selected",0),delays=self.delays,stats=self.node_stats)
            if any(f"{kind}:" in msg["lines"].lower() and geodata.dat_tags(kind)
                   for kind in geodata.DAT_FILES):
                text+=" · 预览未查询 DAT，实际结果以运行时连接记录为准"
            self.send(dict(event="preview",text=text))
            return
        if op=="speed":
            if not self.data["nodes"]: raise ValueError("请先导入节点")
            self.task(self.speed())
            return
        if op=="stop":
            await self.stop()
            self.log("转发已停止")
            return
        if op=="restore":
            if not self.system: b.restore()
            self.log("上次代理设置已恢复")
            return
        if op=="autostart":
            enabled=b.autostart_set(bool(msg.get("enabled")))
            self.log("已开启 Windows 开机自启" if enabled else "已关闭 Windows 开机自启")
            return
        if op=="diagnose":
            report=await diagnose.run(self)
            self.send(report)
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
                    msg.get("extraArgs",""),
                    bool(msg.get("autoHost",True)),
                    bool(msg.get("createDesktopLnk",False)),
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
                )
                self.log("托管选项已更新 · "+app["name"])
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
                )
                self.log("已开启用户级代理环境变量（新打开软件与终端自动生效）" if ecfg["enabled"] else "已还原用户级代理环境变量")
                return
            if act=="tool":
                entry=await aio.to_thread(apphost.tool_sync,str(msg.get("id","")),bool(msg.get("enabled")),live_port)
                self.log("已同步工具代理设置" if entry["enabled"] else "已还原工具原代理设置")
                return
            raise ValueError("未知应用托管操作")
        d=copy.deepcopy(self.data)
        if op=="start":
            previous=self.mode
            running=bool(self.core)
            try: await self.start(msg["mode"],d,force=bool(msg.get("force",False)))
            except Exception:
                if msg.get("changed") and self.core: await self.stop()
                if running and not self.core and previous=="follow" and b.MAC_APP and msg["mode"]=="tun":
                    await self.start(previous,d)
                if running and not self.core and previous=="local" and previous!=msg["mode"]:
                    await self.start(previous,d)
                raise
            return
        if self.testing and op!="rules": raise ValueError("请等待本轮测速结束")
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
            if not self.core: cores.validate(engine,self.config("local",d)[0])
            await self.commit(d,mode=self.mode if self.core else None)
            self.delays.clear()
            self.node_stats.clear()
            self.next_test=0
            self.log("已切换到 "+cores.LABELS[engine])
            return
        if op in ("import","refresh"):
            await self.merge(d,msg)
            return
        if op=="source":
            if msg.get("remove"): d["sources"].pop(msg["i"])
            else: d["sources"][msg["i"]]["auto"]=msg["auto"]
            await self.commit(d,reload=False)
            return
        if op=="select":
            i=msg["i"]
            if not 0<=i<len(d["nodes"]): raise ValueError("未选择节点")
            d.update(selected=i,default="PROXY")
            if self.guard and self.data["default"]=="PROXY" and not self.guard.busy:
                previous=self.guard.active
                await aio.to_thread(health.select,self.core,i)
                try: await self.commit(d,reload=False)
                except Exception:
                    await aio.to_thread(health.select,self.core,previous)
                    raise
                self.guard.active=i
                self.guard.failed=0
                self.guard.cooldown=time.monotonic()+90
            else: await self.commit(d,mode="local" if not self.core or self.mode=="follow" else self.mode)
            self.log("当前出口 · "+d["nodes"][i]["name"])
            return
        if op=="rotate":
            if len(d["nodes"])<2: raise ValueError("至少需要两个节点才能一键换 IP")
            scope=msg.get("scope","main")
            if scope=="channel":
                cid=str(msg.get("id",""))
                ch=next((c for c in d["channels"] if c["id"]==cid),None)
                if not ch: raise ValueError("未找到对应频道")
                cur_ex=str(ch.get("exit","PROXY"))
                if filters.is_node_action(cur_ex): cur_i=int(cur_ex[1:])
                elif filters.is_region_action(cur_ex):
                    cur_i=filters.resolve_region(cur_ex[7:],d["nodes"],self.delays,self.node_stats)
                    if cur_i is None: cur_i=d["selected"]
                else: cur_i=self.guard.active if self.guard else d["selected"]
                nxt,same_reg=diagnose.pick_next_node(d["nodes"],cur_i,self.delays,self.node_stats)
                if nxt is None: raise ValueError("暂无可轮换的备用节点")
                ch["exit"]=f"N{nxt}"
                ch["enabled"]=True
                await self.commit(d)
                self.log(f"{ch['name']} 已切换{'同地区' if same_reg else '备用'}节点 · {d['nodes'][nxt]['name']}")
                return
            cur=self.guard.active if self.guard else d["selected"]
            nxt,same_reg=diagnose.pick_next_node(d["nodes"],cur,self.delays,self.node_stats)
            if nxt is None: raise ValueError("暂无可轮换的备用节点")
            d.update(selected=nxt,default="PROXY")
            if self.guard and self.data["default"]=="PROXY" and not self.guard.busy:
                previous=self.guard.active
                await aio.to_thread(health.select,self.core,nxt)
                try: await self.commit(d,reload=False)
                except Exception:
                    await aio.to_thread(health.select,self.core,previous)
                    raise
                self.guard.active=nxt
                self.guard.failed=0
                self.guard.cooldown=time.monotonic()+90
            else:
                await self.commit(d,mode="local" if not self.core or self.mode=="follow" else self.mode)
            self.log(f"已切换{'同地区' if same_reg else '备用'} IP · {d['nodes'][nxt]['name']}")
            return
        if op=="rulePreset":
            key=str(msg.get("preset",""))
            tpl=diagnose.RULE_PRESETS.get(key)
            if not tpl: raise ValueError("未知推荐分流方案")
            d["lines"]=tpl["lines"]
            d["default"]=tpl["default"] if (tpl["default"]!="PROXY" or d["nodes"]) else "DIRECT"
            await self.commit(d)
            self.log("已套用方案 · "+tpl["name"])
            return
        if op=="rename":
            name=msg["name"].strip()[:90]
            if not name: raise ValueError("名称不能为空")
            d["nodes"][msg["i"]]["name"]=name
            await self.commit(d,reload=False)
            if self.mode!="follow": self.names["N"+str(msg["i"])]=name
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
            self.delays.clear()
            self.node_stats.clear()
        elif op=="channel":
            act=msg.get("action","update")
            chs=d["channels"]
            if act=="add":
                name=str(msg.get("name","")).strip()[:40]
                doms=str(msg.get("domains","")).strip()
                if not name: raise ValueError("频道名称不能为空")
                parsed=filters.parse_domain_list(doms)
                if not parsed: raise ValueError("请至少填写一个有效域名")
                ex=filters.normalize_action(msg.get("exit","PROXY"))
                if not ex or (filters.is_node_action(ex) and not 0<=int(ex[1:])<len(d["nodes"])):
                    raise ValueError("无效出口节点")
                if len(chs)>=24: raise ValueError("最多创建 24 个分流频道")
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
            snap=inherit.read_system()
            servers=inherit.parse_servers(snap[0])
            if not servers: raise ValueError("当前未检测到可导入的系统手动代理，请确认原机代理已开启")
            added=0
            last_idx=d["selected"]
            for k,srv in servers.items():
                tag="" if k=="all" else f"{k.upper()} "
                node=dict(type=srv["type"],server=srv["server"],port=srv["port"],
                          tls=bool(srv.get("tls",False)),name=f"系统继承 · {tag}{srv['server']}:{srv['port']}")
                found=next((idx for idx,n in enumerate(d["nodes"])
                            if n["type"]==node["type"] and n["server"]==node["server"] and n["port"]==node["port"]),None)
                if found is None:
                    d["nodes"].append(node)
                    last_idx=len(d["nodes"])-1
                    added+=1
                else:
                    last_idx=found
            d["selected"]=last_idx
            d["default"]="PROXY"
            bypass_lines=inherit.bypass_to_user_lines(snap[1])
            existing=d.get("lines","").splitlines()
            existing_set={ln.strip() for ln in existing if ln.strip()}
            merged_bypass=[ln for ln in bypass_lines if ln not in existing_set]
            if merged_bypass:
                d["lines"]="\n".join(merged_bypass+[ln for ln in existing if ln.strip()])
            await self.commit(d,reload=bool(self.core and self.mode!="follow"))
            self.log(f"已导入原机系统代理（新增 {added} 个节点，合并 {len(merged_bypass)} 条例外直连规则）")
            return
        elif op=="scanClients":
            items,secret_map=await aio.to_thread(migrate.scan_clients)
            self._client_candidates=secret_map
            self.send(dict(event="clientScan",items=items))
            if items:
                self.log(f"发现本机 {len(items)} 份已有代理配置，可一键导入节点")
            else:
                self.log("未在本机常见代理软件目录中发现可导入的订阅配置")
            return
        elif op=="importClient":
            cid=str(msg.get("id",""))
            cand=self._client_candidates.get(cid)
            if not cand: raise ValueError("迁移项已失效，请重新点击扫描")
            raw,url=await aio.to_thread(migrate.read_candidate,cand)
            save_url=bool(msg.get("saveUrl") and url)
            await self.merge(d,dict(cmd="import",offlineText=raw,url=url if save_url else "",remember=save_url))
            return
        elif op=="geoUpdate":
            proxy={"https":f"http://127.0.0.1:{self.port}"} if (self.core and self.port) else (
                inherit.subscription_proxy() if not self.system else {})
            dat=msg.get("format")=="dat"
            res=await aio.to_thread(geodata.update_dat if dat else geodata.update_geo_all,proxy or None)
            if self.core and d["engine"]=="rust":
                await self.start(self.mode,d)
            total=sum(res.values())
            self.log(f"Geo 数据库已更新，共 {total:,} 个标签" if dat else f"文本库已更新，共 {total:,} 条记录")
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
                self.log(f"已添加远程规则集「{name}」（{len(lines)} 条，跳过 {skipped} 条）")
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
                self.log(f"已更新规则集「{item['name']}」（{len(lines)} 条）")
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
            u=urlsplit(msg["target"])
            if u.scheme!="https" or not u.hostname or u.username: raise ValueError("测速目标需为 HTTPS 地址")
            port=int(msg["port"])
            if not 1<=port<=65535: raise ValueError("端口范围为 1–65535")
            auto_fast=bool(msg.get("autoFast",d.get("autoFast",False)))
            fallback=bool(msg.get("fallback",d.get("fallback",True)))
            if (msg["automatic"] or auto_fast) and len(d["nodes"])<2: raise ValueError("智能切换或自动优选至少需要两个节点")
            if msg["target"]!=d["target"] or msg["auto"] and not d["auto"]: self.next_test=0
            if port==self.management_port: raise ValueError("代理端口不能与管理端口相同")
            if d["engine"]=="rust" and d["dnsMode"]!="off" and port==d["dnsPort"]:
                raise ValueError("代理端口不能与 DNS 端口相同")
            d.update(target=msg["target"],auto=msg["auto"],automatic=msg["automatic"],autoFast=auto_fast,fallback=fallback,port=port)
            changed=int(self.data["port"])!=port
            reload=changed or d["automatic"]!=self.data["automatic"] or d["autoFast"]!=self.data.get("autoFast",False) or d["fallback"]!=self.data.get("fallback",True) or bool(self.guard and d["target"]!=self.data["target"])
            await self.commit(d,mode=self.mode if self.core and changed else None,reload=reload)
            self.log("设置已保存")
            return
        else: return
        await self.commit(d)
        self.log("已保存"+("，跟随系统时沿用上游规则" if self.mode=="follow" else ""))

    async def execute(self,msg):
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
        for i,s in enumerate(self.data.get("sources",[])):
            if s.get("auto") and clock-s["updated"]>=21600:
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

    async def loop(self):
        self.state()
        if not b.BACKUP.exists(): await self.execute(dict(cmd="start",mode="follow"))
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
                    self.task(self.speed())
                if now>=self.next_refresh and not self.testing:
                    self.next_refresh=now+900
                    for msg in self.refresh_due():
                        if self.system and msg["cmd"]!="ruleSource": continue
                        self.task(self.execute(msg))
                g=self.guard
                if g and now>=g.next_at and (not self.guard_task or self.guard_task.done()):
                    self.guard_task=aio.create_task(self.probe(g))
            if core and self.core is core and not self.busy:
                try:
                    sample=await aio.to_thread(processes.describe,core,self.port,self.names)
                    if isinstance(core,cores.RustCore) and self.core is core:
                        metrics=await core.metrics()
                        # Share counters only. Device identifiers and leases stay inside the service.
                        sample["native"]={k:metrics[k] for k in ("activeTcp","activeUdp","udpDrops","failedDials","rejected")}
                        sample["native"]["dialErrors"]=metrics.get("dialErrors",{})
                        sample["native"]["recovered"]=metrics.get("fallbackRecovered",0)
                        sample["native"].update({k:metrics["dns"][k] for k in ("hits","misses","activeLeases","upstreamErrors")})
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
