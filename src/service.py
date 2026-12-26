"""Native desktop IPC. Only public display fields leave the Python process."""
import asyncio as aio
import copy
import json
import hashlib
import os
from pathlib import Path
import subprocess
import sys
import time
from urllib.parse import urlsplit
import webbrowser
import bridge as b
import filters
import health
import inherit
import nodes
import processes

ROOT=Path(__file__).resolve().parents[1]
DEFAULT="https://www.gstatic.com/generate_204"
MODES=("follow","local","system","tun")
PREF=b.HOME/"appearance.txt"

class Service:
    def __init__(self,send):
        self.send=send
        self.data=dict(nodes=[],selected=0,port=7890,default="DIRECT",lines="BLOCK ads.example.org",
                       auto=False,automatic=False,target=DEFAULT,sources=[])
        self.data.update(b.load())
        if not self.data["nodes"] and self.data.get("server"):
            self.data["nodes"]=nodes.parse(self.data["server"])[0]
        self.data["port"]=int(self.data["port"])
        self.management_port=None
        self.mode="follow"
        self.core=self.guard=self.snapshot=None
        self.system=self.testing=self.busy=False
        self.port=0
        self.upstream=""
        self.names={}
        self.delays={}
        self.next_test=self.next_follow=self.next_refresh=0
        self.retries=0
        self.guard_task=None
        self.lock=aio.Lock()
        self.tasks=set()
        self.closing=False
        self.started=0
        self.health_msg=""
        self.theme="auto"
        if PREF.exists():
            self.theme={"深色":"dark","浅色":"light"}.get(PREF.read_text("utf8").strip(),"auto")

    def task(self,coro):
        if self.closing:
            coro.close()
            return
        task=aio.create_task(coro)
        self.tasks.add(task)
        task.add_done_callback(self.tasks.discard)

    def log(self,msg,kind="info"):
        self.send(dict(event="notice",message=msg,kind=kind,time=time.strftime("%H:%M:%S")))

    def state(self):
        d=self.data
        self.send(dict(event="state",mode=self.mode,running=bool(self.core),started=self.started,
            port=self.port,upstream=self.upstream,busy=self.busy,testing=self.testing,theme=self.theme,
            preferred=d["selected"],active=self.guard.active if self.guard else d["selected"],
            recovery=b.BACKUP.exists() and not self.system,health=self.health_msg,
            nodes=[{k:n[k] for k in ("name","type","server","port")} for n in d["nodes"]],
            delays=self.delays,sources=[dict(domain=urlsplit(s["url"]).hostname,updated=s["updated"],
            count=len(s["names"]),auto=s["auto"]) for s in d["sources"]],
            **{k:d[k] for k in ("auto","automatic","lines","target","default")},preferredPort=d["port"]))

    def config(self,mode,d):
        port=int(d["port"])
        if not 1<=port<=65535: raise ValueError("端口范围为 1–65535")
        if mode!="follow" and port==self.management_port: raise ValueError("代理端口不能与管理端口相同")
        if mode=="follow":
            snap=inherit.read_system()
            cfg,_=inherit.follow(port,snap)
            servers=inherit.parse_servers(snap[0])
            for n in servers.values():
                if self.core and self.mode=="follow" and n["port"]==self.port and n["server"] in ("127.0.0.1","localhost"):
                    raise ValueError("系统代理指向本工作台，已阻止转发回环")
            label=" · ".join(("" if k=="all" else k.upper()+" ")+f'{v["server"]}:{v["port"]}' for k,v in servers.items())
            return cfg,snap,label or "系统直连"
        cfg=b.config(d["nodes"],d["selected"],port,d["default"],d["lines"],mode=="tun")
        if d["automatic"] and len(d["nodes"])>=2 and any("N"+str(d["selected"]) in rule.split(",") for rule in cfg["rules"]):
            health.enable(cfg,d["selected"],d["target"])
        return cfg,None,""

    async def stop(self):
        if self.guard_task:
            self.guard_task.cancel()
            await aio.gather(self.guard_task,return_exceptions=True)
            self.guard_task=None
        core,self.core=self.core,None
        self.guard=None
        self.started=self.port=0
        self.upstream=self.health_msg=""
        try:
            if self.system: b.restore()
        finally:
            self.system=False
            if core:
                cleanup=aio.create_task(core.stop())
                try: await aio.shield(cleanup)
                except aio.CancelledError:
                    await cleanup
                    raise

    async def start(self,mode,d):
        if mode not in MODES: raise ValueError("入口不可用")
        if b.BACKUP.exists() and not self.system: raise RuntimeError("请先恢复上次系统代理")
        if mode=="tun" and not b.ct.windll.shell32.IsUserAnAdmin():
            raise RuntimeError("TUN 需要管理员权限。普通模式请使用跟随系统或本地代理。")
        if self.system and mode=="follow":
            await self.stop()
        cfg,snap,label=self.config(mode,d)
        if mode=="follow" and self.core and self.port==int(d["port"]) and self.port not in [n["port"] for n in cfg["proxies"]]:
            cfg["mixed-port"]=self.port
        await self.stop()
        self.mode=mode
        core=b.Core()
        await core.start(cfg)
        self.core=core
        self.started=time.time()
        self.port=cfg["mixed-port"]
        self.names={f"N{i}":n["name"] for i,n in enumerate(d["nodes"])} if snap is None else {n["name"]:n["server"]+":"+str(n["port"]) for n in cfg["proxies"]}
        self.snapshot,self.upstream=snap,label
        if mode=="system":
            self.system=True
            try: b.system_on(self.port)
            except Exception:
                await self.stop()
                raise
        if cfg.get("proxy-groups"):
            self.guard=health.Guard(core,d["selected"],len(d["nodes"]),d["target"])
        self.log("已启动 127.0.0.1:"+str(self.port)+(" → "+label if label else ""))

    async def commit(self,d,mode=None,reload=True):
        old=self.data
        previous=self.mode
        was_running=bool(self.core)
        apply=mode is not None or (reload and was_running and self.mode!="follow")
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

    async def speed(self):
        if self.testing or not self.data["nodes"]: return
        self.testing=True
        self.next_test=time.monotonic()+300
        self.delays={}
        self.state()
        runner=b.Core()
        try:
            d=self.data
            await runner.start(b.config(d["nodes"],d["selected"],0,"DIRECT",""))
            sem=aio.Semaphore(5)
            async def one(i):
                async with sem:
                    self.delays[i]=await runner.delay(i,d["target"]) or -1
                    self.send(dict(event="delay",index=i,delay=self.delays[i]))
            await aio.gather(*(one(i) for i in range(len(d["nodes"]))))
            self.log(f"测速完成，{sum(x>0 for x in self.delays.values())} / {len(self.delays)} 可用")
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
        if url:
            if self.system: raise ValueError("请先退出系统代理模式再更新订阅，避免本机转发回环")
            try: raw=await aio.to_thread(nodes.fetch,url,inherit.subscription_proxy())
            except Exception: raise ValueError("订阅获取失败，请检查网络和 HTTPS 地址") from None
        else: raw=msg["text"]
        try: entries,skip=await aio.to_thread(nodes.parse,raw)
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
            if n in pool: continue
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
        self.log(f"新增 {added} 个，更新 {updated} 个，跳过 {skip} 个无效或重复条目")
        if msg["cmd"]=="import": self.send({"event":"imported"})
        if added or updated: self.next_test=0

    async def action(self,msg):
        op=msg["cmd"]
        if op=="theme":
            self.theme=msg["value"]
            PREF.write_text({"auto":"跟随系统","dark":"深色","light":"浅色"}[self.theme],encoding="utf8")
            return
        if op=="guide":
            webbrowser.open((ROOT/"docs/index.html").as_uri())
            return
        if op=="preview":
            line,action,target=filters.preview(msg["lines"],msg["host"],msg["default"])
            self.send(dict(event="preview",text=f"{target}  →  {action}  ·  "+(f"第 {line} 行" if line else "默认策略")))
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
        d=copy.deepcopy(self.data)
        if op=="start":
            previous=self.mode
            running=bool(self.core)
            try: await self.start(msg["mode"],d)
            except Exception:
                if msg.get("changed") and self.core: await self.stop()
                if running and not self.core and previous=="local" and previous!=msg["mode"]:
                    await self.start(previous,d)
                raise
            return
        if self.testing and op!="rules": raise ValueError("请等待本轮测速结束")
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
            if len(d["nodes"])<2: d["automatic"]=False
            if i<=d["selected"]: d["selected"]=max(0,d["selected"]-1)
            if not d["nodes"] and d["default"]=="PROXY": d["default"]="BLOCK"
            self.delays.clear()
        elif op=="rules":
            filters.parse_rules(msg["lines"])
            d.update(lines=msg["lines"],default=msg["default"])
        elif op=="settings":
            u=urlsplit(msg["target"])
            if u.scheme!="https" or not u.hostname or u.username: raise ValueError("测速目标需为 HTTPS 地址")
            port=int(msg["port"])
            if not 1<=port<=65535: raise ValueError("端口范围为 1–65535")
            if msg["automatic"] and len(d["nodes"])<2: raise ValueError("智能切换至少需要两个节点")
            if msg["target"]!=d["target"] or msg["auto"] and not d["auto"]: self.next_test=0
            if port==self.management_port: raise ValueError("代理端口不能与管理端口相同")
            d.update(target=msg["target"],auto=msg["auto"],automatic=msg["automatic"],port=port)
            changed=int(self.data["port"])!=port
            reload=changed or d["automatic"]!=self.data["automatic"] or bool(self.guard and d["target"]!=self.data["target"])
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
                elif core and self.mode=="follow" and now>=self.next_follow:
                    self.next_follow=now+4
                    try:
                        if inherit.read_system()!=self.snapshot:
                            self.log("检测到 Windows 代理变更，正在刷新")
                            await self.execute(dict(cmd="start",mode="follow",changed=True))
                    except OSError: self.log("暂时无法读取系统代理","error")
                if self.data["auto"] and not self.testing and now>=self.next_test and self.data["nodes"]:
                    self.task(self.speed())
                if now>=self.next_refresh and not self.system and not self.testing:
                    self.next_refresh=now+900
                    for i,s in enumerate(self.data["sources"]):
                        if s["auto"] and time.time()-s["updated"]>=21600:
                            self.task(self.execute(dict(cmd="refresh",i=i)))
                g=self.guard
                if g and now>=g.next_at and (not self.guard_task or self.guard_task.done()):
                    self.guard_task=aio.create_task(self.probe(g))
            if core and self.core is core and not self.busy:
                try:
                    sample=await aio.to_thread(processes.describe,core,self.port,self.names)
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
