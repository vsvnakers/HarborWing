"""HarborWing desktop."""
import asyncio as aio
import os
import time
import tkinter as tk
from tkinter import ttk, filedialog, messagebox, simpledialog
import bridge as b
import cores
import inherit
from nodes import parse,fetch,LIMIT
import filters, appearance
import monitor, health, rule_ui

BLUE="#173455"
MINT="#64e2ca"
BG="#eff4fa"
TARGET="https://www.gstatic.com/generate_204"

class Desk:
    def __init__(self,root):
        self.root=root
        root.title("HarborWing    /    网络工作台")
        root.geometry("1080x770")
        root.minsize(910,650)
        root.configure(bg=BG)
        root.protocol("WM_DELETE_WINDOW",self.close)
        self.done=self.busy=self.testing=self.system=False
        self.tray=None
        self.guard=None
        self.guard_task=None
        self.polling=False
        self.core=None
        self.following=False
        self.jobs=set()
        self.delays={}
        self.next_test=0
        self.last_poll=0
        data=b.load()
        self.engine=tk.StringVar(value=cores.preferred_engine(data.get("engine")))
        self.nodes=data.get("nodes",[])
        if not self.nodes and data.get("server"): self.nodes=parse(data["server"])[0]
        self.selected=data.get("selected",0)
        self.ports=inherit.PortHistory()
        self.port_mode=tk.StringVar(value=inherit.PORT_MODES.get(data.get("portMode"),"自动避让"))
        self.port=tk.StringVar(value=data.get("port",7890))
        self.mode=tk.StringVar(value="跟随系统")
        self.default=tk.StringVar(value=data.get("default","DIRECT"))
        self.auto=tk.BooleanVar(value=data.get("auto",False))
        self.automatic=tk.BooleanVar(value=data.get("automatic",False))
        self.health_text=tk.StringVar(value="仅独立节点模式 · 每 30 秒检查，连续两次失败后切换")
        self.target=tk.StringVar(value=data.get("target",TARGET))
        self.notice=tk.StringVar(value="选择节点并启动。未启动时不会修改系统代理。")
        self.status=tk.StringVar(value="●   未启动")
        self.stats=tk.StringVar(value="连接  0       ↑  0 KiB       ↓  0 KiB")
        style=ttk.Style()
        style.theme_use("clam")
        root.option_add("*Font","{"+appearance.FONT+"} 10")
        head=tk.Frame(root,bg=BLUE,padx=24,pady=18)
        head.pack(fill="x")
        appearance.logo(root,head)
        self.appearance=tk.StringVar(value=appearance.preference())
        self.theme_box=ttk.Combobox(head,values=["跟随系统","浅色","深色"],textvariable=self.appearance,state="readonly",width=9)
        self.theme_box.pack(side="right",padx=5)
        self.theme_box.bind("<<ComboboxSelected>>",lambda e:appearance.apply(self,True))
        self.engine_box=ttk.Combobox(head,values=list(cores.LABELS),textvariable=self.engine,state="readonly",width=9)
        self.engine_box.pack(side="right",padx=5)
        self.engine_box.bind("<<ComboboxSelected>>",lambda e:self.save())
        self.combos=[]
        for label,var,color,size in [("HarborWing",None,"white",20),("",self.status,MINT,11),("",self.stats,"white",11)]:
            tk.Label(head,text=label,textvariable=var,bg=BLUE,fg=color,font=("Segoe UI" if label else appearance.FONT,size,"bold")).pack(side="right" if var is self.stats else "left",padx=9)
        body=ttk.Frame(root,padding=(22,16))
        body.pack(fill="both",expand=True)
        row=self.row(body)
        for title,var,values,w in [("入口",self.mode,(["跟随系统","本地代理","系统代理","TUN"] if b.WINDOWS else ["跟随系统","本地代理"]),11),("默认出口",self.default,["DIRECT","PROXY","BLOCK"],10),("端口",self.port,[],6),("策略",self.port_mode,list(inherit.PORT_MODES.values()),11)]:
            ttk.Label(row,text=title).pack(side="left",padx=6)
            widget=ttk.Combobox(row,textvariable=var,values=values,width=w,state="readonly") if values else ttk.Entry(row,textvariable=var,width=w)
            if values: self.combos.append(widget)
            widget.pack(side="left",padx=(0,12))
        self.go=ttk.Button(row,text="启动",style="Go.TButton",command=lambda:self.spawn(self.toggle()))
        self.go.pack(side="right")
        ttk.Button(row,text="保存配置",command=self.save).pack(side="right",padx=10)
        ttk.Label(body,textvariable=self.notice,style="Status.TLabel").pack(anchor="w",pady=10)
        tabs=ttk.Notebook(body)
        tabs.pack(fill="both",expand=True)
        pool,imp,rules,log=[ttk.Frame(tabs,padding=14) for _ in range(4)]
        for frame,title in zip((pool,imp,rules,log),("节点池","订阅导入","分流规则","运行日志")):
            tabs.add(frame,text=title)
        self.tabs=tabs
        traffic=ttk.Frame(tabs,padding=12)
        tabs.insert(1,traffic,text="流量与进程")
        self.monitor=monitor.Monitor(traffic)
        traffic.bind("<Map>",lambda event:self.monitor.refresh())
        self.tray_button=ttk.Button(self.go.master,text="收起到托盘",command=self.hide)
        if b.WINDOWS:
            self.tray_button.pack(side="right")
            self.tray_button.config(state="disabled")
        search=self.row(pool)
        self.query=tk.StringVar()
        self.protocol=tk.StringVar(value="全部")
        self.count=tk.StringVar()
        ttk.Label(search,text="查找节点",style="Hint.TLabel").pack(side="left",padx=5)
        self.search=ttk.Entry(search,textvariable=self.query,width=32)
        self.search.pack(side="left",fill="x",expand=True,padx=6)
        root.bind("<Control-f>",lambda e:(self.tabs.select(0),self.search.focus_set()))
        self.proto_box=ttk.Combobox(search,textvariable=self.protocol,state="readonly",width=11,
            values=["全部","http","socks5","ss","trojan","vmess","vless","hysteria2"])
        self.proto_box.pack(side="left",padx=5)
        ttk.Button(search,text="清空",command=lambda:(self.query.set(""),self.protocol.set("全部"))).pack(side="left")
        ttk.Label(search,textvariable=self.count,style="Hint.TLabel").pack(side="right",padx=10)
        ttk.Label(pool,text="按名称、主机、端口或协议搜索   ·   Ctrl+F   ·   仅筛选列表，拦截地址请到分流规则",style="Hint.TLabel").pack(anchor="w",pady=7)
        tools=self.row(pool)
        for name,fn in [("＋ 添加",self.add),("设为出口",self.choose),("重命名",self.rename),("移除",self.remove),("测速当前列表",lambda:self.spawn(self.speed(list(self.visible)))),("选择最快",self.fastest)]:
            ttk.Button(tools,text=name,command=fn).pack(side="left",padx=3)
        ttk.Checkbutton(tools,text="每 5 分钟",variable=self.auto,command=self.schedule).pack(side="right")
        bottom=self.row(pool,"bottom")
        ttk.Label(bottom,text="测速地址").pack(side="left")
        ttk.Entry(bottom,textvariable=self.target).pack(side="left",fill="x",expand=True,padx=8)
        ttk.Label(bottom,text="经节点发起 HTTPS 请求 · 单位 ms").pack(side="right")
        healthbar=self.row(pool,"bottom")
        ttk.Checkbutton(healthbar,text="智能故障切换",variable=self.automatic,command=self.guard_setting).pack(side="left",pady=6)
        ttk.Label(healthbar,textvariable=self.health_text,style="Hint.TLabel").pack(side="left",padx=10)
        table=ttk.Frame(pool)
        table.pack(fill="both",expand=True,pady=12)
        self.tree=ttk.Treeview(table,columns=("sel","name","kind","host","delay"),show="headings",selectmode="browse")
        scroll=ttk.Scrollbar(table,command=self.tree.yview)
        scroll.pack(side="right",fill="y")
        self.tree.configure(yscrollcommand=scroll.set)
        for k,name,w in zip(self.tree["columns"],["出口","节点名称","协议","服务器","延迟"],[65,220,100,245,105]):
            self.tree.heading(k,text=name)
            self.tree.column(k,width=w,anchor="w")
        self.tree.pack(fill="both",expand=True)
        self.tree.bind("<Double-1>",lambda e:self.choose())
        self.tree.tag_configure("odd",background="#f4f8fc")
        ttk.Label(imp,text="HTTPS 订阅地址   /   沿用系统手动代理，链接不保存。请只导入可信来源。").pack(anchor="w")
        line=self.row(imp)
        self.url=ttk.Entry(line,show="•")
        self.url.pack(side="left",fill="x",expand=True,pady=10)
        ttk.Button(line,text="下载并合并",command=lambda:self.spawn(self.download())).pack(side="right",padx=8)
        ttk.Label(imp,text="或粘贴 YAML、JSON、Base64、节点链接（每行一个）").pack(anchor="w")
        self.paste=tk.Text(imp,height=6,relief="flat",padx=12,pady=10)
        self.paste.pack(fill="both",expand=True,pady=10)
        row=self.row(imp)
        ttk.Button(row,text="合并文本",command=lambda:self.merge(self.paste.get("1.0","end"))).pack(side="left")
        ttk.Button(row,text="打开订阅文件",command=self.file).pack(side="left",padx=10)
        ttk.Label(row,text="HTTP(S) · SOCKS5 · SS · VMess · VLESS · Trojan · Hysteria2").pack(side="right")
        ttk.Label(rules,text="首条命中生效  ·  example.org 包含子域，=example.org 仅匹配自身，也支持 IP 与 CIDR。").pack(anchor="w")
        ttk.Label(rules,text="跟随系统时沿用原代理策略。要启用下面的规则，请选择本地代理、系统代理或 TUN 并重新启动。",style="Hint.TLabel").pack(anchor="w",pady=(3,8))
        ttk.Button(rules,text="打开可视化编辑器   ↗",command=lambda:rule_ui.edit(self)).pack(anchor="w",pady=(0,6))
        self.rules=tk.Text(rules,font=("Consolas",12),height=7,undo=True,padx=12,pady=10,relief="flat")
        self.rules.pack(fill="both",expand=True,pady=10)
        self.rules.insert("1.0",data.get("lines","BLOCK ads.example.org\n# DIRECT example.org\n# PROXY example.net"))
        row=self.row(rules)
        self.test=ttk.Entry(row,width=38)
        self.test.insert(0,"cdn.ads.example.org")
        self.test.pack(side="left")
        ttk.Button(row,text="预览匹配",command=self.preview).pack(side="left",padx=10)
        for action,caption in (("BLOCK","拦截"),("DIRECT","直连"),("PROXY","代理")):
            ttk.Button(row,text=caption,command=lambda a=action:self.insert_rule(a)).pack(side="left",padx=3)
        ttk.Label(rules,text="输入域名、网址或网段，点击动作可插入首行。网址仅取主机名。保存配置后重启生效。",style="Hint.TLabel").pack(anchor="w",pady=6)
        self.logs=tk.Text(log,height=8,bg=BLUE,fg=MINT,state="disabled",padx=14,pady=10)
        self.logs.pack(fill="both",expand=True)
        self.query.trace_add("write",lambda *_:self.draw())
        self.protocol.trace_add("write",lambda *_:self.draw())
        appearance.apply(self)
        self.draw()

    def row(self,parent,side="top"):
        row=ttk.Frame(parent)
        row.pack(side=side,fill="x")
        return row

    def log(self,msg):
        self.notice.set(msg)
        self.logs.configure(state="normal")
        self.logs.insert("end",time.strftime("%H:%M:%S   ")+msg+"\n")
        if int(self.logs.index("end").split(".")[0])>300: self.logs.delete("1.0","2.0")
        self.logs.see("end")
        self.logs.configure(state="disabled")

    def spawn(self,coro):
        async def run():
            try: await coro
            except Exception as e: self.log(str(e) if type(e) is RuntimeError else "操作失败 · "+type(e).__name__)
        job=aio.create_task(run())
        self.jobs.add(job)
        job.add_done_callback(self.jobs.discard)

    def draw(self):
        self.tree.delete(*self.tree.get_children())
        self.visible=filters.matching(self.nodes,self.query.get(),self.protocol.get())
        self.count.set(f"显示 {len(self.visible)} / {len(self.nodes)}")
        for order,i in enumerate(self.visible):
            n=self.nodes[i]
            self.tree.insert("","end",iid=str(i),values=("使用中" if self.guard and i==self.guard.active else "首选" if i==self.selected else "",n["name"],n["type"],f'{n["server"]}:{n["port"]}',self.delays.get(i,"—")),tags=("odd" if order%2 else "even",))
        if self.selected in self.visible:
            self.tree.selection_set(str(self.selected))
            self.tree.see(str(self.selected))

    def editable(self):
        if (self.core and not self.following) or self.busy:
            self.log("请先停止当前代理内核，再修改节点池。")
            return False
        return True

    def merge(self,text):
        if not self.editable(): return
        try: rows,skip=parse(text)
        except Exception:
            self.log("解析失败，请检查格式、节点协议、证书校验选项和 1 MiB 大小限制。")
            return
        new=[n for n in rows if n not in self.nodes]
        if len(self.nodes)+len(new)>500: return self.log("节点池最多 500 个")
        if not self.nodes: self.default.set("PROXY")
        self.nodes.extend(new)
        self.paste.delete("1.0","end")
        self.url.delete(0,"end")
        self.tabs.select(0)
        self.query.set("")
        self.protocol.set("全部")
        self.draw()
        if self.save(): self.log(f"新增 {len(new)} 个节点，跳过 {skip+len(rows)-len(new)} 个重复或不支持的条目。")

    def add(self):
        if self.editable():
            text=simpledialog.askstring("添加节点","输入 主机:端口（HTTP）或单条节点链接")
            if text: self.merge(text)

    def file(self):
        path=filedialog.askopenfilename()
        if path:
            try:
                with open(path,"rb") as f: self.merge(f.read(LIMIT+1).decode("utf-8-sig"))
            except (OSError,UnicodeError): self.log("请使用 UTF-8 文本文件")

    async def download(self):
        if not self.editable(): return
        self.log("正在读取系统设置并下载订阅…")
        try: text=await aio.to_thread(fetch,self.url.get().strip(),inherit.subscription_proxy())
        except RuntimeError as exc: return self.log(str(exc))
        except Exception: return self.log("订阅下载失败，请核对 HTTPS 地址、证书和网络")
        self.merge(text)

    def pick(self):
        ids=self.tree.selection()
        if not ids: self.log("请先选择节点")
        return int(ids[0]) if ids else None

    def choose(self):
        i=self.pick()
        if i is not None and self.editable():
            self.selected=i
            if self.mode.get()=="跟随系统": self.mode.set("本地代理")
            self.default.set("PROXY")
            self.draw()
            self.save()
            if self.following and self.mode.get()=="本地代理":
                self.spawn(self.switch_local())

    async def switch_local(self):
        if self.busy or not self.following: return
        await self.toggle()
        if not self.core and not self.done: await self.toggle()

    def rename(self):
        i=self.pick()
        if i is not None and self.editable():
            name=simpledialog.askstring("重命名","节点名称",initialvalue=self.nodes[i]["name"])
            if name and name.strip():
                self.nodes[i]["name"]=name.strip()[:90]
                self.draw()
                self.save()

    def remove(self):
        i=self.pick()
        if i is not None and self.editable() and messagebox.askyesno("移除","从节点池移除此节点？"):
            self.nodes.pop(i)
            if i<=self.selected: self.selected=max(0,self.selected-1)
            if not self.nodes and self.default.get()=="PROXY": self.default.set("BLOCK")
            self.delays.clear()
            self.draw()
            self.save()

    def schedule(self):
        self.next_test=0
        self.save()

    def fastest(self):
        valid=[i for i,d in self.delays.items() if isinstance(d,int) and i in self.visible]
        if not valid: return self.log("暂无有效结果，请先测速")
        self.tree.selection_set(str(min(valid,key=self.delays.get)))
        self.choose()

    def profile(self):
        return dict(engine=self.engine.get(),automatic=self.automatic.get(),nodes=self.nodes,selected=self.selected,lines=self.rules.get("1.0","end-1c"),port=self.port.get(),portMode=next(k for k,v in inherit.PORT_MODES.items() if v==self.port_mode.get()),default=self.default.get(),target=self.target.get(),auto=self.auto.get())

    def save(self):
        try: b.save({**b.load(), **self.profile()})
        except Exception:
            self.log("配置未保存，请检查用户目录权限及可用空间")
            return False
        self.log(("配置已加密保存 · " if b.WINDOWS else "配置已保存到用户私有文件 · ")+("下次启动生效" if self.core else "启动后生效"))
        return True

    def insert_rule(self,action):
        try: target=filters.normalize(self.test.get().strip())
        except ValueError as exc: return self.log(str(exc))
        self.rules.insert("1.0",f"{action} {target}\n")
        self.log(f"已插入首行   {action}  {target}   ·   待保存、重启")

    def preview(self):
        try:
            line,action,pattern=filters.preview(self.profile()["lines"],self.test.get(),self.default.get())
            self.log(f"草稿预览   {pattern}   →   {action}   ·   "+(f"第 {line} 行" if line else "默认出口"))
        except ValueError as exc: self.log(str(exc))

    async def speed(self,indices=None):
        if self.testing: return
        self.next_test=time.monotonic()+300
        if not self.nodes: return self.log("请先添加节点")
        target=self.target.get().strip()
        if not target.startswith("https://"): return self.log("请输入 HTTPS 测速地址")
        snapshot=[dict(n) for n in self.nodes]
        if indices is None:
            area=b.load().get("speedRegion")
            indices=[i for i,n in enumerate(snapshot) if not area or (filters.node_region(n["name"]) or ("",))[0]==area]
        if not indices: return self.log("当前没有匹配的节点")
        completed=set()
        self.testing=True
        self.draw()
        core=cores.create(self.engine.get())
        self.log("正在启动独立测速内核…")
        try:
            await core.start(b.config([snapshot[i] for i in indices],0,0,"DIRECT",""))
            sem=aio.Semaphore(5)
            async def one(slot,i):
                async with sem:
                    d=await core.delay(slot,target)
                    if self.nodes!=snapshot: return
                    completed.add(i)
                    self.delays[i]=d if isinstance(d,int) and d>0 else "失败"
                    if self.tree.exists(str(i)): self.tree.set(str(i),"delay",self.delays[i])
                    self.notice.set(f"测速进度   {len(completed)} / {len(indices)}")
            async with aio.TaskGroup() as group:
                for slot,i in enumerate(indices): group.create_task(one(slot,i))
            self.log(f"测速结束 · {sum(isinstance(self.delays.get(i),int) for i in completed)} / {len(indices)} 成功，单位 ms")
        finally:
            self.testing=False
            await core.stop()

    def guard_setting(self):
        self.save()
        self.health_text.set("启用后会经节点请求测速地址 · 重启独立代理生效" if self.automatic.get() else "重启独立代理后关闭")

    async def probe(self):
        guard=self.guard
        previous=guard.active
        try:
            msg=await guard.check(time.monotonic())
            if guard is not self.guard or not msg: return
            name=self.nodes[guard.active]["name"]
            self.health_text.set(f"运行出口  {name[:20]}  ·  {msg}")
            if guard.active!=previous:
                self.log(f"从 {self.nodes[previous]['name']} 切换到 {name} · 下次启动仍优先使用原节点")
                self.draw()
            elif guard.failed: self.log(msg)
        except (OSError,RuntimeError,ValueError):
            self.log("未能确认切换结果，请检查内核状态")

    async def stop(self):
        self.guard=None
        if self.guard_task:
            self.guard_task.cancel()
            await aio.gather(self.guard_task,return_exceptions=True)
            self.guard_task=None
        self.monitor.clear()
        if self.tray: self.tray.update("HarborWing · 已停止")
        self.health_text.set("每 30 秒检查，连续两次失败后切换 · 不回退直连")
        self.draw()
        try:
            if self.system: b.restore()
        finally:
            self.system=False
            self.following=False
            if self.core:
                core,self.core=self.core,None
                await core.stop()
            self.status.set("●   未启动")
            self.engine_box.config(state="readonly")
            self.go.config(text="启动")
            self.stats.set("连接  0       ↑  0 KiB       ↓  0 KiB")

    async def toggle(self):
        if self.busy: return
        self.busy=True
        self.engine_box.config(state="disabled")
        self.go.config(state="disabled")
        try:
            if self.core:
                await self.stop()
                return self.log("内核已停止")
            mode=self.mode.get()
            try:
                port=int(self.port.get())
                if not 1<=port<=65535: raise ValueError("端口应在 1–65535 之间")
                snap=inherit.read_system()
                original=inherit.system_port(snap)
                upstream=inherit.parse_servers(snap[0]).values() if mode=="跟随系统" else self.nodes
                blocked=inherit.local_ports(upstream) | inherit.local_ports(inherit.parse_servers(snap[0]).values())
                _,port=self.ports.choose(self.profile()["portMode"],port,blocked)
                if mode=="跟随系统":
                    cfg,summary=inherit.follow(port,snap,planned=True)
                else:
                    cfg=b.config(self.nodes,self.selected,port,self.default.get(),self.profile()["lines"],mode=="TUN",
                                 strict_exits=self.engine.get()=="rust",
                                 dynamic_group=health.GROUP if self.automatic.get() else None)
                    summary=self.default.get()
                    if self.automatic.get():
                        health.enable(cfg,self.selected,self.target.get().strip(),explicit_group=True)
                        if not any("HarborWing" in rule for rule in cfg["rules"]):
                            raise ValueError("智能切换需要默认 PROXY 或至少一条代理规则")
            except ValueError as e: return self.log(str(e))
            if mode in ("系统代理","TUN") and not messagebox.askokcancel(mode,"将修改当前用户的系统代理。" if mode=="系统代理" else "将创建虚拟网卡并更改路由和 DNS，可能中断网络。请先关闭其他 TUN。"): return
            if mode=="系统代理" and b.BACKUP.exists(): return self.log("请重新打开工作台恢复上次代理设置")
            self.following=mode=="跟随系统"
            self.core=cores.create(self.engine.get())
            self.log("正在检查内核与监听端口…")
            self.monitor.names={} if self.following else {f"N{i}":node["name"] for i,node in enumerate(self.nodes)}
            await self.core.start(cfg)
            self.ports.remember(original,port)
            if cfg.get("proxy-groups"):
                self.guard=health.Guard(self.core,self.selected,len(self.nodes),self.target.get().strip())
                self.draw()
            if mode=="系统代理":
                self.system=True
                try: b.system_on(port)
                except b.ProxyOccupied:
                    self.system=False
                    mode="本地代理"
                    self.log("已保留现有系统代理或 PAC，仅提供本地端口")
            self.status.set(f"●   {mode}   ：{port}   /   {summary}")
            self.go.config(text="停止")
            self.log(f"已沿用{summary} · 127.0.0.1:{port} · 不改系统设置，双击节点可切换到本地代理" if self.following else "运行中 · 设置修改需停止后重新启动")
        except BaseException:
            await self.stop()
            raise
        finally:
            self.busy=False
            if not self.core: self.engine_box.config(state="readonly")
            self.go.config(state="normal")

    async def poll(self):
        if self.polling: return
        self.polling=True
        try: await self.poll_once()
        finally: self.polling=False

    async def poll_once(self):
        core=self.core
        if core.proc.returncode is not None:
            await self.stop()
            return self.log("内核意外退出，请检查端口和配置")
        try: d=await aio.to_thread(core.call,"connections")
        except OSError: return
        if self.core is core:
            rates=self.monitor.update(d)
            stats=f"连接 {len(self.monitor.conns)}    ↑ {monitor.units(d['uploadTotal'])}    ↓ {monitor.units(d['downloadTotal'])}"
            self.stats.set(stats)
            if self.tray:
                self.tray.update(f"HarborWing  ↑ {monitor.units(rates[0])}/s  ↓ {monitor.units(rates[1])}/s")

    def hide(self):
        if self.tray and self.tray.ready: self.root.withdraw()
        else: self.root.iconify()

    def tray_action(self,event):
        if event in ("show","traffic"):
            self.root.deiconify()
            self.root.lift()
            if event=="traffic": self.tabs.select(1)
        elif event=="toggle" and not self.busy:
            self.tray_action("show")
            self.spawn(self.toggle())
        elif event=="hide": self.hide()
        elif event=="exit": self.close()

    def close(self): self.done=True

    async def run(self):
        try:
            if b.WINDOWS:
                try:
                    import tray
                    self.tray=tray.Tray()
                    if self.tray.ready: self.tray_button.config(state="normal")
                    else:
                        self.tray_button.configure(text="最小化",state="normal")
                        self.log("系统托盘暂不可用，仍可最小化到任务栏")
                except (OSError,AttributeError):
                    self.tray_button.configure(text="最小化",state="normal")
                    self.log("系统托盘不可用")
            if b.BACKUP.exists() and messagebox.askyesno("恢复","发现上次系统代理备份，是否恢复？"):
                try: b.restore()
                except Exception: self.log("恢复失败，请检查系统代理和用户配置目录")
            if not b.BACKUP.exists():
                self.spawn(self.toggle())
            while not self.done:
                self.root.update()
                if self.tray:
                    while self.tray.events: self.tray_action(self.tray.events.popleft())
                now=time.monotonic()
                if self.guard and not self.busy and now>=self.guard.next_at and (not self.guard_task or self.guard_task.done()):
                    self.guard_task=aio.create_task(self.probe())
                if self.auto.get() and self.nodes and not self.testing and now>=self.next_test: self.spawn(self.speed())
                if self.core and not self.busy and now-self.last_poll>=1 and not self.polling:
                    self.last_poll=now
                    self.spawn(self.poll())
                await aio.sleep(.04)
        finally:
            if self.tray: self.tray.close()
            for job in list(self.jobs): job.cancel()
            await aio.gather(*self.jobs,return_exceptions=True)
            await self.stop()
            self.root.destroy()

def main():
    root=tk.Tk()
    if not b.WINDOWS:
        return aio.run(Desk(root).run())
    mutex=b.ct.windll.kernel32.CreateMutexW(None,False,"Local\\HarborWingDesktop")
    if b.ct.windll.kernel32.GetLastError()==183:
        messagebox.showinfo("HarborWing","已有工作台正在运行")
    else:
        try: aio.run(Desk(root).run())
        except Exception:
            messagebox.showerror("HarborWing","工作台异常，请检查用户配置和系统代理是否已恢复。")
            raise

if __name__=="__main__": main()
