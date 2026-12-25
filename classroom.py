import asyncio as aio
import json
import os
from pathlib import Path
import tkinter as tk
from tkinter import ttk, messagebox
from engine import Engine, Policy

CONFIG = Path(os.getenv("LOCALAPPDATA", Path.home())) / "HarborWing" / "settings.json"

class Desk:
    def __init__(self, root):
        self.root = root
        self.server = None
        self.engine = None
        self.done = False
        root.title("HarborWing   /   本地代理工作台")
        root.geometry("780x640")
        root.minsize(660, 560)
        root.protocol("WM_DELETE_WINDOW", self.close)
        bar = tk.Frame(root, bg="#102b42", padx=22, pady=17)
        bar.pack(fill="x")
        tk.Label(bar, text="HarborWing", font=("Segoe UI", 20, "bold"), bg="#102b42", fg="white").pack(side="left")
        self.state = tk.Label(bar, text="●  已停止", bg="#102b42", fg="#69dfc9")
        self.state.pack(side="right")
        body = ttk.Frame(root, padding=18)
        body.pack(fill="both", expand=True)
        self.stats = ttk.Label(body, font=("Microsoft YaHei UI", 12))
        self.stats.pack(anchor="w", pady=(0,14))
        row = ttk.Frame(body)
        row.pack(fill="x")
        self.port = tk.StringVar(value="8765")
        self.default = tk.StringVar(value="DIRECT")
        self.node = tk.StringVar()
        for name, var, width in [("本机端口",self.port,7),("默认策略",self.default,10),("HTTP 上游",self.node,23)]:
            ttk.Label(row,text=name).pack(side="left",padx=4)
            field = (ttk.Combobox(row,values=("DIRECT","PROXY","BLOCK"),state="readonly",textvariable=var,width=width)
                     if var is self.default else ttk.Entry(row,textvariable=var,width=width))
            field.pack(side="left",padx=(0,8))
        actions = ttk.Frame(body)
        actions.pack(fill="x",pady=14)
        self.button = ttk.Button(actions,text="启动代理",command=lambda: aio.create_task(self.toggle()))
        self.button.pack(side="left")
        ttk.Button(actions,text="保存配置",command=self.save).pack(side="left",padx=8)
        ttk.Label(actions,text="修改在下次启动时生效  ·  仅支持 HTTPS 隧道").pack(side="right")
        tabs = ttk.Notebook(body)
        tabs.pack(fill="both",expand=True)
        rules, logs, help_tab = [ttk.Frame(tabs,padding=12) for _ in range(3)]
        for page,title in [(rules,"  分流规则  "),(logs,"  连接日志  "),(help_tab,"  内核原理  ")]:
            tabs.add(page,text=title)
        ttk.Label(rules,text="每行填写动作和域名，按顺序首次匹配。域名包含子域。# 表示注释。").pack(anchor="w")
        self.rules = tk.Text(rules,height=8,font=("Consolas",12),padx=10,pady=10,undo=True)
        self.rules.pack(fill="both",expand=True,pady=10)
        self.rules.insert("1.0","BLOCK ads.example.org\nDIRECT example.org\n# PROXY example.net")
        self.test = ttk.Entry(rules,width=32)
        self.test.insert(0,"cdn.ads.example.org")
        self.test.pack(side="left")
        ttk.Button(rules,text="预览当前规则",command=self.preview).pack(side="left",padx=8)
        self.result = ttk.Label(rules)
        self.result.pack(side="left")
        self.logs = tk.Text(logs,height=8,state="disabled",bg="#102b42",fg="#a9eee4",padx=10,pady=10)
        self.logs.pack(fill="both",expand=True)
        ttk.Label(help_tab,wraplength=570,justify="left",text="""01   应用入口
启动后，在应用的 HTTPS 代理设置里填入 http://127.0.0.1:8765。端口随配置调整。应用先用 CONNECT 指定目标域名和 443 端口。

02   路由选择
DIRECT 由本机解析并连接公网目标。PROXY 把域名交给你配置的 HTTP 上游，例如 127.0.0.1:8080。BLOCK 会拒绝连接。上游失败不会转直连。

03   数据转发
通道建立后，两条异步任务分别搬运上传和下载数据。TLS 握手由应用和网站完成。日志中能看到目标域名，无法从这里查看 HTTPS 正文。

04   使用边界
本程序不提供远端节点。停止会关闭所有隧道。详细流程、测试和服务端设计见项目内的 GUIDE.md。""").pack(anchor="nw")
        if CONFIG.exists():
            try:
                data=json.loads(CONFIG.read_text(encoding="utf8"))
                self.port.set(data["port"])
                self.default.set(data["default"])
                self.node.set(data["server"])
                self.rules.delete("1.0","end")
                self.rules.insert("1.0",data["lines"])
            except (OSError,ValueError,KeyError,TypeError,tk.TclError):
                messagebox.showwarning("配置","配置文件读取失败，请核对设置后启动。")

    def settings(self):
        port=int(self.port.get())
        if not 1 <= port <= 65535:
            raise ValueError("端口应在 1–65535 之间")
        data=dict(default=self.default.get(),server=self.node.get(),lines=self.rules.get("1.0","end-1c"))
        policy=Policy.parse(**data)
        if policy.upstream and policy.upstream[1]==port and policy.upstream[0] in ("localhost","127.0.0.1"):
            raise ValueError("上游不能指向本机监听地址")
        return port,policy,dict(port=port,**data)

    def preview(self):
        try:
            self.result.config(text="→  "+self.settings()[1].route(self.test.get().strip()))
        except ValueError as exc:
            messagebox.showerror("配置错误",str(exc))

    def save(self):
        try:
            data=self.settings()[2]
            CONFIG.parent.mkdir(exist_ok=True,parents=True)
            tmp=CONFIG.with_suffix(".tmp")
            tmp.write_text(json.dumps(data,indent=2),encoding="utf8")
            tmp.replace(CONFIG)
            self.result.config(text="已保存")
        except (ValueError,OSError) as exc:
            messagebox.showerror("保存失败",str(exc))

    def log(self,line):
        self.logs.config(state="normal")
        self.logs.insert("end",line+"\n")
        if int(self.logs.index("end").split(".")[0])>302:
            self.logs.delete("1.0","2.0")
        self.logs.see("end")
        self.logs.config(state="disabled")

    async def toggle(self):
        self.button.config(state="disabled")
        try:
            if self.server:
                self.server.close()
                for task in list(self.tasks):
                    task.cancel()
                await aio.gather(*self.tasks,return_exceptions=True)
                await self.server.wait_closed()
                self.server=None
                self.state.config(text="●  已停止")
                self.button.config(text="启动代理")
            else:
                port,policy,_=self.settings()
                self.engine=Engine(policy,self.log)
                self.tasks=set()
                def accept(reader,writer):
                    task=aio.create_task(self.engine.handle(reader,writer))
                    self.tasks.add(task)
                    task.add_done_callback(self.tasks.discard)
                self.server=await aio.start_server(accept,"127.0.0.1",port,limit=16384)
                self.state.config(text=f"●  127.0.0.1:{port}")
                self.button.config(text="停止代理")
        except (ValueError,OSError) as exc:
            messagebox.showerror("启动失败",str(exc))
        finally:
            self.button.config(state="normal")

    def close(self):
        self.done=True

    async def run(self):
        while not self.done:
            e=self.engine
            self.stats.config(text=f"活跃连接   {e.active if e else 0}       ↑ 上传   {e.up/1024 if e else 0:.2f} KiB       ↓ 下载   {e.down/1024 if e else 0:.2f} KiB")
            self.root.update()
            await aio.sleep(.04)
        if self.server:
            await self.toggle()
        self.root.destroy()

if __name__=="__main__":
    aio.run(Desk(tk.Tk()).run())
