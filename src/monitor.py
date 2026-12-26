"""Live traffic and process summaries. Counters belong to the running core."""
from collections import deque
from pathlib import PureWindowsPath
import time
import tkinter as tk
from tkinter import ttk
import appearance

def units(n):
    for unit in ["B","KiB","MiB","GiB","TiB"]:
        if n<1024 or unit=="TiB": return f"{n:.1f} {unit}" if unit!="B" else f"{int(n)} B"
        n/=1024

def rows(conns,group=False,query="",names=None):
    result=[]
    groups={}
    for conn in conns:
        m=conn.get("metadata") or {}
        proc=m.get("process") or PureWindowsPath(m.get("processPath") or "").name or "未识别"
        dest=m.get("host") or m.get("destinationIP") or "—"
        port=m.get("destinationPort") or ""
        server=f"{dest}:{port}" if port else dest
        protocol=str(m.get("network","")).upper()
        chain=" → ".join((names or {}).get(n,n) for n in reversed(conn.get("chains") or [])) or "—"
        rule=conn.get("rule") or "—"
        up,down=conn.get("upload",0),conn.get("download",0)
        if query.casefold() not in " ".join((proc,server,protocol,chain,rule)).casefold(): continue
        if group:
            g=groups.setdefault(proc,[0,0,0,set(),set()])
            g[0]+=1
            g[1]+=up
            g[2]+=down
            g[3].add(dest)
            g[4].add(protocol)
        else: result.append((proc,server,protocol,chain,rule,up,down))
    for proc,(count,up,down,dests,nets) in groups.items():
        result.append((proc,f"{len(dests)} 个目标"," / ".join(sorted(nets)),f"{count} 条连接","—",up,down))
    return sorted(result,key=lambda r:r[-1]+r[-2],reverse=True)

class History:
    def __init__(self):
        self.points=deque(maxlen=90)
        self.prev=None

    def add(self,now,up,down):
        a=b=0
        if self.prev:
            t,u,d=self.prev
            if now>t:
                a=max(0,up-u)/(now-t)
                b=max(0,down-d)/(now-t)
        self.prev=(now,up,down)
        self.points.append((now,a,b))
        while self.points[0][0]<now-60: self.points.popleft()
        return a,b

class Monitor:
    def __init__(self,page):
        self.page=page
        self.names={}
        self.history=History()
        self.conns=[]
        self.query=tk.StringVar()
        self.group=tk.BooleanVar()
        self.info=tk.StringVar()
        self.labels=[]
        cards=ttk.Frame(page)
        cards.pack(fill="x")
        for n,title in enumerate(("↑   上传速率","↓   下载速率","活跃连接","已识别进程名")):
            cards.columnconfigure(n,weight=1,uniform="card")
            frame=tk.Frame(cards,padx=13,pady=7)
            frame.grid(row=0,column=n,sticky="ew",padx=3)
            lbl=tk.Label(frame,text=title,anchor="w",font=(appearance.FONT,9))
            lbl.pack(fill="x")
            val=tk.Label(frame,text="—",anchor="w",font=(appearance.FONT,14,"bold"))
            val.pack(fill="x")
            self.labels.append((frame,lbl,val))
        self.plot=tk.Canvas(page,height=146,highlightthickness=0)
        self.plot.pack(fill="x",pady=8)
        self.plot.bind("<Configure>",lambda _:self.paint())
        tools=ttk.Frame(page)
        tools.pack(fill="x",pady=(0,7))
        ttk.Checkbutton(tools,text="按进程汇总",variable=self.group,command=self.refresh).pack(side="left")
        ttk.Label(tools,text="搜索",style="Hint.TLabel").pack(side="left",padx=7)
        ttk.Entry(tools,textvariable=self.query,width=22).pack(side="left")
        ttk.Label(tools,textvariable=self.info,style="Hint.TLabel").pack(side="right")
        self.query.trace_add("write",lambda *_:self.refresh())
        ttk.Label(page,text="仅统计经过本实例的活跃连接。进程名由内核提供，权限不足时显示未识别。",style="Hint.TLabel").pack(side="bottom",anchor="w")
        self.table=ttk.Treeview(page,columns=list("abcdefg"),show="headings",height=4)
        for k,title,width in zip("abcdefg",("进程","目标","协议","出口","规则","上传","下载"),(155,205,78,115,112,96,96)):
            self.table.heading(k,text=title,anchor="w")
            self.table.column(k,width=width,minwidth=54)
        scroll=ttk.Scrollbar(page,command=self.table.yview)
        self.table.configure(yscrollcommand=scroll.set)
        scroll.pack(side="right",fill="y")
        self.table.pack(fill="both",expand=True)

    def theme(self,paper,ink,sub,line,accent,night):
        self.colors=(paper,ink,sub,line,accent,"#92acff" if night else "#405cc4")
        for i,(frame,lbl,val) in enumerate(self.labels):
            frame.config(bg=paper)
            lbl.config(bg=paper,fg=sub)
            val.config(bg=paper,fg=self.colors[4+i] if i<2 else ink)
        self.plot.config(bg=paper)
        self.paint()

    def paint(self):
        if not hasattr(self,"colors"): return
        _,ink,sub,line,up,down=self.colors
        cv=self.plot
        cv.delete("all")
        w,h=cv.winfo_width()-18,cv.winfo_height()-24
        if w<140: return
        samples=self.history.points
        peak=max([1024]+[max(a,b) for _,a,b in samples])
        for part in (0,.5,1):
            y=h-(h-17)*part
            cv.create_line(95,y,w,y,fill=line,dash=(3,4))
            cv.create_text(8,y,text=units(peak*part)+"/s",anchor="w",fill=sub)
        for s in (60,45,30,15,0):
            cv.create_text(w-(w-104)*s/60,h+12,text=f"-{s}s" if s else "现在",fill=sub)
        if len(samples)<2:
            cv.create_text(w/2,h/2,text="等待内核流量采样",fill=sub)
            return
        for i,color in ((1,down),(0,up)):
            points=[(w-(w-104)*(samples[-1][0]-s[0])/60,h-(h-17)*s[i+1]/peak) for s in samples]
            cv.create_line(*points,fill=color,width=2)
            x,y=points[-1]
            cv.create_oval(x-3,y-3,x+3,y+3,fill=color,outline="")

    def refresh(self):
        view=rows(self.conns,self.group.get(),self.query.get().strip(),self.names)
        self.info.set(f"按收发总量排序   ·   显示 {min(500,len(view))} / {len(view)}")
        old=self.table.yview()
        self.table.delete(*self.table.get_children())
        for row in view[:500]:
            self.table.insert("","end",values=(*row[:-2],units(row[-2]),units(row[-1])))
        if old: self.table.yview_moveto(old[0])

    def update(self,data):
        self.conns=data.get("connections") or []
        rates=self.history.add(time.monotonic(),data["uploadTotal"],data["downloadTotal"])
        count=sum(r[0]!="未识别" for r in rows(self.conns,True))
        for (_,_,v),value in zip(self.labels,[units(x)+"/s" for x in rates]+[len(self.conns),count]):
            v.config(text=value)
        if self.page.winfo_ismapped(): self.refresh()
        self.paint()
        return rates

    def clear(self):
        self.history=History()
        self.conns=[]
        for _,_,v in self.labels: v.config(text="—")
        self.refresh()
        self.paint()
