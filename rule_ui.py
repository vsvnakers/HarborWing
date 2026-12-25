"""Visual editor over the same ordered source lines used by the core."""
import tkinter as tk
from tkinter import ttk
from filters import normalize,parse_rules,preview

def edit(desk):
    original=desk.profile()["lines"]
    lines=original.splitlines()
    window=tk.Toplevel(desk.root)
    window.title("HarborWing    /    规则编辑器")
    window.transient(desk.root)
    window.geometry("790x540")
    window.minsize(680,460)
    window.grab_set()
    body=ttk.Frame(window,padding=18)
    body.pack(fill="both",expand=True)
    action=tk.StringVar(value="BLOCK")
    target=tk.StringVar()
    info=tk.StringVar(value="按顺序匹配。选中行可编辑或移动，双击可停用与启用。")
    controls=ttk.Frame(body)
    controls.pack(fill="x")
    ttk.Combobox(controls,values=["BLOCK","DIRECT","PROXY"],state="readonly",width=10,textvariable=action).pack(side="left")
    ttk.Entry(controls,textvariable=target).pack(side="left",fill="x",expand=True,padx=6)
    ttk.Label(body,textvariable=info,style="Status.TLabel").pack(anchor="w",pady=9)
    table=ttk.Frame(body)
    table.pack(fill="both",expand=True)
    tree=ttk.Treeview(table,columns=("a","b","c","d"),show="headings",selectmode="browse",height=6)
    for k,t,w in zip(tree["columns"],["行号","状态","动作","域名 / IP / 网段"],[52,90,100,360]):
        tree.heading(k,text=t)
        tree.column(k,width=w)
    scroll=ttk.Scrollbar(table,command=tree.yview)
    tree.config(yscrollcommand=scroll.set)
    scroll.pack(side="right",fill="y")
    tree.pack(fill="both",expand=True)
    foot=ttk.Frame(body)
    foot.pack(fill="x",pady=10)
    ttk.Label(body,text="写回草稿后，需保存配置并重启内核。跟随系统模式沿用原代理规则。",style="Hint.TLabel").pack(anchor="w")
    def index():
        return int(tree.selection()[0]) if tree.selection() else None
    def redraw(pos=None):
        tree.delete(*tree.get_children())
        for i,raw in enumerate(lines):
            text=raw.strip()
            paused=text.startswith("# ")
            parts=(text[2:] if paused else text).split(maxsplit=1)
            if len(parts)==2 and parts[0].upper() in ("BLOCK","PROXY","DIRECT"):
                label="停用" if paused else "启用"
                op,val=parts
            else:
                label="注释" if text.startswith("#") or not text else "待修正"
                op,val="—",text
            tree.insert("","end",iid=str(i),values=(i+1,label,op,val))
        if lines and pos is not None:
            item=str(min(pos,len(lines)-1))
            tree.selection_set(item)
            tree.see(item)
    def pick(event=None):
        i=index()
        if i is None: return
        values=tree.item(str(i),"values")
        if values[2]!="—": action.set(values[2].upper())
        target.set(values[3])
    def change(kind):
        i=index()
        try:
            if kind=="提交":
                text="\n".join(lines)
                parse_rules(text)
                desk.rules.delete("1.0","end")
                desk.rules.insert("1.0",text)
                desk.log("规则已写回草稿 · 保存并重启后生效")
                window.destroy()
                return
            if kind=="匹配":
                n,a,_=preview("\n".join(lines),target.get(),desk.default.get())
                info.set(f"第 {n} 行 → {a}" if n else f"默认出口 → {a}")
                if n: redraw(n-1)
                return
            if kind=="添加":
                lines.append(action.get()+" "+normalize(target.get().strip()))
                i=len(lines)-1
            elif i is None: return info.set("请先选择一行")
            elif kind=="更新": lines[i]=action.get()+" "+normalize(target.get().strip())
            elif kind=="删除": lines.pop(i)
            elif kind=="开关":
                if tree.item(str(i),"values")[2]=="—": return info.set("注释或无效行不能直接启用")
                raw=lines[i].strip()
                lines[i]=raw[2:] if raw.startswith("# ") else "# "+raw
            else:
                j=i+(-1 if kind=="上移" else 1)
                if not 0<=j<len(lines): return
                lines[i],lines[j]=lines[j],lines[i]
                i=j
            redraw(i)
            info.set("已修改 · 点击写回草稿以保留操作")
        except ValueError as exc: info.set(str(exc))
    for k in ("添加","更新","匹配"):
        ttk.Button(controls,text=k,width=6,command=lambda v=k:change(v)).pack(side="left",padx=2)
    for k in ("上移","下移","开关","删除"):
        ttk.Button(foot,text=k,width=6,command=lambda v=k:change(v)).pack(side="left",padx=2)
    ttk.Button(foot,text="写回草稿",style="Go.TButton",command=lambda:change("提交")).pack(side="right")
    ttk.Button(foot,text="取消",command=window.destroy).pack(side="right",padx=8)
    tree.bind("<<TreeviewSelect>>",pick)
    tree.bind("<Double-1>",lambda _:change("开关"))
    window.bind("<Escape>",lambda _:window.destroy())
    redraw()
    return window
