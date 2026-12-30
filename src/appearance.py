"""Desktop appearance shared across views."""
import os
from pathlib import Path
import tkinter as tk
from tkinter import ttk
import bridge as b

FONT="Microsoft YaHei UI" if b.WINDOWS else "Noto Sans CJK SC"
PREF=b.HOME/"appearance.txt"
def preference():
    try: mode=PREF.read_text("utf8").strip()
    except OSError: mode=""
    return mode if mode in ("浅色","深色") else "跟随系统"

def dark(mode):
    if mode!="跟随系统": return mode=="深色"
    if b.WINDOWS:
        try:
            with b.winreg.OpenKey(b.winreg.HKEY_CURRENT_USER,r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize") as key:
                return b.winreg.QueryValueEx(key,"AppsUseLightTheme")[0]==0
        except OSError: return False
    return "dark" in os.getenv("GTK_THEME","").lower()

def apply(desk,persist=False):
    mode=desk.appearance.get()
    if persist:
        try: PREF.write_text(mode,encoding="utf8")
        except OSError: desk.log("外观偏好暂时无法保存")
    night=dark(mode)
    if night:
        bg,paper,ink,sub,line,tint,hover,accent,alt=("#0d1726","#142236","#eeeefa","#acc1da","#31465f","#22344d","#304862","#61e4cb","#192a40")
    else:
        bg,paper,ink,sub,line,tint,hover,accent,alt=("#f2f6fa","#ffffff","#112e46","#425e76","#cddbe6","#e2edf6","#cfdfed","#036c63","#f5f9fc")
    root=desk.root
    root.config(bg=bg)
    style=ttk.Style(root)
    style.configure(".",background=bg,foreground=ink,font=(FONT,10),bordercolor=line,lightcolor=line,darkcolor=line,focuscolor=accent)
    style.configure("TButton",background=tint,padding=(9,7),borderwidth=0)
    style.map("TButton",background=[("active",hover)],foreground=[("disabled",sub)])
    style.configure("Go.TButton",background="#08776b",foreground="white",padding=(24,8))
    style.map("Go.TButton",background=[("active","#09665b")])
    for name in ("TEntry","TCombobox"):
        style.configure(name,fieldbackground=paper,foreground=ink,insertcolor=ink,padding=6,arrowcolor=ink,background=tint)
        style.map(name,fieldbackground=[("readonly",paper)],foreground=[("readonly",ink)],background=[("active",hover)])
    style.configure("TCheckbutton",indicatorbackground=paper)
    style.map("TCheckbutton",background=[("active",tint)],indicatorbackground=[("selected",accent)])
    style.configure("TNotebook",borderwidth=0)
    style.configure("TNotebook.Tab",background=tint,padding=(12,10))
    style.map("TNotebook.Tab",background=[("selected",paper),("active",hover)],foreground=[("selected",accent)])
    style.configure("Treeview",background=paper,fieldbackground=paper,foreground=ink,rowheight=36)
    style.configure("Treeview.Heading",background=tint,padding=8,foreground=sub)
    style.map("Treeview.Heading",background=[("active",hover)])
    style.map("Treeview",background=[("selected","#16657a")],foreground=[("selected","white")])
    style.configure("Vertical.TScrollbar",background=tint,troughcolor=paper,arrowcolor=sub)
    style.configure("Status.TLabel",foreground=accent)
    style.configure("Hint.TLabel",foreground=sub)
    desk.monitor.theme(paper,ink,sub,line,accent,night)
    desk.tree.tag_configure("odd",background=alt)
    for w in (desk.rules,desk.paste,desk.logs):
        w.configure(bg=paper,fg=ink,insertbackground=ink,selectbackground="#16657a",selectforeground="white")
    for key,value in (("background",paper),("foreground",ink),("selectBackground","#16657a"),("selectForeground","white")):
        root.option_add("*TCombobox*Listbox."+key,value)
    for combo in (desk.theme_box,desk.proto_box,*desk.combos):
        path=combo.tk.call("ttk::combobox::PopdownWindow",str(combo))
        # Aqua uses a native menu instead of Tk's listbox.
        listbox=str(path)+".f.l"
        if not combo.tk.call("winfo","exists",listbox):
            continue
        combo.tk.call(listbox,"configure","-background",paper,"-foreground",ink,"-selectbackground","#16657a","-selectforeground","white")

def logo(root,head):
    file=Path(__file__).resolve().parents[1]/"docs"/"harbor.png"
    if file.exists():
        image=tk.PhotoImage(file=str(file))
        root.logo=image.subsample(max(1,round(image.width()/44)))
        root.iconphoto(True,root.logo)
        tk.Label(head,image=root.logo,bg=head["bg"],bd=0).pack(side="left")
