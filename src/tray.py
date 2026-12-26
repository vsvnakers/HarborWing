"""Notification area integration on the Tk message thread."""
import ctypes as c
from ctypes import wintypes as w
from pathlib import Path
from collections import deque

class Data(c.Structure):
    _fields_=[("size",w.DWORD),("window",w.HWND),("uid",w.UINT),("flags",w.UINT),
              ("callback",w.UINT),("icon",w.HICON),("tip",c.c_wchar*128),
              ("state",w.DWORD),("mask",w.DWORD),("info",c.c_wchar*256),("version",w.UINT),
              ("title",c.c_wchar*64),("infoFlags",w.DWORD),("guid",c.c_byte*16),("balloon",w.HICON)]

def api(lib,name,result,*args):
    f=getattr(lib,name)
    f.restype=result
    f.argtypes=args
    return f

class Tray:
    def __init__(self):
        self.events=deque()
        u=c.windll.user32
        ptr=c.c_void_p
        msg=(w.HWND,w.UINT,w.WPARAM,w.LPARAM)
        self.notify=api(c.windll.shell32,"Shell_NotifyIconW",w.BOOL,w.DWORD,c.POINTER(Data))
        self.setproc=api(u,"SetWindowLongPtrW",ptr,w.HWND,c.c_int,ptr)
        self.forward=api(u,"CallWindowProcW",c.c_ssize_t,ptr,*msg)
        self.callback=c.WINFUNCTYPE(c.c_ssize_t,*msg)(self.handle)
        self.taskbar=u.RegisterWindowMessageW("TaskbarCreated")
        create=api(u,"CreateWindowExW",ptr,w.DWORD,w.LPCWSTR,w.LPCWSTR,w.DWORD,*([c.c_int]*4),ptr,ptr,ptr,ptr)
        self.window=create(0,"STATIC","HarborWing.Tray",0,0,0,0,0,None,None,None,None)
        if not self.window: raise c.WinError()
        self.old=self.setproc(self.window,-4,self.callback)
        load=api(u,"LoadImageW",ptr,ptr,w.LPCWSTR,w.UINT,c.c_int,c.c_int,w.UINT)
        self.icon=load(None,str(Path(__file__).resolve().parents[1]/"native/windows/HarborWing.ico"),1,32,32,16)
        self.data=Data(c.sizeof(Data),self.window,1,7,0x8001,self.icon,"HarborWing · 双击打开，右键菜单")
        self.ready=bool(self.old and self.icon and self.notify(0,c.byref(self.data)))

    def handle(self,hwnd,msg,wp,lp):
        if msg==self.taskbar:
            self.ready=bool(self.notify(0,c.byref(self.data)))
            if not self.ready: self.events.append("show")
            return 0
        if msg==0x8001:
            if lp==0x203: self.events.append("show")
            if lp==0x205: self.menu()
            return 0
        return self.forward(self.old,hwnd,msg,wp,lp)

    def menu(self):
        u=c.windll.user32
        menu=api(u,"CreatePopupMenu",w.HMENU)()
        add=api(u,"AppendMenuW",w.BOOL,w.HMENU,w.UINT,c.c_size_t,w.LPCWSTR)
        items=[("打开工作台","show"),("隐藏窗口","hide"),("启动 / 停止","toggle"),("查看流量","traffic"),("退出 HarborWing","exit")]
        try:
            for i,(label,_) in enumerate(items,1): add(menu,0,i,label)
            p=w.POINT()
            u.GetCursorPos(c.byref(p))
            u.SetForegroundWindow(w.HWND(self.window))
            cmd=api(u,"TrackPopupMenu",w.UINT,w.HMENU,w.UINT,c.c_int,c.c_int,c.c_int,w.HWND,c.c_void_p)(menu,0x102,p.x,p.y,0,self.window,None)
            if 1<=cmd<=len(items): self.events.append(items[cmd-1][1])
            u.PostMessageW(w.HWND(self.window),0,0,0)
        finally: u.DestroyMenu(w.HMENU(menu))

    def update(self,text):
        if self.ready:
            self.data.tip=text[:110]
            self.notify(1,c.byref(self.data))

    def close(self):
        if self.ready: self.notify(2,c.byref(self.data))
        if self.old: self.setproc(self.window,-4,self.old)
        c.windll.user32.DestroyWindow(w.HWND(self.window))
        if self.icon: c.windll.user32.DestroyIcon(w.HICON(self.icon))
        self.ready=False
