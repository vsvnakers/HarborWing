import asyncio
from pathlib import Path
import tempfile
import app
import appearance
import bridge
import rule_ui
import tkinter as tk
from tkinter import ttk

async def check():
    with tempfile.TemporaryDirectory() as folder:
        bridge.STATE=Path(folder)/"profile.bin"
        appearance.PREF=Path(folder)/"appearance.txt"
        bridge.HOME=Path(folder)
        root=app.tk.Tk()
        root.withdraw()
        desk=app.Desk(root)
        try:
            for mode in ["深色","浅色","跟随系统"]:
                desk.appearance.set(mode)
                appearance.apply(desk,True)
                assert appearance.preference()==mode
                print(mode,desk.paste.cget("bg"),desk.paste.cget("fg"))
            desk.merge("http://127.0.0.1:8051#North\nhttp://127.0.0.1:8052#South")
            desk.query.set("8052")
            assert desk.visible==[1]
            desk.tree.selection_set("1")
            desk.choose()
            assert bridge.load()["selected"]==1
            desk.query.set("")
            desk.protocol.set("ss")
            assert not desk.visible
            desk.protocol.set("全部")
            desk.test.delete(0,"end")
            desk.test.insert(0,"https://ads.test/cart")
            desk.insert_rule("BLOCK")
            desk.preview()
            assert "BLOCK" in desk.notice.get()
            desk.port.set(str(bridge.freeport()))
            dialog=rule_ui.edit(desk)
            def walk(w):
                for child in w.winfo_children():
                    yield child
                    yield from walk(child)
            items=list(walk(dialog))
            tree=next(w for w in items if isinstance(w,ttk.Treeview))
            buttons={w.cget("text"):w for w in items if isinstance(w,ttk.Button)}
            tree.selection_set("0")
            buttons["开关"].invoke()
            assert tree.item("0","values")[1]=="停用"
            buttons["下移"].invoke()
            buttons["写回草稿"].invoke()
            assert desk.profile()["lines"].splitlines()[1]=="# BLOCK ads.test"
            desk.monitor.update(dict(uploadTotal=5,downloadTotal=3,connections=[]))
            await asyncio.sleep(.05)
            desk.monitor.update(dict(uploadTotal=10,downloadTotal=33,connections=[{"metadata":{"process":"example.exe","host":"example.org"}}]))
            desk.monitor.refresh()
            assert len(desk.monitor.table.get_children())==1
            assert desk.monitor.history.points[-1][2]>0
            if bridge.WINDOWS:
                import tray,ctypes
                tr=tray.Tray()
                try:
                    ctypes.windll.user32.SendMessageW(ctypes.c_void_p(tr.window),0x8001,1,0x203)
                    assert tr.events.popleft()=="show"
                    print("Tray callback passed, registration:",tr.ready)
                finally: tr.close()
            await desk.toggle()
            assert desk.core
            print(desk.status.get())
        finally:
            await desk.stop()
            root.destroy()

if __name__=="__main__":
    asyncio.run(check())
