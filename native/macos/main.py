"""HarborWing's native macOS entry point. AppKit owns the main thread."""
import asyncio
import copy
import fcntl
import json
import os
from pathlib import Path
import sys
import tempfile
import threading

import AppKit as ui
from Foundation import NSURL, NSObject
import objc
from PyObjCTools import AppHelper
import WebKit as wk

os.environ["HARBORWING_RUST_ONLY"] = "1"
os.environ["HARBORWING_MAC_APP"] = "1"
SMOKE = "--smoke-test" in sys.argv
if SMOKE:
    sandbox = tempfile.TemporaryDirectory()
    os.environ["HARBORWING_MAC_TEST_HOME"] = sandbox.name

import bridge
bridge.raise_fd_limit()
from service import Service, ROOT

SCRIPT = """
window.macPanel = {
  postMessage(text) { window.webkit.messageHandlers.harbor.postMessage(text) },
  addEventListener(type, fn) { window.receiveHarbor = data => fn({data}) }
};
"""


def item(menu, title, action, key="", target=None):
    entry = menu.addItemWithTitle_action_keyEquivalent_(title, action, key)
    if target is not None:
        entry.setTarget_(target)
    return entry


# AppKit needs translated menu titles before the web view is ready.
MENU_TEXT = {
    "隐藏 HarborWing": ("隱藏 HarborWing", "Hide HarborWing", "HarborWing を隠す", "HarborWing 가리기"),
    "退出 HarborWing": ("結束 HarborWing", "Quit HarborWing", "HarborWing を終了", "HarborWing 종료"),
    "编辑": ("編輯", "Edit", "編集", "편집"),
    "撤销": ("還原", "Undo", "取り消す", "실행 취소"),
    "重做": ("重做", "Redo", "やり直す", "실행 복귀"),
    "剪切": ("剪下", "Cut", "カット", "오려두기"),
    "复制": ("拷貝", "Copy", "コピー", "복사하기"),
    "粘贴": ("貼上", "Paste", "ペースト", "붙여넣기"),
    "全选": ("全選", "Select All", "すべてを選択", "모두 선택"),
    "窗口": ("視窗", "Window", "ウインドウ", "윈도우"),
    "最小化": ("縮到最小", "Minimize", "しまう", "최소화"),
    "关闭窗口": ("關閉視窗", "Close Window", "ウインドウを閉じる", "윈도우 닫기"),
    "打开港翼": ("開啟港翼", "Open HarborWing", "HarborWing を開く", "HarborWing 열기"),
    "复制地址": ("拷貝位址", "Copy address", "アドレスをコピー", "주소 복사"),
    "停止代理": ("停止代理", "Stop proxy", "プロキシを停止", "프록시 중지"),
    "启动本地代理": ("啟動本機代理", "Start local proxy", "ローカルプロキシを開始", "로컬 프록시 시작"),
    "选择节点": ("選擇節點", "Select node", "ノードを選択", "노드 선택"),
    "退出港翼": ("結束港翼", "Quit HarborWing", "HarborWing を終了", "HarborWing 종료"),
    "港翼服务已停止": ("港翼服務已停止", "HarborWing stopped", "HarborWing を停止しました", "HarborWing 중지됨"),
}


def menu_title(lang, title):
    index = {"zh-Hant": 0, "en": 1, "ja": 2, "ko": 3}.get(lang)
    return MENU_TEXT[title][index] if index is not None and title in MENU_TEXT else title


def main_menu(app, lang="zh"):
    bar = ui.NSMenu.new()
    for title, commands in [
        ("HarborWing", [("隐藏 HarborWing", "hide:", "h"), ("退出 HarborWing", "terminate:", "q")]),
        ("编辑", [("撤销", "undo:", "z"), ("重做", "redo:", "Z"), ("剪切", "cut:", "x"),
                ("复制", "copy:", "c"), ("粘贴", "paste:", "v"), ("全选", "selectAll:", "a")]),
        ("窗口", [("最小化", "performMiniaturize:", "m"), ("关闭窗口", "performClose:", "w")]),
    ]:
        title = menu_title(lang, title)
        menu = ui.NSMenu.alloc().initWithTitle_(title)
        item(bar, title, None).setSubmenu_(menu)
        for label, action, key in commands:
            item(menu, menu_title(lang, label), action, key)
    app.setMainMenu_(bar)


class Delegate(NSObject):
    started = False
    quitting = False
    state = None
    language = "zh"
    smoke_passed = False
    smoke_step = "launch"

    def applicationDidFinishLaunching_(self, notification):
        main_menu(ui.NSApp())
        self.status = ui.NSStatusBar.systemStatusBar().statusItemWithLength_(ui.NSVariableStatusItemLength)
        self.status.button().setTitle_("港翼")
        self.menu = ui.NSMenu.new()
        self.menu.setDelegate_(self)
        self.status.setMenu_(self.menu)
        self.window = ui.NSWindow.alloc().initWithContentRect_styleMask_backing_defer_(
            ((0, 0), (1140, 760)),
            ui.NSWindowStyleMaskTitled | ui.NSWindowStyleMaskClosable |
            ui.NSWindowStyleMaskMiniaturizable | ui.NSWindowStyleMaskResizable,
            ui.NSBackingStoreBuffered, False)
        self.window.setReleasedWhenClosed_(False)
        self.window.setTitle_("港翼 · HarborWing")
        self.window.setContentMinSize_((850, 570))
        self.window.center()
        config = wk.WKWebViewConfiguration.new()
        config.setWebsiteDataStore_(wk.WKWebsiteDataStore.nonPersistentDataStore())
        controller = config.userContentController()
        controller.addScriptMessageHandler_name_(self, "harbor")
        controller.addUserScript_(wk.WKUserScript.alloc().initWithSource_injectionTime_forMainFrameOnly_(
            SCRIPT, wk.WKUserScriptInjectionTimeAtDocumentStart, True))
        self.view = wk.WKWebView.alloc().initWithFrame_configuration_(self.window.contentView().bounds(), config)
        self.view.setNavigationDelegate_(self)
        self.window.setContentView_(self.view)
        self.home = NSURL.fileURLWithPath_(str((ROOT / "desktop/home.html").resolve()))
        self.view.loadFileURL_allowingReadAccessToURL_(self.home, self.home.URLByDeletingLastPathComponent())
        self.show_(None)
        AppHelper.callLater(10, self.check_startup)

    @objc.python_method
    def check_startup(self):
        if not self.started and not self.quitting:
            self.finished("无法加载工作台，请检查安装包是否完整。")

    def webView_decidePolicyForNavigationAction_decisionHandler_(self, view, action, reply):
        frame = action.targetFrame()
        allowed = frame and frame.isMainFrame() and action.request().URL() == self.home
        reply(wk.WKNavigationActionPolicyAllow if allowed else wk.WKNavigationActionPolicyCancel)

    def webViewWebContentProcessDidTerminate_(self, view):
        if not self.quitting:
            view.reload()

    def show_(self, sender):
        self.window.makeKeyAndOrderFront_(None)
        ui.NSApp().activateIgnoringOtherApps_(True)

    @objc.typedSelector(b"B@:@B")
    def applicationShouldHandleReopen_hasVisibleWindows_(self, app, visible):
        self.show_(None)
        return True

    def menuNeedsUpdate_(self, menu):
        menu.removeAllItems()
        item(menu, menu_title(self.language, "打开港翼"), "show:", target=self)
        state = self.state
        if state and not state["busy"]:
            if state["running"]:
                item(menu, menu_title(self.language, "复制地址") + f"  127.0.0.1:{state['port']}", "copyAddress:", target=self)
                item(menu, menu_title(self.language, "停止代理"), "toggle:", target=self)
            elif not state["recovery"]:
                item(menu, menu_title(self.language, "启动本地代理"), "toggle:", target=self)
            if state["nodes"]:
                nodes = ui.NSMenu.new()
                item(menu, menu_title(self.language, "选择节点"), None).setSubmenu_(nodes)
                for index, node in enumerate(state["nodes"]):
                    choice = item(nodes, node["name"], "selectNode:", target=self)
                    choice.setTag_(index)
                    choice.setState_(int(index == state["active"]))
        menu.addItem_(ui.NSMenuItem.separatorItem())
        item(menu, menu_title(self.language, "退出港翼"), "terminate:", "q")

    def toggle_(self, sender):
        self.submit({"cmd": "stop"} if self.state["running"] else {"cmd": "start", "mode": "local"})

    def selectNode_(self, sender):
        self.submit({"cmd": "select", "i": sender.tag()})

    def copyAddress_(self, sender):
        if self.state and self.state["running"]:
            board = ui.NSPasteboard.generalPasteboard()
            board.clearContents()
            board.setString_forType_(f"127.0.0.1:{self.state['port']}", ui.NSPasteboardTypeString)

    def userContentController_didReceiveScriptMessage_(self, controller, message):
        if not message.frameInfo().isMainFrame() or message.webView().URL() != self.home:
            return
        text = message.body()
        if text == "ready":
            self.deliver({"tray": True})
            if not self.started:
                self.started = True
                self.loop = asyncio.new_event_loop()
                self.done = asyncio.Event()
                threading.Thread(target=self.worker, daemon=True).start()
            elif self.state:
                self.deliver(self.state)
        elif text in ("hide", "minimize"):
            self.window.orderOut_(None)
        elif text == "copy":
            self.copyAddress_(None)
        elif text.startswith("{"):
            msg = json.loads(text)
            if msg.get("cmd") == "appHost" and msg.get("action") not in {
                    "add", "scan", "remove", "launch", "update", "tool"}:
                return
            if msg.get("cmd") != "web":
                self.submit(msg)

    @objc.python_method
    def submit(self, msg):
        if self.state and self.started and not self.quitting:
            self.loop.call_soon_threadsafe(self.dispatch, msg)

    @objc.python_method
    def dispatch(self, msg):
        self.service.task(self.service.execute(msg))

    @objc.python_method
    def deliver(self, event):
        if self.quitting:
            return
        if event.get("event") == "state":
            self.state = event
            lang = event.get("appearance", {}).get("lang", "zh")
            chinese = lang in ("zh", "zh-Hant")
            if lang != self.language:
                self.language = lang
                main_menu(ui.NSApp(), lang)
                self.window.setTitle_("港翼 · HarborWing" if chinese else "HarborWing")
            title = "港翼" if chinese else "HW"
            if event["running"]:
                title += " TUN" if event["mode"] == "tun" else " ●"
            self.status.button().setTitle_(title)
        self.view.evaluateJavaScript_completionHandler_("window.receiveHarbor(" + json.dumps(event) + ")", None)
        if SMOKE and event.get("event") == "state" and not event["busy"]:
            self.check_state(event)

    @objc.python_method
    def check_state(self, event):
        self.menuNeedsUpdate_(self.menu)
        if self.smoke_step == "launch" and event["running"]:
            self.smoke_step = "stop"
            self.menu.performActionForItemAtIndex_(self.menu.indexOfItemWithTitle_(menu_title(self.language, "停止代理")))
        elif self.smoke_step == "stop" and not event["running"]:
            self.smoke_step = "restart"
            self.menu.performActionForItemAtIndex_(self.menu.indexOfItemWithTitle_(menu_title(self.language, "启动本地代理")))
        elif self.smoke_step == "restart" and event["running"] and event["mode"] == "local":
            self.smoke_step = "language"
            self.view.evaluateJavaScript_completionHandler_(
                "document.getElementById('headerLang').value='ja';"
                "document.getElementById('headerLang').dispatchEvent(new Event('change'));", None)
        elif self.smoke_step == "language" and self.language == "ja":
            self.smoke_step = "render"
            if self.menu.indexOfItemWithTitle_("プロキシを停止") < 0:
                self.checked(False, None)
                return
            self.view.evaluateJavaScript_completionHandler_(
                "document.documentElement.lang==='ja' && document.getElementById('langMode').value==='ja' && "
                "document.getElementById('title').textContent==='概要' && "
                "document.getElementById('local').textContent.includes('127.0.0.1:') && "
                "!document.getElementById('local').disabled && !!document.querySelector('[data-do=tun]') && "
                "!!document.querySelector('#nav [data-page=apps]') && "
                "!document.getElementById('autostart').closest('label').hidden && "
                "(document.getElementById('local').click(), document.getElementById('modal').open) && "
                "document.getElementById('editStartup').value === 'manual' && "
                "!document.querySelector('#editStartup option[value=system]') && "
                "document.getElementById('modal').scrollWidth <= document.getElementById('modal').clientWidth+2",
                self.checked)

    @objc.python_method
    def checked(self, result, error):
        self.smoke_passed = bool(result) and not error
        ui.NSApp().terminate_(None)

    @objc.python_method
    async def run_service(self):
        self.service = Service(lambda event: AppHelper.callAfter(self.deliver, copy.deepcopy(event)))
        try:
            if SMOKE:
                await self.service.execute({"cmd": "start", "mode": "local"})
            else:
                self.service.task(self.service.loop())
            await self.done.wait()
        finally:
            await self.service.shutdown()

    @objc.python_method
    def worker(self):
        failure = None
        with objc.autorelease_pool():
            asyncio.set_event_loop(self.loop)
            try:
                task = self.loop.create_task(self.run_service())
                # Drain temporary Cocoa objects regularly during a long-running session.
                while not task.done():
                    with objc.autorelease_pool():
                        self.loop.run_until_complete(asyncio.wait([task], timeout=5))
                task.result()
            except Exception as exc:
                failure = str(exc) or type(exc).__name__
            finally:
                self.loop.close()
        AppHelper.callAfter(self.finished, failure)

    @objc.python_method
    def finished(self, failure):
        self.started = False
        if SMOKE:
            sandbox.cleanup()
        if failure:
            self.smoke_passed = False
            if SMOKE:
                print(failure, file=sys.stderr)
            else:
                alert = ui.NSAlert.new()
                alert.setMessageText_(menu_title(self.language, "港翼服务已停止"))
                alert.setInformativeText_(failure)
                alert.runModal()
        if self.quitting:
            if SMOKE and self.smoke_passed:
                print("HarborWing smoke passed", flush=True)
            ui.NSApp().replyToApplicationShouldTerminate_(True)
        else:
            ui.NSApp().terminate_(None)

    @objc.typedSelector(b"Q@:@")
    def applicationShouldTerminate_(self, app):
        if not self.started:
            return ui.NSTerminateNow
        if not self.quitting:
            self.quitting = True
            self.loop.call_soon_threadsafe(self.done.set)
        return ui.NSTerminateLater


if __name__ == "__main__":
    lock = (bridge.HOME / "desktop.lock").open("a")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        sys.exit(0)
    app = ui.NSApplication.sharedApplication()
    app.setActivationPolicy_(ui.NSApplicationActivationPolicyRegular)
    delegate = Delegate.new()
    app.setDelegate_(delegate)
    if SMOKE:
        AppHelper.callLater(12, app.terminate_, None)
    app.run()
    if SMOKE:
        sys.exit(0 if delegate.smoke_passed else 1)
