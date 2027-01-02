"""On-demand loopback UI. No credentials in request URLs or persistent files."""
import asyncio as aio
from collections import deque
import json
import os
import secrets
import time
import webbrowser
from http import HTTPStatus

from service import Service, ROOT
import filters
import bridge

FILES = {"/"+name: ROOT/"desktop"/name for name in
         ("shell.css", "shell.js", "globe.js", "icons.js", "i18n.js", "browser.js")}
FILES["/"] = ROOT/"desktop/home.html"
FILES["/harbor.png"] = ROOT/"docs/harbor.png"
TYPES = {".html":"text/html; charset=utf-8", ".css":"text/css",
         ".js":"text/javascript; charset=utf-8", ".png":"image/png"}
COMMANDS = set("undoSelection trafficLive trafficIdle clinicActive clinicIdle sync scanClients importClient getClientUrl selectSource getSourceUrl renameSource importSystem geoUpdate ruleSource appHost diagnose clinic incidents rotate rulePreset appearance autostart quickRule channel ruleSet resolver engine theme preview speed stop restore start import refresh source select rename remove pruneNodes rules settings bypass resume takeover backup exportBackup importBackup openRelease checkUpdate serviceCheck usageReport advanced extensions homeLayout scene snapshot lintRules tempPause cancelTempPause tempRule cancelTempRule tempNode cancelTempNode".split())


class Panel:
    def __init__(self, service=None):
        self.token = secrets.token_urlsafe(32)
        self.server = None
        self.service = service or Service(self.publish)
        self.closed = aio.Event()
        self.connected = aio.Event()
        self.last_poll = 0.0
        self.serial = 0
        self.latest = {}
        self.delay_updates = {}
        self.notices = deque(maxlen=100)
        self.clients = set()
        self.handlers = set()

    def publish(self, event):
        kind = event["event"]
        self.serial += 1
        if kind == "state":
            self.delay_updates.clear()
            if self.latest.get("state", (0, {}))[1].get("started") != event["started"]:
                self.latest.pop("stats", None)
            self.latest[kind] = (self.serial, event)
        elif kind in ("stats", "wallpaper"):
            self.latest[kind] = (self.serial, event)
        elif kind == "delay" and "state" in self.latest:
            state = self.latest["state"][1]
            state["delays"][event["index"]] = event["delay"]
            issues = state.setdefault("probeIssues", {})
            if event.get("issue"):
                issues[event["index"]] = event["issue"]
            else:
                issues.pop(event["index"], None)
            if event.get("at"):
                state.setdefault("probeTimes", {})[event["index"]] = event["at"]
            if event.get("health"):
                state.setdefault("nodeHealth", {})[str(event["index"])] = event["health"]
            state["speedDone"] = event.get("speedDone",0)
            # A fresh tab receives the updated snapshot. Existing tabs only
            # need changes since their last poll, bounded by the node count.
            self.delay_updates[event["index"]] = (self.serial, event)
        elif kind in ("preview", "notice", "imported", "diagnose", "clinic", "incidents", "appScan",
                      "snapshotDiff", "ruleLint", "scenePreview", "backupData", "updateInfo", "clientScan",
                      "sourceUrl", "clientUrl", "appCmdPreview"):
            self.notices.append((self.serial, event))

    async def listen(self, port=None):
        if self.server: return
        if port is None:
            port = int(os.getenv("HARBORWING_WEB_PORT", "18765"))
        if not 0 <= port <= 65535: raise ValueError("无效的管理端口")
        if port == self.service.data["port"]: port = 0
        try:
            self.server = await aio.start_server(self.handle, "127.0.0.1", port, limit=16384)
        except OSError:
            self.server = await aio.start_server(self.handle, "127.0.0.1", 0, limit=16384)
        self.port = self.server.sockets[0].getsockname()[1]
        self.address = f"127.0.0.1:{self.port}"
        self.origin = "http://" + self.address
        self.service.management_port = self.port

    async def open(self):
        await self.listen()
        url = self.origin + "/#" + self.token
        if not await aio.to_thread(webbrowser.open, url):
            raise RuntimeError("请设置默认浏览器后重试")

    async def api(self, msg):
        if not isinstance(msg, dict): raise ValueError()
        op = msg.get("cmd")
        if op == "quit":
            return {"quit":True}
        private=[]
        if op == "usage":
            private.append(await self.service.usage_report(msg))
        elif op == "serviceCheck":
            private.append(await self.service.service_check(msg.get("service")))
        elif op == "ruleSet":
            # A draft belongs to the requesting tab only, never the poll backlog.
            try:
                lines=await aio.to_thread(filters.import_ruleset,msg.get("text"),msg.get("action"))
                private.append(dict(event="ruleSet",lines=lines))
            except ValueError as exc:
                private.append(dict(event="notice",message=str(exc),kind="error",time=""))
        elif op == "poll":
            self.connected.set()
            self.last_poll = time.monotonic()
        elif isinstance(op,str) and op in COMMANDS:
            msg.pop("changed", None)
            if op=="start" and not bridge.WINDOWS and msg.get("mode") in ("system","tun"):
                self.service.log("当前系统只支持跟随和本地代理","error")
            else:
                await self.service.execute(msg)
        else:
            raise ValueError()
        since = max(0, int(msg.get("since", 0)))
        entries = list(self.latest.values()) + list(self.notices)
        if "state" in self.latest and since >= self.latest["state"][0]:
            entries.extend(self.delay_updates.values())
        events = [v for i,v in sorted(entries) if i > since and
                  (since or v["event"] not in ("preview", "imported"))]
        return {"events":events+private, "serial":self.serial}

    async def request(self, reader):
        raw = await reader.readuntil(b"\r\n\r\n")
        first, *headers = raw[:-4].decode("ascii").split("\r\n")
        method, path, version = first.split(" ")
        fields = {}
        for line in headers:
            name, value = line.split(":", 1)
            name = name.lower()
            if name in fields or name.strip()!=name: raise ValueError()
            fields[name] = value.strip()
        if version!="HTTP/1.1" or fields.get("host")!=self.address or "transfer-encoding" in fields:
            return 403, "", b""
        if method=="GET" and path in FILES:
            file = FILES[path]
            try:
                body = file.read_bytes()
            except OSError:
                return 500, "text/plain; charset=utf-8", b"Console files unavailable. Please restart HarborWing."
            if path=="/":
                body = body.replace(b"https://assets.harborwing.invalid/harbor.png", b"/harbor.png")
                body = body.replace(b'<script src="shell.js">', b'<script src="browser.js"></script><script src="shell.js">')
                body = body.replace(b"default-src 'none';", b"default-src 'none'; connect-src 'self';")
            return 200, TYPES[file.suffix], body
        if method!="POST" or path!="/api":
            return 404, "", b""
        if (fields.get("origin")!=self.origin or fields.get("content-type")!="application/json"
            or not secrets.compare_digest(fields.get("authorization",""), "Bearer "+self.token)):
            return 403, "", b""
        length = int(fields.get("content-length","0"))
        if not 0 < length <= 2400000: return 413, "", b""
        msg = json.loads((await reader.readexactly(length)).decode())
        result = await self.api(msg)
        if result.get("quit"):
            aio.get_running_loop().call_later(.15, self.closed.set)
        return 200, "application/json", json.dumps(result,ensure_ascii=False).encode()

    async def handle(self, reader, writer):
        if len(self.clients)>=32:
            writer.close()
            return
        self.handlers.add(aio.current_task())
        self.clients.add(writer)
        try:
            try:
                status, mime, body = await aio.wait_for(self.request(reader), 60)
            except (ValueError, TypeError, RecursionError, aio.LimitOverrunError, TimeoutError):
                status, mime, body = 400, "", b""
            head = (f"HTTP/1.1 {status} {HTTPStatus(status).phrase}\r\n"
                    f"Content-Length: {len(body)}\r\nContent-Type: {mime or 'text/plain'}\r\n"
                    "X-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\n"
                    "Cross-Origin-Resource-Policy: same-origin\r\nReferrer-Policy: no-referrer\r\n"
                    "Cache-Control: no-store\r\nConnection: close\r\n\r\n")
            writer.write(head.encode()+body)
            await writer.drain()
        except (ConnectionError, aio.IncompleteReadError):
            pass
        finally:
            self.handlers.discard(aio.current_task())
            self.clients.discard(writer)
            writer.close()

    def active_recently(self, window=15.0):
        return self.connected.is_set() and not self.closed.is_set() and (time.monotonic() - self.last_poll) <= window

    async def close(self):
        if self.server:
            self.server.close()
            for writer in tuple(self.clients): writer.close()
            for task in list(self.handlers): task.cancel()
            await aio.gather(*self.handlers,return_exceptions=True)
            await self.server.wait_closed()
            self.server = None
            self.service.management_port = None


async def reopen(panel, enabled, on_desktop=None, on_replace=None, *, replace_event="Local\\HarborWingReplace"):
    """A second Windows launch can open a new authenticated tab, hand off to Desktop, or replace an older build."""
    kernel = bridge.ct.windll.kernel32
    kernel.CreateEventW.restype = bridge.ct.c_void_p
    handle = bridge.ct.c_void_p(kernel.CreateEventW(None,False,False,"Local\\HarborWingWeb"))
    desk = bridge.ct.c_void_p(kernel.CreateEventW(None,False,False,"Local\\HarborWingOpenDesktop")) if on_desktop else None
    replace_cb = on_replace if on_replace is not None else panel.closed.set
    repl = bridge.ct.c_void_p(kernel.CreateEventW(None,False,False,replace_event))
    if not handle and not desk and not repl: return
    try:
        while not panel.closed.is_set():
            if repl and kernel.WaitForSingleObject(repl,0)==0:
                replace_cb()
                break
            if handle and kernel.WaitForSingleObject(handle,0)==0:
                try: await enabled()
                except (RuntimeError,OSError): panel.service.log("无法打开浏览器","error")
            if desk and kernel.WaitForSingleObject(desk,0)==0:
                on_desktop()
                break
            await aio.sleep(.2)
    finally:
        if handle: kernel.CloseHandle(handle)
        if desk: kernel.CloseHandle(desk)
        if repl: kernel.CloseHandle(repl)


async def run_web():
    panel = Panel()
    service = panel.service
    try:
        await panel.listen()
        service.task(service.loop())
        if bridge.WINDOWS: service.task(reopen(panel, panel.open, on_desktop=panel.closed.set))
        await panel.open()
        await panel.closed.wait()
    finally:
        await panel.close()
        await service.shutdown()
