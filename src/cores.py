"""Dual-core dispatch. The Rust child accepts commands only over inherited pipes."""
import asyncio
from contextlib import nullcontext
import base64
import os
import itertools
import json
import subprocess
import sys
import uuid
from pathlib import Path

import bridge
import geodata

ROOT = bridge.ROOT
DEFAULT_ENGINE = "rust" if bridge.RUST_ONLY else "mihomo"
LABELS = {"rust": "HarborWing Core"} if bridge.RUST_ONLY else {"mihomo": "Mihomo", "rust": "HarborWing Core"}


def preferred_engine(saved):
    return DEFAULT_ENGINE if bridge.RUST_ONLY or saved is None else saved

SUPPORTED_FIELDS = {"name", "type", "server", "port", "username", "password",
                    "tls", "sni", "servername", "udp", "skip-cert-verify", "alpn", "fingerprint",
                    "client-fingerprint", "tfo", "mptcp", "ip-version", "fast-open"}
HARMLESS_HINTS = {"client-fingerprint", "tfo", "mptcp", "ip-version", "fast-open", "disable-sni", "packet-encoding"}
SS_CIPHERS = {
    "aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305",
    "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305",
}


def _valid_ws_opts(opts):
    if opts is None:
        return True
    if not isinstance(opts, dict) or set(opts) - {"path", "headers", "max-early-data", "early-data-header-name", "v2ray-http-upgrade", "v2ray-http-upgrade-fast-open"}:
        return False
    if "path" in opts and (not isinstance(opts["path"], str) or (opts["path"] and not opts["path"].startswith("/"))):
        return False
    if "headers" in opts:
        h = opts["headers"]
        if not isinstance(h, dict) or any(not isinstance(k, str) or not isinstance(v, str) for k, v in h.items()):
            return False
    if "max-early-data" in opts and (not isinstance(opts["max-early-data"], int) or opts["max-early-data"] < 0):
        return False
    if "early-data-header-name" in opts and not isinstance(opts["early-data-header-name"], str):
        return False
    return True


def _valid_alpn(alpn):
    return alpn is None or (isinstance(alpn, list) and all(isinstance(x, str) and x for x in alpn))


def _decode_b64_32(raw):
    s = raw.strip()
    pad = "=" * (-len(s) % 4)
    for fn in (base64.urlsafe_b64decode, base64.b64decode):
        try:
            b = fn(s + pad)
            if len(b) == 32:
                return True
        except Exception:
            pass
    return False


def _valid_fingerprint(fp):
    if fp is None or fp == "":
        return True
    if not isinstance(fp, str):
        return False
    s = fp.strip()
    if s.startswith(("sha256/", "SHA256:")):
        s = s[7:]
    cleaned = "".join(c for c in s if c not in ":- \t")
    if len(cleaned) == 64:
        try:
            bytes.fromhex(cleaned)
            return True
        except ValueError:
            return False
    return _decode_b64_32(cleaned)


def _valid_reality_opts(opts):
    if not isinstance(opts, dict) or set(opts) - {"public-key", "short-id", "spider-x"}:
        return False
    pbk = opts.get("public-key")
    if not isinstance(pbk, str) or not pbk or not _decode_b64_32(pbk):
        return False
    sid = opts.get("short-id", "")
    if sid is not None and sid != "":
        if isinstance(sid, int) and not isinstance(sid, bool):
            sid = str(sid)
        if not isinstance(sid, str) or len(sid) > 16 or len(sid) % 2 != 0:
            return False
        try:
            bytes.fromhex(sid)
        except ValueError:
            return False
    return True


def _valid_bandwidth(val):
    if val is None or val == "":
        return True
    if isinstance(val, bool):
        return False
    if isinstance(val, int):
        return val >= 0
    return isinstance(val, str) and len(val.strip()) <= 32


def _valid_ports(val):
    if val is None or val == "":
        return True
    if isinstance(val, bool):
        return False
    if isinstance(val, int):
        return 1 <= val <= 65535
    if not isinstance(val, str):
        return False
    for part in val.split(","):
        item = part.strip()
        if not item:
            return False
        if "-" in item:
            bounds = item.split("-", 1)
            try:
                lo, hi = int(bounds[0].strip()), int(bounds[1].strip())
            except ValueError:
                return False
            if lo < 1 or hi > 65535 or hi < lo:
                return False
        else:
            try:
                p = int(item)
            except ValueError:
                return False
            if not 1 <= p <= 65535:
                return False
    return True


def rust_binary():
    name = "harborwing-core.exe" if bridge.WINDOWS else "harborwing-core"
    for directory in (ROOT, ROOT/"build/rust/release", ROOT/"native/core/target/release"):
        if (directory/name).is_file():
            return directory/name
    return None


def wintun_binary():
    if not bridge.WINDOWS:
        return None
    configured = os.getenv("HARBORWING_WINTUN")
    if configured:
        dll = Path(configured)
        if dll.is_absolute() and dll.name.lower()=="wintun.dll" and dll.is_file():
            return dll
        return None
    for directory in (ROOT, ROOT/"tools", ROOT/"build/rust/release"):
        if (directory/"wintun.dll").is_file():
            return directory/"wintun.dll"
    return None


def process_tables_available():
    if not bridge.WINDOWS:
        # The core independently verifies access using a live socket on startup.
        return sys.platform == "darwin"
    import ctypes
    api = ctypes.windll.iphlpapi
    for fn, table in ((api.GetExtendedTcpTable, 5), (api.GetExtendedUdpTable, 1)):
        size = ctypes.c_ulong()
        if fn(None, ctypes.byref(size), False, 2, table, 0) not in (0, 122):
            return False
    return True


def platform_status():
    return dict(windows=bridge.WINDOWS, driver=bool(wintun_binary()),
                admin=bool(bridge.WINDOWS and bridge.ct.windll.shell32.IsUserAnAdmin()),
                process=process_tables_available())


def _valid_grpc_opts(opts):
    if opts is None:
        return True
    if not isinstance(opts, dict) or set(opts) - {"grpc-service-name"}:
        return False
    if "grpc-service-name" in opts and not isinstance(opts["grpc-service-name"], str):
        return False
    return True


def create(engine):
    if engine not in LABELS:
        raise ValueError("未知内核")
    if engine == "mihomo":
        return bridge.Core()
    if engine == "rust":
        return RustCore()
    raise ValueError("未知内核")


def validate(engine, cfg):
    if engine not in LABELS:
        raise ValueError("未知内核")
    if engine == "mihomo":
        return
    if not rust_binary():
        raise RuntimeError("未找到 HarborWing Core，请先编译")
    if "tun" in cfg:
        if bridge.MAC_APP:
            import mac_tun
            mac_tun.helper_path()
            mac_tun.network()
        elif not bridge.WINDOWS:
            raise ValueError("当前平台暂未开放 Rust TUN")
        elif not wintun_binary():
            raise ValueError("启用 Rust TUN 需要 wintun.dll（可用 HARBORWING_WINTUN 指定可信 DLL 的绝对路径）")
    validate_nodes(cfg["proxies"])


def node_issue(node):
    """Only return static messages. Never include credentials or configuration values."""
    if node.get("skip-cert-verify"):
        return "不允许跳过证书校验，请配置可信证书"
    try:
        validate_nodes([node])
    except (KeyError, TypeError, AttributeError):
        return "节点字段缺失或格式错误"
    except ValueError as exc:
        return str(exc)
    return ""


def validate_nodes(nodes):
    for node in nodes:
        kind=node["type"]
        if kind=="disabled":
            if set(node)-{"name","type"}:
                raise ValueError("无效占位节点")
            continue
        if kind in ("http","socks5"):
            if (node.get("skip-cert-verify") or set(node)-SUPPORTED_FIELDS or
                    any(not isinstance(node[k], str) for k in ("username","password","sni","servername") if k in node)
                    or not isinstance(node.get("tls", False),bool)
                    or not _valid_alpn(node.get("alpn"))
                    or not _valid_fingerprint(node.get("fingerprint"))
                    or (node.get("password") and not node.get("username"))):
                raise ValueError("HTTP / SOCKS5 节点参数暂不兼容")
        elif kind=="ss":
            if (node.get("cipher") not in SS_CIPHERS
                    or not isinstance(node.get("password"),str) or not node["password"]
                    or set(node)-({"name","type","server","port","password","cipher","udp"}|HARMLESS_HINTS)):
                raise ValueError("Rust 仅支持标准 SS AEAD / SS-2022，不能使用插件")
        elif kind=="trojan":
            if (set(node)-({"name","type","server","port","password","udp","tls","sni",
                           "servername","network","ws-opts","grpc-opts","grpc-service-name","alpn","fingerprint","skip-cert-verify"}|HARMLESS_HINTS)
                    or not isinstance(node.get("password"),str) or not node["password"]
                    or node.get("skip-cert-verify")
                    or (node.get("tls") is False and node["server"] not in ("127.0.0.1","::1"))
                    or not isinstance(node.get("tls",True),bool)
                    or ("client-fingerprint" in node and not isinstance(node["client-fingerprint"], str))
                    or node.get("network","tcp") not in ("tcp","ws","grpc","httpupgrade")
                    or not _valid_ws_opts(node.get("ws-opts"))
                    or not _valid_grpc_opts(node.get("grpc-opts"))
                    or not _valid_alpn(node.get("alpn"))
                    or not _valid_fingerprint(node.get("fingerprint"))):
                raise ValueError("Rust 仅支持 Trojan 的 TCP / WebSocket / HTTPUpgrade / gRPC + TLS 传输")
        elif kind in ("vmess","vless"):
            allowed = {"name","type","server","port","uuid","alterId","cipher","udp","tls",
                       "sni","servername","network","ws-opts","grpc-opts","grpc-service-name",
                       "alpn","flow","encryption","fingerprint","client-fingerprint","skip-cert-verify",
                       "tfo","mptcp","ip-version","packet-encoding"}
            if kind == "vless":
                allowed.add("reality-opts")
            has_reality = kind == "vless" and "reality-opts" in node and node["reality-opts"] is not None
            flow = node.get("flow") or ""
            net = node.get("network","tcp")
            if (set(node) - allowed
                    or net not in ("tcp","ws","grpc","httpupgrade")
                    or (flow and not (kind == "vless" and has_reality and net == "tcp" and flow in ("xtls-rprx-vision","xtls-rprx-vision-udp443")))
                    or (has_reality and (not _valid_reality_opts(node["reality-opts"]) or node.get("tls") is False))
                    or ("client-fingerprint" in node and not isinstance(node["client-fingerprint"], str))
                    or not _valid_ws_opts(node.get("ws-opts"))
                    or not _valid_grpc_opts(node.get("grpc-opts"))
                    or not _valid_alpn(node.get("alpn"))
                    or not _valid_fingerprint(node.get("fingerprint"))
                    or node.get("skip-cert-verify")
                    or (kind=="vless" and node.get("alterId",0)!=0)
                    or (kind=="vmess" and (isinstance(node.get("alterId",0),bool) or not isinstance(node.get("alterId",0),int) or not 0<=node.get("alterId",0)<=65535))
                    or not isinstance(node.get("tls",False),bool)
                    or node.get("encryption","none") not in ("none","")
                    or (kind=="vmess" and node.get("cipher","auto") not in ("auto","aes-128-gcm","chacha20-poly1305"))
                    or (kind=="vless" and node.get("cipher","none") not in ("none","","auto"))):
                raise ValueError("Rust 支持 VMess AEAD / VLESS（含 Reality 与 Vision）的常用传输")
            try:
                if str(uuid.UUID(node["uuid"])) != node["uuid"].lower(): raise ValueError()
            except (KeyError,ValueError,AttributeError,TypeError):
                raise ValueError("请检查节点 UUID") from None
        elif kind=="hysteria2":
            obfs = node.get("obfs") or ""
            hop = node.get("hop-interval")
            if (set(node)-({"name","type","server","port","password","sni","servername","alpn",
                           "udp","obfs","obfs-password","up","down","ports","hop-interval","fingerprint","skip-cert-verify"}|HARMLESS_HINTS)
                    or not isinstance(node.get("password"),str) or not node["password"]
                    or node.get("skip-cert-verify")
                    or any(not isinstance(node[k], str) for k in ("sni","servername") if k in node)
                    or (obfs and (obfs != "salamander" or not isinstance(node.get("obfs-password"), str) or not node["obfs-password"]))
                    or not _valid_alpn(node.get("alpn"))
                    or not _valid_fingerprint(node.get("fingerprint"))
                    or not _valid_bandwidth(node.get("up"))
                    or not _valid_bandwidth(node.get("down"))
                    or not _valid_ports(node.get("ports"))
                    or (hop is not None and (isinstance(hop, bool) or not isinstance(hop, int) or hop < 1))):
                raise ValueError("Rust 仅支持标准 Hysteria2（含 Salamander、端口跳跃、Brutal 与证书指纹校验）")
        else:
            raise ValueError("Rust 暂不支持此协议")


class RustCore:
    def __init__(self):
        self.proc = self.reader = self.job = None
        self.tun = False
        self.mac_network = None
        self.current_rules = None
        self.pending = {}
        self.ids = itertools.count(1)

    async def start(self, cfg):
        validate("rust",cfg)
        self.tun = bool(cfg.get("tun", {}).get("enable"))
        self.loop = asyncio.get_running_loop()
        try:
            env = os.environ.copy()
            for gk, gv in geodata.geo_env().items():
                env.setdefault(gk, gv)
            options = {}
            session = nullcontext(None)
            if self.tun and bridge.WINDOWS:
                env["HARBORWING_WINTUN"] = str(wintun_binary().resolve(strict=True))
            if self.tun and bridge.MAC_APP:
                import mac_tun
                session = mac_tun.authorize(cfg, env)
            async with session as device:
                if device:
                    fd, self.mac_network = device
                    options["pass_fds"] = (fd,)
                self.proc = await asyncio.create_subprocess_exec(
                    str(rust_binary()), env=env, **options, stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.DEVNULL, limit=8 * 1024**2,
                    creationflags=subprocess.CREATE_NO_WINDOW if bridge.WINDOWS else 0)
                if bridge.WINDOWS:
                    self.job = bridge.attach_job(self.proc.pid)
                self.reader = asyncio.create_task(self._read())
                result = await self._ask(0, cfg, 6)
                if result.get("ruleReload"):
                    self.current_rules = cfg["rules"]
                if result.get("error") == "process_table_unavailable":
                    raise RuntimeError("当前环境无法读取进程表，已阻止启动以免进程分流规则失效。请检查系统权限或移除进程规则")
                if not result.get("ready") or result["port"] != cfg.get("mixed-port",0):
                    raise RuntimeError("Rust 内核启动失败，请检查代理和 DNS 端口、节点及规则")
        except BaseException:
            await self.stop()
            raise

    async def _read(self):
        try:
            while line := await self.proc.stdout.readline():
                message = json.loads(line)
                waiter = self.pending.get(message["id"])
                if waiter and not waiter.done():
                    waiter.set_result(message["result"])
        finally:
            for waiter in self.pending.values():
                if not waiter.done():
                    waiter.set_exception(ConnectionError("Rust 内核已断开"))

    async def _ask(self, key, request, timeout):
        if not self.proc or self.proc.returncode is not None:
            raise ConnectionError("内核不在运行")
        self.pending[key] = future = self.loop.create_future()
        try:
            async with asyncio.timeout(timeout):
                self.proc.stdin.write((json.dumps(request)+"\n").encode())
                await self.proc.stdin.drain()
                return await future
        finally:
            self.pending.pop(key,None)

    async def request(self, op, **data):
        key = next(self.ids)
        return await self._ask(key,dict(id=key,op=op,**data),7 if op=="delay" else 3)

    def _sync(self, op, **data):
        # The existing monitoring and selector interfaces run on worker threads.
        future = asyncio.run_coroutine_threadsafe(self.request(op,**data),self.loop)
        return future.result(timeout=4)

    def sample(self):
        if getattr(self, "_compact", True):
            result = self._sync("sample")
            if isinstance(result, dict) and "destinationDeltas" in result:
                return result
            self._compact = False  # Older local executables only support connections.
        return self.call("connections")

    def call(self, path):
        if path!="connections":
            raise ValueError("未知命令")
        return self._sync("connections", details=True)

    def select(self,index):
        if not self._sync("select",index=index):
            raise ValueError("无效节点")

    async def probe_delay(self,index,target):
        result=await self.request("delay",index=index,url=target,detail=True)
        if type(result) is int and result>0: return result,""
        # Older binaries return null on any failure.
        return None,result.get("issue","failed") if isinstance(result,dict) else "failed"

    async def delay(self,index,target):
        try:
            return await self.request("delay",index=index,url=target)
        except OSError:
            return None

    async def reload_rules(self, rules):
        if not await self.request("reload_rules", rules=rules):
            raise ValueError("内核拒绝了新规则，请检查规则格式、节点和进程权限")
        self.current_rules = rules

    async def metrics(self):
        return await self.request("metrics")

    async def incidents(self, grouped=False):
        if grouped:
            try:
                res = await self.request("incidents", grouped=True)
                if isinstance(res, dict) and isinstance(res.get("incidents"), list):
                    return res
            except Exception:
                pass
        return await self.request("incidents")

    async def stop(self):
        if self.proc:
            if self.tun and self.proc.returncode is None:
                try:
                    await self.request("disable_tun")
                except Exception:
                    pass
            self.tun = False
            self.proc.stdin.close()
            try:
                await asyncio.wait_for(self.proc.wait(),2)
            except TimeoutError:
                self.proc.kill()
                await self.proc.wait()
            if self.reader:
                await asyncio.gather(self.reader,return_exceptions=True)
            self.proc=None
        if self.job:
            bridge.ct.windll.kernel32.CloseHandle(self.job)
            self.job=None
