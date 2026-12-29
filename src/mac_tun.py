"""Transfer an authorized utun socket to the unprivileged Rust child."""
import asyncio
from contextlib import asynccontextmanager
import ctypes
import ipaddress
import os
import re
import socket
import subprocess
import tempfile

import SystemConfiguration as sc

import bridge


AUTHORIZE = """
on run args
    set helper to quoted form of item 1 of args
    set endpoint to quoted form of item 2 of args
    set ownerID to quoted form of item 3 of args
    do shell script helper & " " & endpoint & " " & ownerID with administrator privileges
end run
"""


def helper_path():
    for folder in (bridge.ROOT, bridge.ROOT / "build/macos"):
        helper = folder / "harborwing-utun"
        if helper.is_file() and os.access(helper, os.X_OK):
            return helper
    raise RuntimeError("缺少 macOS TUN 组件，请重新构建或安装港翼")


def network():
    store = sc.SCDynamicStoreCreate(None, "HarborWing", None, None)
    interfaces = set()
    for family in ("IPv4", "IPv6"):
        state = sc.SCDynamicStoreCopyValue(store, "State:/Network/Global/" + family)
        if state and state.get("PrimaryInterface"):
            interfaces.add(str(state["PrimaryInterface"]))
    if len(interfaces) != 1:
        raise RuntimeError("TUN 需要一个可用的主网络接口，IPv4 和 IPv6 应使用同一出口")
    name = interfaces.pop()
    if name.startswith(("utun", "tun", "lo")):
        raise RuntimeError("检测到其他隧道，请先断开其他 VPN")
    dns = sc.SCDynamicStoreCopyValue(store, "State:/Network/Global/DNS") or {}
    servers = []
    for value in dns.get("ServerAddresses", []):
        try:
            address = ipaddress.ip_address(str(value))
        except ValueError:
            continue
        if not address.is_link_local and not address.is_unspecified and not address.is_multicast:
            servers.append(str(address))
    return socket.if_nametoindex(name), tuple(servers)


def check_routes(expected=None):
    # Query the routing table only. A VPN may own split routes while
    # SystemConfiguration still reports the physical primary interface.
    for address in ("64.0.0.1", "192.0.2.1", "2001:db8::1", "8000::1"):
        family = "-inet6" if ":" in address else "-inet"
        result = subprocess.run(["/sbin/route", "-n", "get", family, address],
                                capture_output=True, text=True, timeout=3)
        match = re.search(r"^\s*interface:\s*(\S+)", result.stdout, re.MULTILINE)
        interface = match.group(1) if match else ""
        if expected:
            if interface != expected:
                raise RuntimeError("TUN 路由未完整生效，已取消接管")
        elif interface.startswith(("utun", "tun", "ppp", "ipsec")):
            raise RuntimeError(f"检测到 {interface} 正在接管网络，请先关闭其他 VPN 或 TUN 模式")


def reachable_families(index):
    # A working utun route alone does not guarantee that bound outbound
    # sockets can still reach the physical interface. UDP connect sends no data.
    for family, option, target in ((socket.AF_INET, 25, "192.0.2.1"),
                                   (socket.AF_INET6, 125, "2001:db8::1")):
        with socket.socket(family, socket.SOCK_DGRAM) as sock:
            level = socket.IPPROTO_IP if family == socket.AF_INET else socket.IPPROTO_IPV6
            sock.setsockopt(level, option, index)
            try:
                sock.connect((target, 443))
            except OSError:
                continue
            yield family


def configure_dns(cfg, servers):
    # macOS resolves upstream hostnames via mDNSResponder. Feeding those queries
    # back into getaddrinfo or a fake-IP pool would recurse through our own TUN.
    dns = cfg["dns"]
    if not servers or dns.get("listen") and (
            dns.get("enhanced-mode") == "fake-ip" or dns.get("nameserver")):
        cfg["tun"]["dns-hijack"] = False
        # Preserve explicit routing rules for other traffic, including port 53.
        cfg["tun"]["system-dns"] = list(servers)
        return
    dns.update({"enhanced-mode": "redir-host", "ipv6": True, "nameserver": list(servers)})
    dns.pop("leases", None)


def peer_is_root(peer):
    uid = ctypes.c_uint()
    gid = ctypes.c_uint()
    status = ctypes.CDLL(None).getpeereid(peer.fileno(), ctypes.byref(uid), ctypes.byref(gid))
    return status == 0 and uid.value == 0


def receive_device(peer):
    if not peer_is_root(peer):
        raise RuntimeError("无法验证 TUN 授权进程")
    data, descriptors, flags, _ = socket.recv_fds(peer, 32, 1)
    if len(descriptors) != 1 or flags & socket.MSG_CTRUNC or not re.fullmatch(rb"utun[0-9]+", data):
        for fd in descriptors:
            os.close(fd)
        raise RuntimeError("未能创建 utun 虚拟网卡")
    return data.decode("ascii"), descriptors[0]


@asynccontextmanager
async def authorize(cfg, env):
    helper = helper_path()
    initial = network()
    await asyncio.to_thread(check_routes)
    uplinks = set(reachable_families(initial[0]))
    if not uplinks:
        raise RuntimeError("当前主网卡没有可用的出口路由")
    configure_dns(cfg, initial[1])
    loop = asyncio.get_running_loop()
    with tempfile.TemporaryDirectory(dir="/private/tmp") as folder, socket.socket(socket.AF_UNIX) as server:
        endpoint = folder + "/control"
        server.bind(endpoint)
        server.listen(1)
        server.setblocking(False)
        proc = await asyncio.create_subprocess_exec(
            "/usr/bin/osascript", "-e", AUTHORIZE, str(helper), endpoint, str(os.getuid()),
            stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.DEVNULL)
        accept = asyncio.create_task(loop.sock_accept(server))
        exited = asyncio.create_task(proc.wait())
        try:
            async with asyncio.timeout(120):
                await asyncio.wait((accept, exited), return_when=asyncio.FIRST_COMPLETED)
                if exited.done():
                    raise RuntimeError("TUN 未获授权，或无法创建虚拟网卡")
                peer, _ = accept.result()
                with peer:
                    peer.setblocking(False)
                    readable = loop.create_future()
                    def ready():
                        loop.remove_reader(peer)
                        if not readable.done():
                            readable.set_result(None)
                    loop.add_reader(peer, ready)
                    try:
                        await asyncio.wait_for(readable, 10)
                    finally:
                        loop.remove_reader(peer)
                    name, fd = receive_device(peer)
                    try:
                        os.set_blocking(fd, False)
                        cfg["tun"]["device"] = name
                        env["HARBORWING_UTUN_FD"] = str(fd)
                        env["HARBORWING_OUTBOUND_IF"] = str(initial[0])
                        env["HARBORWING_OUTBOUND_NAME"] = socket.if_indextoname(initial[0])
                        yield fd, initial
                        if network() != initial:
                            raise RuntimeError("网络已变更，请重新启用 TUN")
                        await loop.sock_sendall(peer, b"R")
                        if await exited:
                            raise RuntimeError("添加 TUN 路由失败，请检查其他 VPN 或已有路由")
                        await asyncio.to_thread(check_routes, name)
                        if not uplinks.issubset(reachable_families(initial[0])):
                            raise RuntimeError("物理网卡出口路由不可用，已停止 TUN")
                    finally:
                        os.close(fd)
        except (TimeoutError, OSError) as error:
            raise RuntimeError("macOS TUN 启动失败，请检查网络和授权") from error
        finally:
            accept.cancel()
            if proc.returncode is None:
                try:
                    proc.terminate()
                except ProcessLookupError:
                    pass
            await asyncio.gather(accept, exited, return_exceptions=True)
