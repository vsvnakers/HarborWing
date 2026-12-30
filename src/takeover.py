"""Safe, allowlist-guarded detection and handoff of other local proxy clients occupying a port.

Only recognizes well-known proxy cores and their GUI wrappers; never terminates system
processes, browsers, dev servers, or HarborWing's own process tree. Never exposes full
local file paths in public summaries.
"""
import ctypes as ct
import os
from pathlib import PureWindowsPath
import socket
import struct
import time

import bridge as b
import inherit

KNOWN_CORES = {
    "flclashcore.exe": "FlClash",
    "verge-mihomo.exe": "Clash Verge",
    "verge-mihomo-alpha.exe": "Clash Verge",
    "mihomo.exe": "Mihomo",
    "mihomo-alpha.exe": "Mihomo",
    "clash.exe": "Clash",
    "clash-meta.exe": "Clash Meta",
    "clash-nyanpasu.exe": "Clash Nyanpasu",
    "clash-rs.exe": "Clash",
    "sing-box.exe": "sing-box",
    "xray.exe": "Xray",
    "v2ray.exe": "V2Ray",
    "hysteria.exe": "Hysteria",
    "hysteria2.exe": "Hysteria2",
    "naive.exe": "NaiveProxy",
    "trojan.exe": "Trojan",
    "ss-local.exe": "Shadowsocks",
    "sslocal.exe": "Shadowsocks",
    "tuic-client.exe": "TUIC",
}

KNOWN_GUIS = {
    "flclash.exe": "FlClash",
    "clash-verge.exe": "Clash Verge",
    "clash verge.exe": "Clash Verge",
    "mihomo party.exe": "Mihomo Party",
    "clash nyanpasu.exe": "Clash Nyanpasu",
    "clash for windows.exe": "Clash for Windows",
    "v2rayn.exe": "v2rayN",
    "nekoray.exe": "NekoRay",
    "nekobox.exe": "NekoBox",
    "hiddify.exe": "Hiddify",
    "karing.exe": "Karing",
    "clashmi.exe": "ClashMi",
    "gui.for.clash.exe": "GUI.for.Clash",
    "gui.for.singbox.exe": "GUI.for.SingBox",
}

ALL_KNOWN = {**KNOWN_CORES, **KNOWN_GUIS}

_TH32CS_SNAPPROCESS = 0x00000002
_PROCESS_TERMINATE = 0x0001
_PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
_SYNCHRONIZE = 0x00100000
_INVALID_HANDLE_VALUE = ct.c_void_p(-1).value


class _PROCESSENTRY32W(ct.Structure):
    _fields_ = [
        ("dwSize", ct.c_uint32),
        ("cntUsage", ct.c_uint32),
        ("th32ProcessID", ct.c_uint32),
        ("th32DefaultHeapID", ct.c_size_t),
        ("th32ModuleID", ct.c_uint32),
        ("cntThreads", ct.c_uint32),
        ("th32ParentProcessID", ct.c_uint32),
        ("pcPriClassBase", ct.c_long),
        ("dwFlags", ct.c_uint32),
        ("szExeFile", ct.c_wchar * 260),
    ]


def _win_port_pids(port):
    """Return set of PIDs listening on 127.0.0.1:<port> or 0.0.0.0:<port> (TCP or UDP)."""
    if not b.WINDOWS or not (1 <= int(port) <= 65535):
        return set()
    port = int(port)
    pids = set()
    iphlp = ct.windll.iphlpapi
    # TCP_TABLE_OWNER_PID_LISTENER = 3 (row = 24 bytes: state, localAddr, localPort, remoteAddr, remotePort, pid)
    size = ct.c_ulong(0)
    if iphlp.GetExtendedTcpTable(None, ct.byref(size), False, 2, 3, 0) in (0, 122) and size.value >= 4:
        buf = ct.create_string_buffer(size.value + 4096)
        size.value = len(buf)
        if iphlp.GetExtendedTcpTable(buf, ct.byref(size), False, 2, 3, 0) == 0:
            raw = buf.raw
            count = struct.unpack_from("<I", raw, 0)[0]
            for i in range(min(count, (len(raw) - 4) // 24)):
                state, addr, p_net, _, _, pid = struct.unpack_from("<6I", raw, 4 + i * 24)
                if state == 2 and addr in (0, 0x0100007F) and socket.ntohs(p_net & 0xFFFF) == port and pid:
                    pids.add(pid)
    # UDP_TABLE_OWNER_PID = 1 (row = 12 bytes: localAddr, localPort, pid)
    size = ct.c_ulong(0)
    if iphlp.GetExtendedUdpTable(None, ct.byref(size), False, 2, 1, 0) in (0, 122) and size.value >= 4:
        buf = ct.create_string_buffer(size.value + 4096)
        size.value = len(buf)
        if iphlp.GetExtendedUdpTable(buf, ct.byref(size), False, 2, 1, 0) == 0:
            raw = buf.raw
            count = struct.unpack_from("<I", raw, 0)[0]
            for i in range(min(count, (len(raw) - 4) // 12)):
                addr, p_net, pid = struct.unpack_from("<3I", raw, 4 + i * 12)
                if addr in (0, 0x0100007F) and socket.ntohs(p_net & 0xFFFF) == port and pid:
                    pids.add(pid)
    return pids


def _win_process_snapshot():
    """Return dict pid -> (ppid, exe_name) via Toolhelp32 snapshot."""
    if not b.WINDOWS:
        return {}
    kernel = ct.windll.kernel32
    kernel.CreateToolhelp32Snapshot.restype = ct.c_void_p
    snap = kernel.CreateToolhelp32Snapshot(_TH32CS_SNAPPROCESS, 0)
    if not snap or snap == _INVALID_HANDLE_VALUE:
        return {}
    table = {}
    try:
        entry = _PROCESSENTRY32W()
        entry.dwSize = ct.sizeof(entry)
        ok = kernel.Process32FirstW(ct.c_void_p(snap), ct.byref(entry))
        while ok:
            table[int(entry.th32ProcessID)] = (int(entry.th32ParentProcessID), str(entry.szExeFile))
            ok = kernel.Process32NextW(ct.c_void_p(snap), ct.byref(entry))
    finally:
        kernel.CloseHandle(ct.c_void_p(snap))
    return table


def _query_exe_name(pid):
    if not b.WINDOWS:
        return ""
    kernel = ct.windll.kernel32
    kernel.OpenProcess.restype = ct.c_void_p
    h = kernel.OpenProcess(_PROCESS_QUERY_LIMITED_INFORMATION, False, int(pid))
    if not h:
        return ""
    try:
        size = ct.c_uint32(1024)
        buf = ct.create_unicode_buffer(size.value)
        if kernel.QueryFullProcessImageNameW(ct.c_void_p(h), 0, buf, ct.byref(size)):
            return PureWindowsPath(buf.value).name
    finally:
        kernel.CloseHandle(ct.c_void_p(h))
    return ""


def _own_pid_tree(snap, extra_exclude=()):
    """Collect HarborWing's own PID, ancestors/descendants, and explicitly excluded PIDs."""
    excluded = {os.getpid(), os.getppid()} | {int(p) for p in extra_exclude if p}
    children = {}
    for pid, (ppid, _) in snap.items():
        children.setdefault(ppid, []).append(pid)
    # Walk descendants of all excluded PIDs so we never touch our own core/UI children.
    stack = list(excluded)
    while stack:
        cur = stack.pop()
        for child in children.get(cur, ()):
            if child not in excluded:
                excluded.add(child)
                stack.append(child)
    return excluded


def inspect_port(port, exclude_pids=()):
    """Inspect who is occupying `port`. Returns None if free or only occupied by HarborWing."""
    if not b.WINDOWS or not port:
        return None
    port = int(port)
    raw_pids = _win_port_pids(port)
    if not raw_pids:
        return None
    snap = _win_process_snapshot()
    excluded = _own_pid_tree(snap, exclude_pids)
    listeners = sorted(p for p in raw_pids if p not in excluded)
    if not listeners:
        return None

    # Resolve listening processes and walk up to 2 parents to find a known proxy GUI watchdog.
    gui_pids = []
    core_pids = []
    unknown_names = []
    app_label = ""
    seen = set()

    children_map = {}
    for pid, (ppid, _) in snap.items():
        children_map.setdefault(ppid, []).append(pid)

    def name_of(pid):
        info = snap.get(pid)
        return (info[1] if info else "") or _query_exe_name(pid)

    for pid in listeners:
        exe = name_of(pid)
        low = exe.lower()
        if low in ALL_KNOWN:
            if low in KNOWN_GUIS:
                if pid not in seen:
                    gui_pids.append((pid, exe))
                    seen.add(pid)
                app_label = app_label or KNOWN_GUIS[low]
            else:
                if pid not in seen:
                    core_pids.append((pid, exe))
                    seen.add(pid)
                app_label = app_label or KNOWN_CORES[low]
            # Walk up to 2 ancestor levels to locate the parent GUI wrapper (e.g. FlClash.exe -> FlClashCore.exe).
            cur = pid
            for _ in range(2):
                parent = snap.get(cur, (0, ""))[0]
                if not parent or parent in excluded or parent == cur:
                    break
                pexe = name_of(parent)
                plow = pexe.lower()
                if plow in KNOWN_GUIS:
                    if parent not in seen:
                        gui_pids.append((parent, pexe))
                        seen.add(parent)
                    app_label = KNOWN_GUIS[plow]
                    # Also include sibling known-core children of that GUI so nothing respawns.
                    for child in children_map.get(parent, ()):
                        if child not in seen and child not in excluded:
                            cexe = name_of(child)
                            if cexe.lower() in KNOWN_CORES:
                                core_pids.append((child, cexe))
                                seen.add(child)
                    break
                cur = parent
        else:
            unknown_names.append(exe or f"PID {pid}")

    if unknown_names and not (gui_pids or core_pids):
        first = unknown_names[0]
        return {
            "port": port,
            "app": first,
            "names": sorted(set(unknown_names)),
            "pids": [],
            "stoppable": False,
            "reason": f"端口 {port} 被 {first}（非已知代理软件）占用，安全起见不自动关闭",
        }

    # If a known core belongs to a specific proxy client (e.g. FlClashCore.exe -> FlClash,
    # verge-mihomo.exe -> Clash Verge) and was detached or launched via a helper/service,
    # also include that client's running GUI wrapper(s) so its watchdog cannot respawn the core.
    if app_label and core_pids:
        for spid, (_, sexe) in sorted(snap.items()):
            if spid in seen or spid in excluded:
                continue
            if KNOWN_GUIS.get(sexe.lower()) == app_label:
                gui_pids.append((spid, sexe))
                seen.add(spid)

    # Order: parent GUI first (prevents watchdog respawn), then proxy core(s).
    ordered = gui_pids + core_pids
    names = []
    for _, exe in ordered:
        if exe not in names:
            names.append(exe)
    return {
        "port": port,
        "app": app_label or (names[0] if names else "其他代理"),
        "names": names,
        "pids": [pid for pid, _ in ordered],
        "stoppable": bool(ordered),
        "reason": "",
    }


def _terminate_pid(pid, wait_ms=1500):
    """Terminate a single Windows process cleanly. Returns ('ok'|'gone'|'denied'|'error')."""
    kernel = ct.windll.kernel32
    kernel.OpenProcess.restype = ct.c_void_p
    h = kernel.OpenProcess(_PROCESS_TERMINATE | _SYNCHRONIZE, False, int(pid))
    if not h:
        err = ct.get_last_error() or kernel.GetLastError()
        if err == 5:
            return "denied"
        if err == 87:
            return "gone"
        return "error"
    try:
        if not kernel.TerminateProcess(ct.c_void_p(h), 0):
            err = kernel.GetLastError()
            if err == 5:
                return "denied"
        kernel.WaitForSingleObject(ct.c_void_p(h), int(wait_ms))
        return "ok"
    finally:
        kernel.CloseHandle(ct.c_void_p(h))


def stop_occupant(port, exclude_pids=(), timeout=3.5, *, expected_app=None):
    """Stop the known proxy client & core occupying `port` and wait until `port` is released."""
    if not b.WINDOWS:
        raise RuntimeError("当前平台不支持自动关闭占用端口的其他代理进程")
    port = int(port)
    info = inspect_port(port, exclude_pids=exclude_pids)
    if not info:
        return {"ok": True, "port": port, "app": "", "stopped": []}
    if expected_app and expected_app != info["app"]:
        raise RuntimeError("端口占用已变化，请重新确认接管")
    if not info["stoppable"]:
        raise RuntimeError(info["reason"] or f"端口 {port} 被非已知代理进程占用，无法自动关闭")

    stopped = []
    denied = []
    for pid, exe in zip(info["pids"], info["names"] + [info["names"][-1]] * len(info["pids"])):
        status = _terminate_pid(pid)
        if status == "denied":
            denied.append(exe)
        elif status == "ok":
            if exe not in stopped:
                stopped.append(exe)

    if denied and not stopped:
        raise RuntimeError(
            f"原代理进程（{'、'.join(sorted(set(denied)))}）以管理员权限运行，普通权限无法关闭。"
            "请先在系统托盘右键退出原软件，再点击重试接管。"
        )

    deadline = time.monotonic() + max(0.5, float(timeout))
    while time.monotonic() < deadline:
        if not inherit._port_in_use(port):
            return {"ok": True, "port": port, "app": info["app"], "stopped": stopped}
        # In case a watchdog spawned a fresh core right before the GUI died, stop it once more.
        again = inspect_port(port, exclude_pids=exclude_pids)
        if again and again["stoppable"] and again["app"] == info["app"]:
            for pid in again["pids"]:
                if _terminate_pid(pid, wait_ms=800) == "denied":
                    raise RuntimeError(
                        f"原代理内核以管理员权限运行，普通权限无法关闭。请先在系统托盘退出 {info['app']} 后重试。"
                    )
        time.sleep(0.12)

    if denied:
        raise RuntimeError(
            f"部分原代理进程（{'、'.join(sorted(set(denied)))}）需要管理员权限才能关闭，端口 {port} 仍被占用。"
        )
    raise RuntimeError(f"已尝试关闭 {info['app']}，但端口 {port} 在 {timeout:.1f} 秒内仍未释放，请先手动退出原代理软件。")
