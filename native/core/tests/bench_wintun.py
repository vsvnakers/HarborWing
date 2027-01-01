"""Isolated native Windows TUN DNS load. Requires psutil, a trusted launcher
DLL selected by HARBORWING_WINTUN and permission to create a temporary adapter.
No default routes, system DNS settings or external resolvers are used.
"""
import argparse
import ctypes
import ipaddress
import json
import math
import os
import socket
import subprocess
import sys
import time
import uuid
from contextlib import contextmanager
from pathlib import Path

import psutil

LOCAL = "172.19.0.1"
PEER = "172.19.0.2"
PREFIXES = [ipaddress.ip_network("172.19.0.0/30"), ipaddress.ip_network("fdfe:dcba:9876::/126")]
QUESTION = b"\x01\0\0\x01" + bytes(6) + b"\x04host\x04test\0\0\x01\0\x01"


def preflight():
    if sys.platform != "win32":
        raise SystemExit("Windows required")
    dll = Path(os.environ.get("HARBORWING_WINTUN", ""))
    problems = []
    if not (dll.is_absolute() and dll.name == "wintun.dll" and dll.is_file()):
        problems.append("launcher DLL unavailable")
    if not ctypes.windll.shell32.IsUserAnAdmin():
        problems.append("administrator token unavailable")
    if problems:
        raise SystemExit(", ".join(problems))
    for addresses in psutil.net_if_addrs().values():
        for entry in addresses:
            if entry.family in (socket.AF_INET, socket.AF_INET6):
                ip = ipaddress.ip_address(entry.address.split("%")[0])
                if any(ip in net for net in PREFIXES):
                    raise SystemExit("test subnet in use")


def adapter_index(alias):
    api = ctypes.windll.iphlpapi
    luid = ctypes.c_uint64()
    idx = ctypes.c_uint32()
    if api.ConvertInterfaceAliasToLuid(ctypes.c_wchar_p(alias), ctypes.byref(luid)):
        return None
    if api.ConvertInterfaceLuidToIndex(ctypes.byref(luid), ctypes.byref(idx)):
        return None
    return idx.value or None


@contextmanager
def native(binary):
    preflight()
    alias = "HW-Test-" + uuid.uuid4().hex[:12]
    cfg = {"proxies": [], "rules": ["MATCH,DIRECT"],
           "tun": {"enable": True, "device": alias, "auto-route": False, "dns-hijack": True},
           "dns": {"enable": True, "enhanced-mode": "fake-ip"}}
    with subprocess.Popen([str(binary.resolve())], stdin=subprocess.PIPE,
                          stdout=subprocess.PIPE) as child:
        try:
            child.stdin.write(json.dumps(cfg).encode() + b"\n")
            child.stdin.flush()
            if not json.loads(child.stdout.readline())["result"]["ready"]:
                raise RuntimeError("native adapter startup failed")
            for _ in range(100):
                idx = adapter_index(alias)
                if idx and any(a.address == LOCAL for a in psutil.net_if_addrs().get(alias, [])):
                    break
                time.sleep(0.05)
            else:
                raise RuntimeError("test adapter address unavailable")
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                # IP_UNICAST_IF uses the interface index in network byte order.
                sock.setsockopt(socket.IPPROTO_IP, 31, idx.to_bytes(4, "big"))
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 << 20)
                sock.bind((LOCAL, 0))
                sock.connect((PEER, 53))
                yield sock, psutil.Process(child.pid)
        finally:
            child.stdin.close()
            try:
                child.wait(timeout=10)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()
                raise
    for _ in range(100):
        if not adapter_index(alias):
            return
        time.sleep(0.05)
    raise RuntimeError("test adapter did not close")


def measure(sock, proc, n, rounds):
    latencies = []
    late = 0
    elapsed = 0
    for r in range(rounds):
        start = time.perf_counter_ns()
        pending = {}
        for i in range(n):
            key = (r*n+i).to_bytes(2, "big")
            pending[key] = time.perf_counter_ns()
            sock.send(key + QUESTION)
        while pending:
            left = 1 - (time.perf_counter_ns() - start) / 1e9
            if left <= 0:
                break
            sock.settimeout(left)
            try:
                reply = sock.recv(4096)
            except TimeoutError:
                break
            now = time.perf_counter_ns()
            if reply[:2] not in pending:
                late += 1
                continue
            if (len(reply) != 18 + len(QUESTION) or reply[2:8] != b"\x81\x80\0\x01\0\x01"
                    or reply[12:-16] != QUESTION[10:] or reply[-4:-2] != bytes([198, 18])):
                raise ValueError("unexpected DNS reply")
            latencies.append((now - pending.pop(reply[:2])) / 1e6)
        elapsed += time.perf_counter_ns() - start
    latencies.sort()
    pct = [latencies[math.ceil(p*len(latencies)/100)-1] for p in (50, 95, 99)] if latencies else None
    return dict(n=n, rounds=rounds, received=len(latencies), missing=n*rounds-len(latencies),
                unmatched=late, p50_p95_p99_ms=pct, qps=round(len(latencies)*1e9/elapsed),
                peak_mib=round(proc.memory_info().peak_wset/2**20, 2))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--core", type=Path, required=True)
    parser.add_argument("--rounds", type=int, default=24, choices=range(1, 64))
    args = parser.parse_args()
    for n in (64, 256, 512, 1024):
        with native(args.core) as (sock, proc):
            print(json.dumps(measure(sock, proc, n, args.rounds)), flush=True)


if __name__ == "__main__":
    main()

