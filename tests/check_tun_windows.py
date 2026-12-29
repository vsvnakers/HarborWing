"""Opt-in Wintun integration check for an isolated Windows test VM only.

Default mode reports capabilities without loading a DLL or modifying routes.
Live mode never installs split/default routes, never changes the system proxy,
and sends one synthetic DNS name only to the test adapter's connected peer.
"""
import argparse
import ctypes
import asyncio
import json
import secrets
import socket
import struct

import bridge
import cores


def adapter_index(name):
    api=ctypes.windll.iphlpapi
    luid=ctypes.c_ulonglong()
    index=ctypes.c_ulong()
    if api.ConvertInterfaceAliasToLuid(ctypes.c_wchar_p(name),ctypes.byref(luid)):
        return None
    if api.ConvertInterfaceLuidToIndex(ctypes.byref(luid),ctypes.byref(index)):
        return None
    return index.value


def assigned(ip):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        try:
            sock.bind((ip, 0))
            return True
        except OSError:
            return False


async def wait_address(ip, wanted):
    async with asyncio.timeout(8):
        while assigned(ip) != wanted:
            await asyncio.sleep(.1)


async def verify():
    if not bridge.WINDOWS or not cores.platform_status()["admin"] or not cores.wintun_binary():
        raise RuntimeError("Need Windows admin and a trusted Wintun DLL")
    ip = "172.19.0.1"
    if assigned(ip):
        raise RuntimeError("Test address already assigned, refusing to modify it")
    name = "HW-Lab-" + secrets.token_hex(5)
    if adapter_index(name):
        raise RuntimeError("Adapter name collision")
    cfg = bridge.config([], 0, 0, "BLOCK", "DIRECT tun-check.example", tun=True)
    cfg["tun"].update({"auto-route": False, "device": name})
    core = cores.RustCore()
    try:
        await core.start(cfg)
        await wait_address(ip, True)
        index=adapter_index(name)
        if not index:
            raise RuntimeError("Expected Wintun interface was not found")
        metrics = (await core.metrics())["tun"]
        if not metrics["enabled"] or metrics["outboundIf"] != 0:
            raise RuntimeError("Expected adapter without automatic routes")
        txid = secrets.token_bytes(2)
        query = txid + struct.pack("!5H", 256, 1, 0, 0, 0) + b"\x09tun-check\x07example\x00\x00\x01\x00\x01"
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.setsockopt(socket.IPPROTO_IP, 31, struct.pack("!I",index))  # IP_UNICAST_IF
            sock.bind((ip, 0))
            sock.setblocking(False)
            sock.connect(("172.19.0.2", 53))
            loop = asyncio.get_running_loop()
            async with asyncio.timeout(5):
                await loop.sock_sendall(sock, query)
                answer = await loop.sock_recv(sock, 4096)
            if (len(answer)<12 or answer[:2]!=txid or answer[3]&15 or
                    answer[6:8]!=b"\x00\x01" or answer[-4:-2]!=b"\xc6\x12"):
                raise RuntimeError("Unexpected Fake-IP response")
    finally:
        await core.stop()
        await wait_address(ip, False)
        async with asyncio.timeout(8):
            while adapter_index(name): await asyncio.sleep(.1)
    print("PASS: Wintun adapter, on-link DNS, Fake-IP and address teardown")


if __name__=="__main__":
    parser=argparse.ArgumentParser()
    parser.add_argument("--isolated-vm", action="store_true",
                        help="Create a temporary adapter in an isolated VM with unused 172.19.0.0/30 and fdfe:dcba:9876::/126")
    args=parser.parse_args()
    print(json.dumps(cores.platform_status()))
    if args.isolated_vm:
        asyncio.run(verify())
