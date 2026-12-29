"""Noise-resistant interleaved paired benchmark for Stage 4 protocols:
VLESS Reality (+ Vision plain TCP & inner TLS 1.3 splice) and Hysteria2 (+ Salamander TCP & UDP).

Rotates Rust vs Mihomo order per round and computes paired per-round ratios to reduce order bias.
The measured speed still depends on host load. Runs entirely on 127.0.0.1 with ephemeral keys/certs.
"""
import asyncio as aio
import contextlib
import ctypes as ct
import json
import os
import socket
import ssl
import statistics
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "tests"))

import bridge
import cores
from test_phase4 import _UdpEcho, _gen_cert_and_key, _gen_reality_keypair, _start_tls_echo_thread


PAYLOAD_MIB = int(os.environ.get("HW_BENCH_MIB", "8"))
if not 1 <= PAYLOAD_MIB <= 128:
    raise ValueError("HW_BENCH_MIB must be in 1..128")


class _PROCESS_MEMORY_COUNTERS_EX(ct.Structure):
    _fields_ = [
        ("cb", ct.c_ulong),
        ("PageFaultCount", ct.c_ulong),
        ("PeakWorkingSetSize", ct.c_size_t),
        ("WorkingSetSize", ct.c_size_t),
        ("QuotaPeakPagedPoolUsage", ct.c_size_t),
        ("QuotaPagedPoolUsage", ct.c_size_t),
        ("QuotaPeakNonPagedPoolUsage", ct.c_size_t),
        ("QuotaNonPagedPoolUsage", ct.c_size_t),
        ("PagefileUsage", ct.c_size_t),
        ("PeakPagefileUsage", ct.c_size_t),
        ("PrivateUsage", ct.c_size_t),
    ]


def proc_cpu_ms(pid):
    """User plus kernel CPU time for a single client process, excluding the peer."""
    if not bridge.WINDOWS:
        return None
    kernel = ct.windll.kernel32
    handle = kernel.OpenProcess(0x1000, False, pid)
    if not handle:
        return None
    try:
        times = [ct.c_ulonglong() for _ in range(4)]
        if kernel.GetProcessTimes(handle, *(ct.byref(x) for x in times)):
            return (times[2].value + times[3].value) / 10000
    finally:
        kernel.CloseHandle(handle)
    return None


def proc_memory_mib(pid):
    if not bridge.WINDOWS:
        return None, None
    PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
    PROCESS_VM_READ = 0x0010
    h = ct.windll.kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ, False, pid)
    if not h:
        return None, None
    try:
        pmc = _PROCESS_MEMORY_COUNTERS_EX()
        pmc.cb = ct.sizeof(pmc)
        if ct.windll.psapi.GetProcessMemoryInfo(h, ct.byref(pmc), pmc.cb):
            return pmc.WorkingSetSize / (1024 * 1024), pmc.PrivateUsage / (1024 * 1024)
        return None, None
    finally:
        ct.windll.kernel32.CloseHandle(h)


async def tcp_throughput_mib_s(proxy_port, target_port, total_bytes):
    payload = os.urandom(total_bytes)
    r, w = await aio.open_connection("127.0.0.1", proxy_port)
    try:
        w.write(
            f"CONNECT 127.0.0.1:{target_port} HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{target_port}\r\n\r\n".encode()
        )
        await w.drain()
        hdr = await r.readuntil(b"\r\n\r\n")
        if b"200" not in hdr.splitlines()[0]:
            raise RuntimeError(f"bad connect: {hdr[:64]!r}")

        t0 = time.perf_counter()

        async def sender():
            for offset in range(0, total_bytes, 65536):
                w.write(payload[offset:offset + 65536])
                await w.drain()

        async def receiver():
            got = 0
            while got < total_bytes:
                data = await r.read(min(65536, total_bytes - got))
                if not data:
                    raise RuntimeError(f"short read {got} != {total_bytes}")
                if data != payload[got:got+len(data)]:
                    raise ValueError("echo bytes differ")
                got += len(data)

        async with aio.timeout(15), aio.TaskGroup() as group:
            group.create_task(sender())
            group.create_task(receiver())
        dt = time.perf_counter() - t0
        return (total_bytes / (1024 * 1024)) / dt
    finally:
        w.close()
        with contextlib.suppress(ConnectionError):
            await w.wait_closed()


async def inner_tls_throughput_mib_s(proxy_port, tls_port, cert_path, total_bytes):
    payload = os.urandom(total_bytes)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_verify_locations(cafile=cert_path)
    r, w = await aio.open_connection("127.0.0.1", proxy_port)
    try:
        w.write(
            f"CONNECT 127.0.0.1:{tls_port} HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{tls_port}\r\n\r\n".encode()
        )
        await w.drain()
        hdr = await r.readuntil(b"\r\n\r\n")
        if b"200" not in hdr.splitlines()[0]:
            raise RuntimeError(f"bad connect: {hdr[:64]!r}")
        await w.start_tls(ctx, server_hostname="localhost")

        t0 = time.perf_counter()

        async def sender():
            for offset in range(0, total_bytes, 32768):
                w.write(payload[offset:offset + 32768])
                await w.drain()

        async def receiver():
            got = 0
            while got < total_bytes:
                data = await r.read(min(65536, total_bytes - got))
                if not data:
                    raise RuntimeError(f"tls short read {got} != {total_bytes}")
                if data != payload[got:got+len(data)]:
                    raise ValueError("echo bytes differ")
                got += len(data)

        async with aio.timeout(15), aio.TaskGroup() as group:
            group.create_task(sender())
            group.create_task(receiver())
        dt = time.perf_counter() - t0
        return (total_bytes / (1024 * 1024)) / dt
    finally:
        w.close()
        with contextlib.suppress(ConnectionError):
            await w.wait_closed()


async def udp_ping_stats(proxy_port, udp_port, count=80):
    r, w = await aio.open_connection("127.0.0.1", proxy_port)
    try:
        w.write(b"\x05\x01\x00")
        await w.drain()
        await r.readexactly(2)
        w.write(b"\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00")
        await w.drain()
        rep = await r.readexactly(10)
        relay_port = struct.unpack("!H", rep[8:10])[0]

        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setblocking(False)
        sock.bind(("127.0.0.1", 0))
        loop = aio.get_running_loop()
        hdr = b"\x00\x00\x00\x01\x7f\x00\x00\x01" + struct.pack("!H", udp_port)
        body = b"P" * 512
        rtts = []
        lost = 0
        try:
            for i in range(count):
                payload = struct.pack("!I", i) + body
                t0 = time.perf_counter()
                await loop.sock_sendto(sock, hdr + payload, ("127.0.0.1", relay_port))
                try:
                    raw = await aio.wait_for(loop.sock_recv(sock, 4096), timeout=1.0)
                    if raw[10:] == payload:
                        rtts.append((time.perf_counter() - t0) * 1000.0)
                    else:
                        lost += 1
                except TimeoutError:
                    lost += 1
        finally:
            sock.close()
        return {
            "median_ms": round(statistics.median(rtts), 3) if rtts else None,
            "p95_ms": round(sorted(rtts)[int(len(rtts) * 0.95)], 3) if rtts else None,
            "lost": lost,
            "total": count,
        }
    finally:
        w.close()
        with contextlib.suppress(ConnectionError):
            await w.wait_closed()


async def start_engine(engine, node):
    port = bridge.freeport()
    cfg = bridge.config([node], 0, port, "PROXY", "")
    core = cores.create(engine)
    await core.start(cfg)
    return core, port


async def check_half_close(node, dest, size):
    """Measure bytes returned after client write_eof, outside the timed throughput tests."""
    payload = os.urandom(size)
    for engine in ("rust", "mihomo"):
        core, port = await start_engine(engine, node)
        try:
            for trial in range(3):
                reader, writer = await aio.open_connection("127.0.0.1", port)
                got = sent = 0
                outcome = "complete"
                half_closed = False
                try:
                    async with aio.timeout(12):
                        addr = f"127.0.0.1:{dest}"
                        writer.write(f"CONNECT {addr} HTTP/1.1\r\nHost: {addr}\r\n\r\n".encode())
                        if b" 200 " not in await reader.readuntil(b"\r\n\r\n"):
                            raise RuntimeError("CONNECT failed")
                        async def upload():
                            nonlocal sent, half_closed
                            while sent < size:
                                piece = payload[sent:sent+65536]
                                writer.write(piece)
                                await writer.drain()
                                sent += len(piece)
                            writer.write_eof()
                            half_closed = True
                        async def download():
                            nonlocal got, outcome
                            while got < size:
                                part = await reader.read(65536)
                                if not part:
                                    outcome = "early_eof"
                                    break
                                if part != payload[got:got+len(part)]:
                                    outcome = "mismatch"
                                    break
                                got += len(part)
                        async with aio.TaskGroup() as group:
                            group.create_task(upload())
                            group.create_task(download())
                except (OSError, aio.IncompleteReadError, ExceptionGroup) as exc:
                    outcome = type(exc).__name__
                finally:
                    writer.close()
                    with contextlib.suppress(ConnectionError):
                        await writer.wait_closed()
                print(json.dumps(dict(label="hy2_half_close", engine=engine, trial=trial,
                                      sent=sent, received=got, half_closed=half_closed,
                                      missing=size-got, outcome=outcome)),flush=True)
        finally:
            await core.stop()


async def run_paired(label, node, fn, rounds=7):
    if "--hy2-only" in sys.argv and not label.startswith("hysteria2"):
        return None
    rounds=int(os.getenv("HW_BENCH_ROUNDS",rounds))
    rust_core, rust_port = await start_engine("rust", node)
    mihomo_core, mihomo_port = await start_engine("mihomo", node)
    try:
        # Warmup 1 call each
        await fn(rust_port)
        await fn(mihomo_port)
        clients = {"rust": rust_core.proc.pid, "mihomo": mihomo_core.proc.pid}
        before = {key: proc_cpu_ms(pid) for key, pid in clients.items()}
        r_vals, m_vals, ratios = [], [], []
        for idx in range(rounds):
            if idx % 2 == 0:
                rv = await fn(rust_port)
                mv = await fn(mihomo_port)
            else:
                mv = await fn(mihomo_port)
                rv = await fn(rust_port)
            r_vals.append(rv)
            m_vals.append(mv)
            if mv > 0:
                ratios.append(rv / mv)
            await aio.sleep(0.12)
        r_ws, r_priv = proc_memory_mib(rust_core.proc.pid)
        m_ws, m_priv = proc_memory_mib(mihomo_core.proc.pid)
        res = {
            "label": label,
            "rounds": rounds,
            "rust_wins": sum(a>b for a,b in zip(r_vals,m_vals)),
            "pairs": [[round(a,3),round(b,3)] for a,b in zip(r_vals,m_vals)],
            "rust_median_mib_s": round(statistics.median(r_vals), 2),
            "mihomo_median_mib_s": round(statistics.median(m_vals), 2),
            "paired_ratio_median": round(statistics.median(ratios), 3),
            "rust_ws_mib": round(r_ws, 2) if r_ws else None,
            "rust_priv_mib": round(r_priv, 2) if r_priv else None,
            "mihomo_ws_mib": round(m_ws, 2) if m_ws else None,
            "mihomo_priv_mib": round(m_priv, 2) if m_priv else None,
        }
        for key, pid in clients.items():
            after = proc_cpu_ms(pid)
            if before[key] is not None and after is not None:
                res[key + "_cpu_ms_per_mib"] = round((after - before[key]) / (rounds * PAYLOAD_MIB), 3)
        print(json.dumps(res, ensure_ascii=False), flush=True)
        return res
    finally:
        await rust_core.stop()
        await mihomo_core.stop()


async def main():
    tmp = tempfile.TemporaryDirectory()
    try:
        cert, key, fp_hex = _gen_cert_and_key(tmp.name)
        priv, pub = _gen_reality_keypair()
        uid = "00000000-0000-4000-8000-000000000001"
        sid = "0123456789abcdef"

        async def tcp_echo(reader, writer):
            try:
                while data := await reader.read(65536):
                    writer.write(data)
                    await writer.drain()
            except ConnectionError:
                pass
            finally:
                writer.close()

        echo_srv = await aio.start_server(tcp_echo, "127.0.0.1", 0)
        echo_port = echo_srv.sockets[0].getsockname()[1]

        loop = aio.get_running_loop()
        udp_transport, _ = await loop.create_datagram_endpoint(_UdpEcho, local_addr=("127.0.0.1", 0))
        udp_port = udp_transport.get_extra_info("sockname")[1]

        tls_srv, tls_port = _start_tls_echo_thread(cert, key)

        p_rl = bridge.freeport()
        p_hy2 = bridge.freeport()
        p_hy2_s = bridge.freeport()

        srv_cfg = {
            "mode": "rule",
            "log-level": "error",
            "listeners": [
                {
                    "name": "rl-vision",
                    "type": "vless",
                    "listen": "127.0.0.1",
                    "port": p_rl,
                    "users": [{"username": "u1", "uuid": uid, "flow": "xtls-rprx-vision"}],
                    "reality-config": {
                        "dest": f"127.0.0.1:{tls_port}",
                        "private-key": priv,
                        "short-id": [sid],
                        "server-names": ["localhost"],
                    },
                },
                {
                    "name": "hy2-plain",
                    "type": "hysteria2",
                    "listen": "127.0.0.1",
                    "port": p_hy2,
                    "users": {"u1": "hy2-bench-pass"},
                    "certificate": "cert.pem",
                    "private-key": "key.pem",
                    "udp": True,
                },
                {
                    "name": "hy2-sala",
                    "type": "hysteria2",
                    "listen": "127.0.0.1",
                    "port": p_hy2_s,
                    "users": {"u1": "hy2-bench-pass"},
                    "certificate": "cert.pem",
                    "private-key": "key.pem",
                    "obfs": "salamander",
                    "obfs-password": "salamander-bench-key",
                    "udp": True,
                },
            ],
            "rules": ["MATCH,DIRECT"],
        }
        cfg_path = Path(tmp.name) / "srv.yaml"
        cfg_path.write_text(yaml.safe_dump(srv_cfg), encoding="utf-8")
        srv_proc = subprocess.Popen(
            [str(bridge.binary()), "-d", tmp.name, "-f", str(cfg_path)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            creationflags=subprocess.CREATE_NO_WINDOW if bridge.WINDOWS else 0,
        )
        try:
            deadline = time.monotonic() + 5.0
            while time.monotonic() < deadline:
                try:
                    s = socket.create_connection(("127.0.0.1", p_rl), timeout=0.2)
                    s.close()
                    break
                except OSError:
                    await aio.sleep(0.05)

            node_rl = {
                "type": "vless",
                "name": "RL-Vision",
                "server": "127.0.0.1",
                "port": p_rl,
                "uuid": uid,
                "tls": True,
                "udp": True,
                "servername": "localhost",
                "flow": "xtls-rprx-vision",
                "client-fingerprint": "chrome",
                "reality-opts": {"public-key": pub, "short-id": sid},
            }
            node_hy2 = {
                "type": "hysteria2",
                "name": "HY2-Plain",
                "server": "127.0.0.1",
                "port": p_hy2,
                "password": "hy2-bench-pass",
                "sni": "localhost",
                "fingerprint": fp_hex,
                "udp": True,
            }
            node_hy2_s = {
                "type": "hysteria2",
                "name": "HY2-Sala",
                "server": "127.0.0.1",
                "port": p_hy2_s,
                "password": "hy2-bench-pass",
                "sni": "localhost",
                "fingerprint": fp_hex,
                "obfs": "salamander",
                "obfs-password": "salamander-bench-key",
                "udp": True,
            }

            size = PAYLOAD_MIB * 1024 * 1024
            results = []
            results.append(await run_paired(
                f"vless_reality_vision_tcp_{PAYLOAD_MIB}m",
                node_rl,
                lambda p: tcp_throughput_mib_s(p, echo_port, size),
            ))
            results.append(await run_paired(
                f"vless_reality_vision_inner_tls13_{PAYLOAD_MIB}m",
                node_rl,
                lambda p: inner_tls_throughput_mib_s(p, tls_port, cert, size),
            ))
            results.append(await run_paired(
                f"hysteria2_plain_tcp_{PAYLOAD_MIB}m",
                node_hy2,
                lambda p: tcp_throughput_mib_s(p, echo_port, size),
            ))
            results.append(await run_paired(
                f"hysteria2_salamander_tcp_{PAYLOAD_MIB}m",
                node_hy2_s,
                lambda p: tcp_throughput_mib_s(p, echo_port, size),
            ))

            if "--half-close" in sys.argv:
                await check_half_close(node_hy2, echo_port, size)

            # Hysteria2 Salamander UDP latency & loss check
            rc, rp = await start_engine("rust", node_hy2_s)
            mc, mp = await start_engine("mihomo", node_hy2_s)
            try:
                r_udp = await udp_ping_stats(rp, udp_port, 100)
                m_udp = await udp_ping_stats(mp, udp_port, 100)
                udp_summary = {"label": "hysteria2_salamander_udp_100pkt", "rust": r_udp, "mihomo": m_udp}
                print(json.dumps(udp_summary, ensure_ascii=False), flush=True)
            finally:
                await rc.stop()
                await mc.stop()

            rust_size = Path(cores.rust_binary()).stat().st_size / (1024 * 1024)
            mihomo_size = Path(bridge.binary()).stat().st_size / (1024 * 1024)
            print(json.dumps({
                "binary_mib": {"rust": round(rust_size, 2), "mihomo": round(mihomo_size, 2)}
            }), flush=True)
        finally:
            srv_proc.terminate()
            srv_proc.wait(timeout=3)
            echo_srv.close()
            udp_transport.close()
            tls_srv.close()
    finally:
        tmp.cleanup()


if __name__ == "__main__":
    aio.run(main())
