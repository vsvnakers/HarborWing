"""Reproducible loopback benchmark & durability comparison: HarborWing Core vs Mihomo.

All traffic stays on 127.0.0.1 with ephemeral per-run credentials. No external servers.
Run with:
    $env:PYTHONPATH = "$PWD\\src"; python tests/bench_cores.py
"""
import asyncio as aio
import ctypes as ct
import json
import os
from pathlib import Path
import secrets
import socket
import statistics
import struct
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "tests"))

import bridge
import cores
from phase2_lab import HOST, client, connect, datagram, dns_config, lab, peer, query, relay


class PROCESS_MEMORY_COUNTERS_EX(ct.Structure):
    _fields_ = [
        ("cb", ct.c_uint32),
        ("PageFaultCount", ct.c_uint32),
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


def process_memory_mib(pid):
    """Return RSS and private MiB. Private memory is only measured on Windows."""
    if pid and os.name == "posix":
        try:
            rss = subprocess.check_output(["ps", "-o", "rss=", "-p", str(pid)])
            return int(rss) / 1024, 0.0
        except (ValueError, OSError, subprocess.CalledProcessError):
            return 0.0, 0.0
    if not pid or os.name != "nt":
        return 0.0, 0.0
    kernel = ct.windll.kernel32
    psapi = ct.windll.psapi
    kernel.OpenProcess.restype = ct.c_void_p
    h = ct.c_void_p(kernel.OpenProcess(0x0410, False, pid))
    if not h:
        return 0.0, 0.0
    try:
        pmc = PROCESS_MEMORY_COUNTERS_EX()
        pmc.cb = ct.sizeof(pmc)
        if psapi.GetProcessMemoryInfo(h, ct.byref(pmc), pmc.cb):
            return pmc.WorkingSetSize / (1024 * 1024), pmc.PrivateUsage / (1024 * 1024)
        return 0.0, 0.0
    finally:
        kernel.CloseHandle(h)


def percentile(samples, p):
    if not samples:
        return 0.0
    ordered = sorted(samples)
    idx = min(len(ordered) - 1, max(0, int(round((len(ordered) - 1) * p / 100.0))))
    return ordered[idx]


async def bench_startup_and_idle():
    out = {}
    for engine in ("rust", "mihomo"):
        starts = []
        ws_vals = []
        priv_vals = []
        for _ in range(3):
            port = bridge.freeport()
            cfg = bridge.config([], 0, port, "DIRECT", "")
            core = cores.create(engine)
            t0 = time.perf_counter()
            await core.start(cfg)
            starts.append((time.perf_counter() - t0) * 1000.0)
            await aio.sleep(0.05)
            ws, priv = process_memory_mib(core.proc.pid)
            ws_vals.append(ws)
            priv_vals.append(priv)
            await core.stop()
        bin_path = cores.rust_binary() if engine == "rust" else Path(bridge.binary())
        out[engine] = {
            "binary_mib": round(bin_path.stat().st_size / (1024 * 1024), 2),
            "startup_ms": round(statistics.mean(starts), 1),
            "idle_ws_mib": round(statistics.mean(ws_vals), 2),
            "idle_priv_mib": round(statistics.mean(priv_vals), 2),
        }
    return out


async def measure_tcp_throughput(port, dest, total_bytes=16 * 1024 * 1024, chunk=65536):
    payload = secrets.token_bytes(chunk)
    chunks = total_bytes // chunk
    async with connect(port, dest) as (r, w):
        t0 = time.perf_counter()

        async def sender():
            for _ in range(chunks):
                w.write(payload)
                await w.drain()

        async def receiver():
            for _ in range(chunks):
                if await r.readexactly(chunk) != payload:
                    raise ValueError("TCP payload mismatch")

        tasks = [aio.create_task(sender()),aio.create_task(receiver())]
        try:
            await aio.gather(*tasks)
        finally:
            for task in tasks:
                task.cancel()
            await aio.gather(*tasks,return_exceptions=True)
        dt = time.perf_counter() - t0
    # Bidirectional echo: total_bytes sent + total_bytes received = 2x data transferred through proxy
    return round((chunks * chunk) / (1024 * 1024) / dt, 1)


async def bench_protocols(tcp_port, udp_port):
    matrix = [
        ("direct", None, "tcp", ("rust", "mihomo")),
        ("ss-aes256", "aes-256-gcm", "tcp", ("rust", "mihomo")),
        ("ss-2022-128", "2022-blake3-aes-128-gcm", "tcp", ("rust", "mihomo")),
        ("vmess-aes128", "aes-128-gcm", "tcp", ("rust", "mihomo")),
        ("vmess-ws", "aes-128-gcm", "ws", ("rust", "mihomo")),
        ("vless", None, "tcp", ("rust", "mihomo")),
        ("trojan", None, "tcp", ("rust",)),
    ]
    kind_map = {
        "direct": "direct",
        "ss-aes256": "ss",
        "ss-2022-128": "ss",
        "vmess-aes128": "vmess",
        "vmess-ws": "vmess",
        "vless": "vless",
        "trojan": "trojan",
    }
    results = {}
    for index,(label, cipher, net, engines) in enumerate(matrix):
        if index % 2: engines = engines[::-1]
        results[label] = {}
        async with peer(kind_map[label], cipher, network=net) as (nodes, _):
            for engine in engines:
                async with client(engine, nodes) as (port, core):
                    # Warm up
                    async with connect(port, tcp_port) as (r, w):
                        w.write(b"warmup")
                        await w.drain()
                        await r.readexactly(6)
                    samples, failures = [], []
                    print(label,engine,file=sys.stderr,flush=True)
                    for _ in range(3):
                        try:
                            async with aio.timeout(10):
                                samples.append(await measure_tcp_throughput(port, tcp_port, total_bytes=12 * 1024 * 1024))
                        except (ValueError, OSError, aio.IncompleteReadError) as exc:
                            failures.append(type(exc).__name__)
                            print(label, engine, type(exc).__name__,file=sys.stderr,flush=True)
                    mib_s = statistics.median(samples) if not failures else None

                    # UDP benchmark: 200 sequential 1200B echo round-trips
                    udp_ok = 0
                    udp_rtts = []
                    async with relay(port) as sock:
                        body = secrets.token_bytes(1200)
                        loop = aio.get_running_loop()
                        prefix = bytes([0, 0, 0, 1]) + socket.inet_aton(HOST) + struct.pack("!H", udp_port)
                        t_udp0 = time.perf_counter()
                        for seq in range(200):
                            body = seq.to_bytes(4,"big") + body[4:]
                            t1 = time.perf_counter()
                            await loop.sock_sendall(sock, prefix + body)
                            try:
                                rep = await aio.wait_for(loop.sock_recv(sock, 65536), 1.0)
                                if rep == prefix + body:
                                    udp_ok += 1
                                    udp_rtts.append((time.perf_counter() - t1) * 1000.0)
                            except TimeoutError:
                                pass
                        udp_dt = time.perf_counter() - t_udp0
                    ws, priv = process_memory_mib(core.proc.pid)
                    results[label][engine] = {
                        "tcp_mib_s": mib_s, "tcp_trials_mib_s": samples, "tcp_failures": failures,
                        "udp_pps": round(udp_ok / udp_dt, 0) if udp_dt > 0 else 0,
                        "udp_loss_pct": round((200 - udp_ok) / 2.0, 1),
                        "udp_p50_ms": round(percentile(udp_rtts, 50), 2),
                        "ws_mib": round(ws, 2),
                        "priv_mib": round(priv, 2),
                    }
    return results


async def bench_latency_concurrency_and_churn(tcp_port, udp_port):
    out = {}
    for engine in ("rust", "mihomo"):
        async with client(engine, []) as (port, core):
            ws_start, priv_start = process_memory_mib(core.proc.pid)

            # 1. Connection setup latency (80 sequential handshakes)
            latencies = []
            for _ in range(80):
                t0 = time.perf_counter()
                async with connect(port, tcp_port) as (r, w):
                    w.write(b"ping-test-payload-64bytes-0123456789abcdefghijklmnopqrstuvwxyz!!")
                    await w.drain()
                    await r.readexactly(64)
                latencies.append((time.perf_counter() - t0) * 1000.0)

            # 2. High concurrency: 96 simultaneous TCP streams x 128 KiB
            block = secrets.token_bytes(131072)

            async def one_stream():
                async with connect(port, tcp_port) as (r, w):
                    w.write(block)
                    await w.drain()
                    got = await r.readexactly(len(block))
                    assert got == block

            t_c0 = time.perf_counter()
            await aio.gather(*(one_stream() for _ in range(96)))
            conc_dt = time.perf_counter() - t_c0
            ws_peak, priv_peak = process_memory_mib(core.proc.pid)

            # 3. Durability / Churn leak check: 200 rapid TCP + 64 UDP datagrams
            for _ in range(200):
                async with connect(port, tcp_port) as (r, w):
                    w.write(b"churn")
                    await w.drain()
                    await r.readexactly(5)
            async with relay(port) as sock:
                for _ in range(64):
                    await datagram(sock, udp_port, b"u" * 512)

            await aio.sleep(0.25)
            ws_after, priv_after = process_memory_mib(core.proc.pid)
            conns = (await aio.to_thread(core.call, "connections")).get("connections") or []

            out[engine] = {
                "conn_p50_ms": round(percentile(latencies, 50), 2),
                "conn_p95_ms": round(percentile(latencies, 95), 2),
                "conn_p99_ms": round(percentile(latencies, 99), 2),
                "conc_96_sec": round(conc_dt, 3),
                "conc_96_mib_s": round((96 * 128 / 1024.0) / conc_dt, 1),
                "ws_start_mib": round(ws_start, 2),
                "ws_peak_mib": round(ws_peak, 2),
                "ws_after_mib": round(ws_after, 2),
                "priv_after_mib": round(priv_after, 2),
                "connections_after_grace": len(conns),
            }
    return out


async def bench_dns():
    out = {}
    for engine in ("rust", "mihomo"):
        dns_port = bridge.freeport()
        cfg = dns_config(dns_port, mode="fake-ip")
        async with client(engine, [], dns=cfg):
            # Warm up
            await query(dns_port, "warm.example.test")
            t0 = time.perf_counter()
            rtts = []

            async def one_q(i):
                s = time.perf_counter()
                reply = await query(dns_port, f"host{i % 64}.bench.example", txid=1000 + i)
                if reply[3] & 15 or reply[6:8] != bytes([0,1]) or reply[-4:-2] != bytes([198,18]):
                    raise ValueError("Expected Fake-IP answer")
                rtts.append((time.perf_counter() - s) * 1000.0)

            sem = aio.Semaphore(16)

            async def guarded(i):
                async with sem:
                    await one_q(i)

            await aio.gather(*(guarded(i) for i in range(400)))
            dt = time.perf_counter() - t0
            out[engine] = {
                "fakeip_qps": round(400 / dt, 0),
                "fakeip_p50_ms": round(percentile(rtts, 50), 2),
                "fakeip_p99_ms": round(percentile(rtts, 99), 2),
            }
    return out


async def main():
    version = subprocess.check_output([bridge.binary(), "-v"]).decode().split()[2]
    startup = await bench_startup_and_idle()
    async with lab() as (tcp_port, udp_port):
        protocols = await bench_protocols(tcp_port, udp_port)
        stress = await bench_latency_concurrency_and_churn(tcp_port, udp_port)
    dns = await bench_dns()

    report = {
        "mihomo": version,
        "startup_and_footprint": startup,
        "protocols": protocols,
        "latency_concurrency_durability": stress,
        "dns_fakeip": dns,
    }
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    aio.run(aio.wait_for(main(), 240))
