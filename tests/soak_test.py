"""Stage 3 endurance / soak stability comparison: HarborWing Core vs Mihomo v1.19.20.

Runs sustained concurrent mixed workloads (TCP large streams + rapid connection churn +
sequential UDP round trips + Fake-IP DNS queries) over multiple waves and tracks memory stability,
latency drift, error rate, and remaining connections after a short grace period.

Run with:
    $env:PYTHONPATH = "$PWD\\src"; python tests/soak_test.py
"""
import asyncio as aio
import json
from pathlib import Path
import secrets
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "tests"))

import bridge
import cores
from bench_cores import percentile, process_memory_mib
from phase2_lab import client, connect, datagram, dns_config, lab, peer, query, relay


async def run_soak(engine, nodes, tcp_port, udp_port, waves=6):
    dns_port = bridge.freeport()
    cfg_dns = dns_config(dns_port, mode="fake-ip")
    async with client(engine, nodes, dns=cfg_dns) as (port, core):
        ws_series = []
        priv_series = []
        lat_all = []
        errors = 0
        total_tcp_bytes = 0
        total_udp_pkts = 0
        total_dns = 0

        t_start = time.perf_counter()
        for w in range(waves):
            # 1. 16 concurrent 256 KiB TCP streams
            block = secrets.token_bytes(262144)

            async def big_stream():
                nonlocal errors, total_tcp_bytes
                t0 = time.perf_counter()
                try:
                    async with aio.timeout(8), connect(port, tcp_port) as (r, writer):
                        writer.write(block)
                        await writer.drain()
                        got = await r.readexactly(len(block))
                        if got != block:
                            errors += 1
                        else:
                            total_tcp_bytes += len(block)
                    lat_all.append((time.perf_counter() - t0) * 1000.0)
                except Exception:
                    errors += 1

            # 2. 40 rapid short TCP handshakes
            async def churn_batch():
                nonlocal errors, total_tcp_bytes
                for _ in range(40):
                    try:
                        async with aio.timeout(8), connect(port, tcp_port) as (r, writer):
                            writer.write(b"soak-ping-123456")
                            await writer.drain()
                            if await r.readexactly(16) != b"soak-ping-123456":
                                errors += 1
                            else:
                                total_tcp_bytes += 16
                    except Exception:
                        errors += 1

            # 3. 80 UDP datagrams (1024B)
            async def udp_wave():
                nonlocal errors, total_udp_pkts
                try:
                    async with relay(port) as sock:
                        for _ in range(80):
                            await datagram(sock, udp_port, secrets.token_bytes(1024))
                            total_udp_pkts += 1
                except Exception:
                    errors += 1

            # 4. 80 Fake-IP DNS queries
            async def dns_wave():
                nonlocal errors, total_dns
                for i in range(80):
                    try:
                        reply = await query(dns_port, f"soak-{w}-{i % 32}.example.test", txid=2000 + i)
                        if reply[3] & 15 or reply[6:8] != bytes([0,1]) or reply[-4:-2] != bytes([198,18]):
                            raise ValueError("Expected Fake-IP answer")
                        total_dns += 1
                    except Exception:
                        errors += 1

            await aio.gather(
                *(big_stream() for _ in range(16)),
                churn_batch(),
                udp_wave(),
                dns_wave(),
            )
            print(engine, "vmess" if nodes else "direct", w+1, "errors",errors, file=sys.stderr, flush=True)
            ws, priv = process_memory_mib(core.proc.pid)
            ws_series.append(round(ws, 2))
            priv_series.append(round(priv, 2))

        elapsed = time.perf_counter() - t_start
        await aio.sleep(0.3)
        ws_end, priv_end = process_memory_mib(core.proc.pid)
        conns = (await aio.to_thread(core.call, "connections")).get("connections") or []
        return {
            "waves": waves,
            "elapsed_sec": round(elapsed, 2),
            "errors": errors,
            "tcp_mib_verified": round(total_tcp_bytes / (1024 * 1024), 2),
            "udp_pkts_verified": total_udp_pkts,
            "dns_verified": total_dns,
            "stream_p50_ms": round(percentile(lat_all, 50), 2),
            "stream_p99_ms": round(percentile(lat_all, 99), 2),
            "ws_by_wave_mib": ws_series,
            "priv_by_wave_mib": priv_series,
            "priv_growth_mib": round(priv_series[-1] - priv_series[0], 2),
            "ws_after_mib": round(ws_end, 2),
            "priv_after_mib": round(priv_end, 2),
            "connections_after_grace": len(conns),
        }


async def main():
    # stdout contains only machine-readable measurements.
    async with lab() as (tcp_port, udp_port), peer("vmess", "aes-128-gcm") as (vmess_nodes, _):
        report = {
            "direct": {
                "rust": await run_soak("rust", [], tcp_port, udp_port, waves=6),
                "mihomo": await run_soak("mihomo", [], tcp_port, udp_port, waves=6),
            },
            "vmess": {
                "rust": await run_soak("rust", vmess_nodes, tcp_port, udp_port, waves=4),
                "mihomo": await run_soak("mihomo", vmess_nodes, tcp_port, udp_port, waves=4),
            },
        }
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    aio.run(aio.wait_for(main(), 240))
