"""Loopback, paired end-to-end rule lookups at scale. Requires psutil."""

import argparse
import asyncio as aio
import secrets
import time
from pathlib import Path
from unittest.mock import patch

import psutil
from bench_matrix import emit, usage
from phase2_lab import HOST, connect

import bridge
import cores


def rules(count):
    # Half /32 prefixes and half suffixes. Both probes hit late, before REJECT.
    out = []
    for i in range((count - 3) // 2):
        out.append(
            f"IP-CIDR,10.{i >> 16}.{i >> 8 & 255}.{i & 255}/32,REJECT,no-resolve"
        )
        out.append(f"DOMAIN-SUFFIX,s{i}.invalid,REJECT")
    if len(out) < count - 3:
        out.append("DOMAIN,never.invalid,REJECT")
    return out + [
        "IP-CIDR,127.0.0.1/32,N0,no-resolve",
        "DOMAIN-SUFFIX,last.invalid,N0",
        "MATCH,REJECT",
    ]


async def proxy(reader, writer):
    try:
        header = await reader.readuntil(b"\r\n\r\n")
        if header.split()[1] not in (b"127.0.0.1:443", b"test.last.invalid:443"):
            return
        writer.write(b"HTTP/1.1 200 OK\r\n\r\n")
        while chunk := await reader.read(256):
            writer.write(chunk)
            await writer.drain()
    except (ConnectionError, aio.IncompleteReadError):
        pass
    finally:
        writer.close()


async def timed_lookup(local, host):
    data = secrets.token_bytes(64)
    t = time.perf_counter_ns()
    async with aio.timeout(4), connect(local, 443, host) as (r, w):
        w.write(data)
        if await r.readexactly(len(data)) != data:
            raise ValueError("echo mismatch")
        return (time.perf_counter_ns() - t) // 1000


async def sample(name, binary, cfg, trial, args):
    local = cfg["mixed-port"]
    core = cores.create("mihomo" if name == "mihomo" else "rust")
    start = time.monotonic()
    with patch.object(cores, "rust_binary", return_value=binary):
        try:
            await core.start(cfg)
            ready = time.monotonic()
            proc = psutil.Process(core.proc.pid)
            await aio.sleep(0.12)
            idle, rss = usage(proc)
            await aio.sleep(args.idle)
            after, _ = usage(proc)
            idle_rate = (after - idle) * 100 / args.idle
            for host in (HOST, "test.last.invalid"):
                await timed_lookup(local, host)
            durations = {"ip": [], "domain": []}
            before_cpu, _ = usage(proc)
            t = time.monotonic()
            for _ in range(args.lookups):
                durations["ip"].append(await timed_lookup(local, HOST))
                durations["domain"].append(
                    await timed_lookup(local, "test.last.invalid")
                )
            elapsed = time.monotonic() - t
            after_cpu, _ = usage(proc)
            extra = {}
            if name != "mihomo":
                t = time.monotonic()
                await core.reload_rules(cfg["rules"])
                extra["reload_ms"] = round((time.monotonic() - t) * 1000, 2)
                await timed_lookup(local, HOST)
                await aio.sleep(0.1)
                extra["reload_rss"] = round(usage(proc)[1], 3)
            emit(
                case="scale",
                engine=name,
                trial=trial,
                nodes=len(cfg["proxies"]),
                count=len(cfg["rules"]),
                ready_ms=round((ready - start) * 1000, 2),
                rate=round(args.lookups * 2 / elapsed, 2),
                rss=round(rss, 3),
                idle_pct=round(idle_rate, 3),
                cpu_ms=round((after_cpu - before_cpu) * 1000, 3),
                **durations,
                **extra,
            )
        finally:
            await core.stop()


async def run(args):
    if (
        min(args.rounds, args.lookups, args.nodes, args.idle) <= 0
        or min(args.count) < 3
    ):
        raise ValueError("invalid scale or duration")
    failed = False
    bridge.raise_fd_limit()
    async with await aio.start_server(proxy, HOST, 0) as server:
        port = server.sockets[0].getsockname()[1]
        nodes = [
            {"name": f"N{i}", "type": "http", "server": HOST, "port": port}
            for i in range(args.nodes)
        ]
        engines = {"rust": args.binary.resolve(), "mihomo": None}
        if args.before:
            engines["before"] = args.before.resolve()
        for count in args.count:
            table = rules(count)
            order = list(engines)
            for trial in range(args.rounds):
                for name in order:
                    cfg = bridge.config(nodes, 0, bridge.freeport(), "DIRECT", "")
                    cfg["rules"] = table
                    try:
                        await sample(name, engines[name], cfg, trial, args)
                    except Exception as exc:
                        failed = True
                        emit(
                            case="scale",
                            engine=name,
                            trial=trial,
                            count=count,
                            error=type(exc).__name__,
                        )
                        if args.fail_fast:
                            raise
                order.append(order.pop(0))
    return int(failed)


if __name__ == "__main__":
    cli = argparse.ArgumentParser()
    cli.add_argument("--binary", type=Path, default=cores.rust_binary())
    cli.add_argument("--before", type=Path)
    cli.add_argument("--rounds", type=int, default=15)
    cli.add_argument("--nodes", type=int, default=10000)
    cli.add_argument("--lookups", type=int, default=64)
    cli.add_argument("--idle", type=float, default=1)
    cli.add_argument("--count", type=int, nargs="+", default=[100000, 500000])
    cli.add_argument("--fail-fast", action="store_true")
    raise SystemExit(aio.run(run(cli.parse_args())))
