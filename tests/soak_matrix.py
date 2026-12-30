"""Wall-clock mixed-protocol soak and idle-stream recovery. Loopback only."""

import argparse
import asyncio as aio
import os
import time
from collections import Counter
from contextlib import AsyncExitStack
from pathlib import Path
from unittest.mock import patch

import psutil
from bench_matrix import CASES, emit, fake_sample, fixture, tcp_sample, usage
from compare_phase3 import queries
from phase2_lab import HOST, connect, datagram, dns_config, echo, lab, relay

import bridge
import cores

IDLE_CASES = ("ws", "grpc", "hy2", "salamander")


async def idle_test(name, port, case, dest, seconds, trial=0):
    try:
        async with aio.timeout(seconds + 30), connect(port, dest) as (r, w):
            for phase in ("initial", "resume"):
                data = os.urandom(512)
                w.write(data)
                await w.drain()
                if await r.readexactly(len(data)) != data:
                    raise ValueError("idle stream corruption")
                if phase == "initial":
                    start = time.monotonic()
                    await aio.sleep(seconds)
                    resume = time.monotonic()
                else:
                    emit(
                        event="idle",
                        trial=trial,
                        engine=name,
                        case=case,
                        seconds=seconds,
                        actual=round(resume - start, 3),
                        resume_ms=round((time.monotonic() - resume) * 1000, 3),
                    )
        return True
    except (OSError, EOFError, ValueError, AssertionError, ExceptionGroup) as exc:
        emit(
            event="idle",
            trial=trial,
            engine=name,
            case=case,
            seconds=seconds,
            error=type(exc).__name__,
        )
        return False


async def traffic(name, case, port, dns, dest, udp, counts):
    try:
        async with aio.timeout(12):
            if case == "fake":
                await fake_sample(dns, queries()[:64])
            elif case == "udp":
                async with relay(port) as sock:
                    await datagram(sock, udp, os.urandom(512))
            else:
                await tcp_sample(port, dest, [os.urandom(65536) for _ in range(4)], 1)
        counts[case] += 1
    except (OSError, EOFError, ValueError, AssertionError, ExceptionGroup) as exc:
        counts["errors"] += 1
        emit(event="traffic", engine=name, case=case, error=type(exc).__name__)


async def quiet(clients, destinations, seconds, rounds):
    # Stagger connections, alternate the first engine, and keep the entire
    # session free of application traffic until the first scheduled resume.
    tasks = []
    async with aio.TaskGroup() as group:
        for trial in range(rounds):
            for name in reversed(clients) if trial % 2 else clients:
                port = clients[name][0]
                for case in IDLE_CASES:
                    tasks.append(
                        group.create_task(
                            idle_test(
                                name, port, case, destinations[case], seconds, trial
                            )
                        )
                    )
                await aio.sleep(0.15)
    failed = sum(not task.result() for task in tasks)
    emit(event="end", trials=rounds, streams=len(tasks), failures=failed)
    return int(bool(failed))


async def run(args):
    bridge.raise_fd_limit()
    async with AsyncExitStack() as stack:
        direct, udp = await stack.enter_async_context(lab())
        routes, nodes, destinations = (
            [],
            [],
            {"direct": direct, "fake": None, "udp": None},
        )
        for case in IDLE_CASES if args.idle_only else CASES:
            if case in destinations or case == "dns":
                continue
            fixture_nodes = await stack.enter_async_context(fixture(case))
            server = await stack.enter_async_context(
                await aio.start_server(echo, HOST, 0)
            )
            dest = server.sockets[0].getsockname()[1]
            routes.append(f"DST-PORT,{dest},N{len(nodes)}")
            destinations[case] = dest
            nodes.extend(fixture_nodes)
        clients = {}
        for name in ("rust", "mihomo"):
            port, dns = bridge.freeport(), bridge.freeport()
            config = bridge.config(nodes, 0, port, "DIRECT", "")
            config["rules"] = routes + ["MATCH,DIRECT"]
            config["dns"] = dns_config(dns)
            core = cores.create(name)
            stack.push_async_callback(core.stop)
            with patch.object(cores, "rust_binary", return_value=args.binary.resolve()):
                await core.start(config)
            proc = psutil.Process(core.proc.pid)
            clients[name] = port, dns, proc, Counter(), usage(proc)[0]
        if args.idle_only:
            return await quiet(clients, destinations, args.idle[0], args.idle_only)
        start = time.monotonic()
        report = start
        async with aio.TaskGroup() as group:
            idle = [
                group.create_task(
                    idle_test(name, port, case, destinations[case], delay)
                )
                for name, (port, *_) in clients.items()
                for delay in args.idle
                for case in IDLE_CASES
            ]
            while time.monotonic() - start < args.seconds:
                tick = time.monotonic()
                await aio.gather(
                    *(
                        traffic(name, case, port, dns, dest, udp, counts)
                        for name, (port, dns, _, counts, _) in clients.items()
                        for case, dest in destinations.items()
                    )
                )
                now = time.monotonic()
                if now >= report:
                    for name, (_, _, proc, counts, cpu) in clients.items():
                        consumed, rss = usage(proc)
                        descriptors = (
                            proc.num_handles() if os.name == "nt" else proc.num_fds()
                        )
                        emit(
                            event="sample",
                            engine=name,
                            elapsed=round(now - start, 2),
                            counts=counts,
                            rss=round(rss, 2),
                            cpu_s=round(consumed - cpu, 3),
                            descriptors=descriptors,
                        )
                    report = now + 59
                await aio.sleep(
                    max(0, min(tick + args.interval, start + args.seconds) - now)
                )
        failed = any(not task.result() for task in idle)
        for name, (_, _, proc, counts, cpu) in clients.items():
            consumed, rss = usage(proc)
            emit(
                event="end",
                engine=name,
                elapsed=round(time.monotonic() - start, 3),
                counts=counts,
                rss=round(rss, 2),
                cpu_s=round(consumed - cpu, 3),
            )
            failed |= counts["errors"] != 0
        return int(failed)


if __name__ == "__main__":
    cli = argparse.ArgumentParser()
    cli.add_argument("--binary", type=Path, default=cores.rust_binary())
    cli.add_argument("--seconds", type=int, default=3600)
    cli.add_argument("--interval", type=float, default=5)
    cli.add_argument("--idle", nargs="+", type=int, default=[900, 1800])
    cli.add_argument(
        "--idle-only",
        type=int,
        metavar="ROUNDS",
        help="only test quiet connections, with one --idle duration",
    )
    options = cli.parse_args()
    if options.idle_only is not None and (
        len(options.idle) != 1 or not 1 <= options.idle_only <= 30
    ):
        cli.error("use 1 to 30 rounds and exactly one idle duration")
    if (
        min(options.idle) <= 0
        or options.seconds < max(options.idle)
        or options.interval < 1
    ):
        cli.error("idle periods must fit the run, interval must be at least 1 second")
    raise SystemExit(aio.run(run(options)))
