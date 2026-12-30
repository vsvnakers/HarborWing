"""Paired local transport, Fake-IP and resource benchmark. Requires psutil.

Set HARBORWING_CORE to the test peer executable, and PYTHONPATH to src.
Only temporary credentials, pinned loopback certificates and numeric endpoints.
"""

import argparse
import asyncio as aio
import hashlib
import json
import os
import secrets
import socket
import ssl
import time
from contextlib import AsyncExitStack, asynccontextmanager
from pathlib import Path
from unittest.mock import patch

import psutil
from compare_phase3 import queries
from phase2_lab import (
    HOST,
    certificate,
    client,
    connect,
    dns_config,
    lab,
    mock_dns,
    peer,
)

import bridge
import cores

CASES = {
    "direct": ("direct", None, "tcp"),
    "ss256": ("ss", "aes-256-gcm", "tcp"),
    "ss2022": ("ss", "2022-blake3-aes-128-gcm", "tcp"),
    "vmess": ("vmess", "aes-128-gcm", "tcp"),
    "ws": ("vmess", "aes-128-gcm", "ws"),
    "vless": ("vless", None, "tcp"),
    "grpc": ("vmess", "aes-128-gcm", "grpc"),
    "hy2": None,
    "salamander": None,
    "fake": None,
    "dns": None,
}


@asynccontextmanager
async def fixture(case):
    if case in ("fake", "dns"):
        yield []
        return
    if CASES[case]:
        async with peer(*CASES[case]) as (nodes, _):
            yield nodes
        return
    cert, key = await aio.to_thread(certificate)
    password = secrets.token_urlsafe(24)
    port = bridge.freeport()
    opts = (
        {"obfs": "salamander", "obfs-password": secrets.token_urlsafe(24)}
        if case == "salamander"
        else {}
    )
    config = bridge.config([], 0, 0, "DIRECT", "")
    config["listeners"] = [
        dict(
            name="local",
            type="hysteria2",
            port=port,
            listen=HOST,
            users={"lab": password},
            certificate=cert,
            udp=True,
            **{"private-key": key},
            **opts,
        )
    ]
    server = bridge.Core()
    await server.start(config)
    try:
        pin = hashlib.sha256(ssl.PEM_cert_to_DER_cert(cert)).hexdigest()
        yield [
            dict(
                name=case,
                type="hysteria2",
                port=port,
                server=HOST,
                sni="localhost",
                udp=True,
                fingerprint=pin,
                password=password,
                **opts,
            )
        ]
    finally:
        await server.stop()


def usage(proc):
    times = proc.cpu_times()
    return times.user + times.system, proc.memory_info().rss / 1048576


def emit(**fields):
    print(json.dumps(fields, separators=(",", ":")), flush=True)


async def tcp_sample(port, dest, blocks, probes):
    latency = []
    async with connect(port, dest) as (r, w):

        async def echo(data):
            w.write(data)
            await w.drain()
            if await r.readexactly(len(data)) != data:
                raise ValueError("probe mismatch")

        await echo(b"warmup")
        for _ in range(probes):
            data = secrets.token_bytes(64)
            t = time.perf_counter_ns()
            await echo(data)
            latency.append((time.perf_counter_ns() - t) // 1000)

        async def send():
            for block in blocks:
                w.write(block)
                await w.drain()

        async def receive():
            for block in blocks:
                if await r.readexactly(len(block)) != block:
                    raise ValueError("payload mismatch")

        t = time.perf_counter()
        async with aio.TaskGroup() as group:
            group.create_task(send())
            group.create_task(receive())
        elapsed = time.perf_counter() - t
    return elapsed, latency


async def fake_sample(port, packets, real=False):
    loop = aio.get_running_loop()
    latency, leases = [], {}
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.setblocking(False)
        sock.connect((HOST, port))
        t = time.perf_counter()
        for start in range(0, len(packets), 16):
            pending = {}
            for i in range(start, min(start + 16, len(packets))):
                pending[i] = time.perf_counter_ns()
                await loop.sock_sendall(sock, packets[i])
            while pending:
                reply = await loop.sock_recv(sock, 4096)
                i = int.from_bytes(reply[:2], "big")
                latency.append((time.perf_counter_ns() - pending.pop(i)) // 1000)
                if real:
                    if reply[3] & 15 or reply[-4:] != bytes((192, 0, 2, 1 + i % 64)):
                        raise ValueError("invalid cached answer")
                elif (
                    reply[3] & 15
                    or reply[-4:-2] != bytes([198, 18])
                    or leases.setdefault(i % 64, reply[-4:]) != reply[-4:]
                ):
                    raise ValueError("invalid lease")
        if not real and len(set(leases.values())) != min(len(packets), 64):
            raise ValueError("duplicate lease")
        return time.perf_counter() - t, latency


async def measure(case, dest, args):
    dns = case in ("fake", "dns")
    failed = False
    size = args.hy_mib if case in ("hy2", "salamander") else args.mib
    if dns:
        blocks = queries()
        units = len(blocks)
    else:
        # Extend a continuous stream without preallocating the entire transfer.
        # Rotate the random block order at each boundary for both sender and oracle.
        pool = [os.urandom(65536) for _ in range(size * 16)]
        blocks = []
        for offset in range(args.repeat):
            blocks.extend(pool[offset:])
            blocks.extend(pool[:offset])
        units = size * args.repeat
    engines = {"rust": args.binary, "mihomo": None}
    if args.before:
        engines["before"] = args.before
    clients = {}
    async with fixture(case) as nodes, AsyncExitStack() as stack:
        state = None
        if case == "dns":
            records = {
                (f"host{i}.bench.example", 1): bytes((192, 0, 2, 1 + i))
                for i in range(64)
            }
            upstream, state = await stack.enter_async_context(mock_dns(records))
        for name, path in engines.items():
            engine = "mihomo" if name == "mihomo" else "rust"
            dns_port = bridge.freeport() if dns else None
            config = dns_config(dns_port) if dns else None
            if state is not None:
                config = dns_config(dns_port, "redir-host", [f"{HOST}:{upstream}"])
            with patch.object(
                cores, "rust_binary", return_value=path.resolve() if path else None
            ):
                port, core = await stack.enter_async_context(
                    client(engine, nodes, config)
                )
            clients[name] = (dns_port or port, psutil.Process(core.proc.pid))
        order = list(clients)
        for trial in range(-1, args.rounds):
            for name in order:
                port, proc = clients[name]
                upstream_before = state["count"] if state else 0
                before, start_rss = usage(proc)
                try:
                    async with aio.timeout(30 if dns else max(30, units / 8)):
                        if dns:
                            elapsed, latency = await fake_sample(
                                port, blocks, real=state is not None
                            )
                        else:
                            elapsed, latency = await tcp_sample(
                                port, dest, blocks, args.probes
                            )
                    after, end_rss = usage(proc)
                    if trial >= 0:
                        emit(
                            case=case,
                            engine=name,
                            trial=trial,
                            units=units,
                            rate=round(units / elapsed, 3),
                            cpu_ms=round((after - before) * 1000, 3),
                            rss=round(max(start_rss, end_rss), 3),
                            us=latency,
                            **(
                                {"upstream": state["count"] - upstream_before}
                                if state
                                else {}
                            ),
                        )
                except Exception as exc:
                    failed = True
                    emit(case=case, engine=name, trial=trial, error=type(exc).__name__)
                    if trial < 0 or args.fail_fast:
                        raise
            order.append(order.pop(0))
    return failed


async def run(args):
    failed = False
    if (
        not 1 <= args.repeat <= 16
        or args.probes < 1
        or args.rounds < 1
        or not 1 <= args.mib <= 256
        or not 1 <= args.hy_mib <= 256
    ):
        raise ValueError("invalid size or rounds")
    bridge.raise_fd_limit()
    async with lab() as (dest, _):
        for case in args.cases:
            try:
                failed |= await measure(case, dest, args)
            except Exception as exc:
                failed = True
                emit(case=case, error=type(exc).__name__, stage="setup")
                if args.fail_fast:
                    raise
    return int(failed)


if __name__ == "__main__":
    cli = argparse.ArgumentParser()
    cli.add_argument("--binary", type=Path, default=cores.rust_binary())
    cli.add_argument("--before", type=Path)
    cli.add_argument("--rounds", type=int, default=16)
    cli.add_argument("--mib", type=int, default=64)
    cli.add_argument("--hy-mib", type=int, default=16)
    cli.add_argument(
        "--repeat",
        type=int,
        default=1,
        help="send N rotated payloads per TCP tunnel without reconnecting",
    )
    cli.add_argument("--probes", type=int, default=64)
    cli.add_argument("--cases", nargs="+", choices=list(CASES), default=list(CASES))
    cli.add_argument("--fail-fast", action="store_true")
    raise SystemExit(aio.run(run(cli.parse_args())))
