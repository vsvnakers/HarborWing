"""Windows loopback setup, concurrent transfers and VMess/WS datagram latency."""
import argparse
import asyncio as aio
import json
import os
import socket
import statistics
import time
from contextlib import AsyncExitStack
from pathlib import Path
from unittest.mock import patch

import cores
from phase2_lab import HOST, client, connect, lab, peer, relay

clock = time.perf_counter_ns


async def exchange(port, dest, payload):
    start = clock()
    reader, writer = await aio.open_connection(HOST, port)
    connected = clock()
    try:
        writer.write(f"CONNECT {HOST}:{dest} HTTP/1.1\r\nHost: {HOST}:{dest}\r\n\r\n".encode())
        response = await reader.readuntil(b"\r\n\r\n")
        status = response.split(b" ", 2)[1:2]
        if status != [b"200"]:
            code = int(status[0]) if status and status[0].isdigit() else None
            raise ValueError(f"CONNECT failed ({code})")
        ready = clock()
        writer.write(payload)
        await writer.drain()
        if await reader.readexactly(len(payload)) != payload:
            raise ValueError("echo mismatch")
        end = clock()
        return [(connected-start)/1000, (ready-connected)/1000, (end-ready)/1000, (end-start)/1000]
    finally:
        writer.close()
        await writer.wait_closed()


async def udp(port, dest, payload, count, window):
    loop = aio.get_running_loop()
    prefix = bytes([0, 0, 0, 1]) + socket.inet_aton(HOST) + dest.to_bytes(2, "big")
    async with relay(port) as sock:
        first = clock()
        await loop.sock_sendall(sock, prefix + payload)
        if await loop.sock_recv(sock, 65536) != prefix + payload:
            raise ValueError("bad initial datagram")
        cold = (clock()-first)/1000
        samples = []
        start = clock()
        for i in range(0, count, window):
            pending = {}
            for seq in range(i, min(count, i+window)):
                data = prefix + seq.to_bytes(4, "big") + payload[4:]
                pending[data] = clock()
                await loop.sock_sendall(sock, data)
            while pending:
                reply = await loop.sock_recv(sock, 65536)
                if reply not in pending:
                    raise ValueError("unexpected or duplicate UDP reply")
                samples.append((clock()-pending.pop(reply))/1000)
        return dict(rate=count*1e9/(clock()-start), cold=cold, us=samples)


async def udp_cold_series(port, dest, payload):
    """Match bench_cores' serial 200-packet timing, including setup on packet 1."""
    loop = aio.get_running_loop()
    prefix = bytes([0, 0, 0, 1]) + socket.inet_aton(HOST) + dest.to_bytes(2, "big")
    async with relay(port) as sock:
        samples = []
        start = clock()
        for seq in range(200):
            payload = seq.to_bytes(4, "big") + payload[4:]
            sent = clock()
            await loop.sock_sendall(sock, prefix + payload)
            reply = await aio.wait_for(loop.sock_recv(sock, 65536), 1.0)
            if reply != prefix + payload:
                raise ValueError("UDP echo mismatch")
            samples.append((clock()-sent)/1000)
        return dict(rate=200e9/(clock()-start), cold=samples[0], us=samples)


async def first_packets(port, dest, payload, count):
    """Each sample uses a fresh SOCKS association. Measure after ASSOCIATE."""
    loop = aio.get_running_loop()
    prefix = bytes([0, 0, 0, 1]) + socket.inet_aton(HOST) + dest.to_bytes(2, "big")
    samples = []
    for seq in range(count):
        data = prefix + seq.to_bytes(4, "big") + payload[4:]
        async with relay(port) as sock:
            start = clock()
            await loop.sock_sendall(sock, data)
            reply = await aio.wait_for(loop.sock_recv(sock, 65536), 3)
            if reply != data:
                raise ValueError("first datagram mismatch")
            samples.append((clock() - start) / 1000)
    return dict(rate=statistics.median(samples), us=samples)


async def warm_parallel(port, dest, payload, streams, bursts):
    """Measure relay work with the Python client and both TCP legs established."""
    async def transfer(reader, writer, data):
        start = clock()
        writer.write(data)
        await writer.drain()
        if await reader.readexactly(len(data)) != data:
            raise ValueError("warm echo mismatch")
        return (clock() - start) / 1000

    async with AsyncExitStack() as stack:
        # Limit setup fan-out so client port churn does not dominate this test.
        pairs = []
        for _ in range(streams):
            pair = await stack.enter_async_context(connect(port, dest))
            # CONNECT 200 can precede the upstream dial. Verify every leg
            # outside the timer, then keep all streams open for the burst.
            reader, writer = pair
            writer.write(b"ready")
            await writer.drain()
            if await reader.readexactly(5) != b"ready":
                raise ValueError("readiness probe mismatch")
            pairs.append(pair)
        rates, samples = [], []
        for seq in range(bursts):
            data = seq.to_bytes(4, "big") + payload[4:]
            start = clock()
            times = await aio.gather(*(transfer(*pair, data) for pair in pairs))
            rates.append(streams * len(data) * 1e9 / (1048576 * (clock() - start)))
            samples.extend(times)
        return dict(rate=statistics.median(rates), streams=streams, burst_rates=rates, us=samples)


async def run(args):
    engines = {"rust": args.binary, "mihomo": None}
    if args.before:
        engines["before"] = args.before
    # Avoid measuring the default 100-entry echo backlog at high fan-out.
    async with lab(backlog=max(100, args.streams)) as (tcp, target):
        for case in args.cases:
            async with AsyncExitStack() as stack:
                nodes = []
                if case.startswith("udp"):
                    nodes, _ = await stack.enter_async_context(peer("vmess", "aes-128-gcm", "ws"))
                ports = {}
                for name, path in engines.items():
                    with patch.object(cores, "rust_binary", return_value=path.resolve() if path else None):
                        port, _ = await stack.enter_async_context(client("mihomo" if name == "mihomo" else "rust", nodes))
                        ports[name] = port
                order = list(ports)
                for trial in range(-1, args.rounds):
                    # Bound unmeasured setup for large single-burst stress runs.
                    width = min(args.streams, 96) if trial < 0 else args.streams
                    size = 131072 if case in ("parallel", "warm") else 64
                    block = os.urandom(1200 if nodes else size)
                    for name in order:
                        port = ports[name]
                        try:
                            async with aio.timeout(30):
                                if case == "udp-first":
                                    result = await first_packets(port, target, block, args.samples)
                                elif case == "udp200":
                                    result = await udp_cold_series(port, target, block)
                                elif nodes:
                                    result = await udp(port, target, block, 256, 1 if case == "udp" else 16)
                                elif case == "warm":
                                    result = await warm_parallel(port, tcp, block, width, args.warm_bursts if trial >= 0 else 1)
                                elif case == "parallel":
                                    start = clock()
                                    async with aio.TaskGroup() as group:
                                        jobs = [group.create_task(exchange(port, tcp, block)) for _ in range(width)]
                                    elapsed = clock() - start
                                    times = [job.result() for job in jobs]
                                    result = dict(rate=width * len(block) * 1e9 / (1048576 * elapsed),
                                                  streams=width, us=[t[-1] for t in times], stages=times)
                                else:
                                    times = [await exchange(port, tcp, block) for _ in range(args.samples)]
                                    result = dict(rate=statistics.median(t[-1] for t in times), stages=times)
                        except Exception as exc:
                            exc.add_note(f"case={case}, trial={trial}, engine={name}")
                            raise
                        if trial >= 0:
                            print(json.dumps(dict(case=case, trial=trial, engine=name, rounds=args.rounds, **result)), flush=True)
                    order.append(order.pop(0))


def summarize(path):
    groups = {}
    for line in path.read_text(encoding="utf-8-sig").splitlines():
        record = json.loads(line)
        if "rounds" in record and not 0 <= record["trial"] < record["rounds"]:
            raise ValueError("invalid trial")
        rounds = groups.setdefault(record["case"], {}).setdefault(record["engine"], {})
        if record["trial"] in rounds:
            raise ValueError("duplicate trial")
        rounds[record["trial"]] = record
    if not groups:
        raise ValueError("no benchmark records")
    for case, engines in groups.items():
        if "rust" not in engines or 0 not in engines["rust"]:
            raise ValueError("missing reference")
        widths = {(r.get("streams"), len(r.get("burst_rates", [0])))
                  for trials in engines.values() for r in trials.values()}
        if len(widths) != 1:
            raise ValueError("mixed concurrency levels")
        reference = engines["rust"]
        if set(reference) != set(range(reference[0].get("rounds", len(reference)))) or "mihomo" not in engines:
            raise ValueError("incomplete benchmark")
        for name, rounds in engines.items():
            if rounds.keys() != reference.keys():
                raise ValueError("incomplete paired trials")
            samples = sorted(t for r in rounds.values() for t in (
                [row[-1] for row in r["stages"]] if case == "short" else r["us"]
            ))
            ratios = [reference[i]["rate"] / r["rate"] for i, r in rounds.items()]
            wins = sum(x < 1 if case in ("short", "udp-first") else x > 1 for x in ratios)
            print(case, name, "n", len(rounds),
                  "median", round(statistics.median(r["rate"] for r in rounds.values()), 2),
                  "p50/95/99 us", *(round(samples[int(len(samples)*q)], 1) for q in (.5, .95, .99)),
                  "Rust paired %", round(100*(statistics.median(ratios)-1), 2), "wins", wins)
            if "cold" in next(iter(rounds.values())):
                print("  first UDP us", statistics.median(r["cold"] for r in rounds.values()))


if __name__ == "__main__":
    cli = argparse.ArgumentParser()
    cli.add_argument("--binary", type=Path, default=cores.rust_binary())
    cli.add_argument("--before", type=Path)
    cli.add_argument("--rounds", type=int, default=15)
    cli.add_argument("--streams", type=int, default=96)
    cli.add_argument("--warm-bursts", type=int, default=1, help="repeat transfers on the same warm connections")
    cli.add_argument("--samples", type=int, default=32)
    cases = ["short", "parallel", "udp", "udp16", "udp200", "udp-first"]
    cli.add_argument("--cases", nargs="+", choices=cases + ["warm"], default=cases)
    cli.add_argument("--summary", type=Path, help="summarize saved JSON lines instead of running")
    options = cli.parse_args()
    if options.summary:
        summarize(options.summary)
    elif min(options.rounds, options.streams, options.samples, options.warm_bursts) < 1 or not options.binary:
        cli.error("a Rust executable and positive counts are required")
    else:
        aio.run(run(options))
