"""Paired, isolated fault pressure. Requires Python 3.11+ and psutil."""
import argparse
import asyncio
import json
import math
import socket
import statistics
import time
from contextlib import asynccontextmanager
from pathlib import Path

import psutil

HOST = "127.0.0.1"
QUERY = b"\x01\x00\x00\x01" + bytes(6) + b"\x04host\x04test\x00\x00\x01\x00\x01"


def freeport():
    with socket.socket() as sock:
        sock.bind((HOST, 0))
        return sock.getsockname()[1]


def latency(samples):
    values = sorted(samples)
    return {f"p{p}": round(values[math.ceil(len(values) * p / 100) - 1], 3)
            for p in (50, 95, 99)}


@asynccontextmanager
async def engine(binary, cfg):
    proc = await asyncio.create_subprocess_exec(
        str(binary.resolve()), stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE, limit=256 * 1024)
    monitor = psutil.Process(proc.pid)

    async def rpc(msg):
        proc.stdin.write(json.dumps(msg).encode() + b"\n")
        await proc.stdin.drain()
        row = json.loads(await asyncio.wait_for(proc.stdout.readline(), 15))
        return row["result"]

    try:
        if not (await rpc(cfg))["ready"]:
            raise RuntimeError("startup")
        yield rpc, monitor
    finally:
        proc.stdin.close()
        try:
            await asyncio.wait_for(proc.wait(), 5)
        except TimeoutError:
            proc.kill()
            await proc.wait()


def peak(monitor):
    info = monitor.memory_info()
    return round(getattr(info, "peak_wset", info.rss) / 2**20, 2)


class Resolver(asyncio.DatagramProtocol):
    def __init__(self):
        self.calls = 0
        self.flags = b"\x81\x82"

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, addr):
        self.calls += 1
        self.transport.sendto(data[:2] + self.flags + data[4:], addr)


async def dns(binary, rounds):
    loop = asyncio.get_running_loop()
    transport, srv = await loop.create_datagram_endpoint(Resolver, local_addr=(HOST, 0))
    upstream = transport.get_extra_info("sockname")[1]
    port = freeport()
    cfg = {"proxies": [], "rules": ["MATCH,DIRECT"], "dns": {
        "enable": True, "listen": f"{HOST}:{port}", "nameserver": [f"{HOST}:{upstream}"]}}
    try:
        async with engine(binary, cfg) as (_, monitor):
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.setblocking(False)
                values = []
                for i in range(rounds):
                    t = time.perf_counter()
                    key = i.to_bytes(2, "big")
                    await loop.sock_sendto(sock, key + QUERY, (HOST, port))
                    data, _ = await asyncio.wait_for(loop.sock_recvfrom(sock, 1024), 2)
                    values.append((time.perf_counter() - t) * 1000)
                    if data[:2] != key or (data[3] & 15) != 2 or data[12:] != QUERY[10:]:
                        raise ValueError("invalid SERVFAIL response")
                result = dict(calls=srv.calls, peak=peak(monitor), **latency(values))
                # Keep recovery outside the timed series. The identical question
                # must reach the upstream again after the short failure window.
                await asyncio.sleep(0.30)
                srv.flags = b"\x81\x80"
                await loop.sock_sendto(sock, b"\xfe\xfe" + QUERY, (HOST, port))
                data, _ = await asyncio.wait_for(loop.sock_recvfrom(sock, 1024), 2)
                if srv.calls != result["calls"] + 1 or data[:4] != b"\xfe\xfe\x81\x80":
                    raise ValueError("DNS recovery failed")
                return result
    finally:
        transport.close()


@asynccontextmanager
async def fixture(path):
    proc = await asyncio.create_subprocess_exec(
        str(path.resolve()), stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE, limit=2**20)
    try:
        yield proc
    finally:
        proc.stdin.close()
        if proc.returncode is None:
            try:
                await asyncio.wait_for(proc.wait(), 3)
            except TimeoutError:
                proc.kill()
                await proc.wait()


async def workload(binary, helper, width, rounds, mode, grouped):
    async with fixture(helper) as driver:
        ports = json.loads(await asyncio.wait_for(driver.stdout.readline(), 10))
        nodes = [dict(name=f"N{i}", type="http", server=HOST, port=p)
                 for i, p in enumerate(ports)]
        port = freeport()
        cfg = {"mixed-port": port, "proxies": nodes, "rules": ["MATCH,N0"], "fallback": True}
        async with engine(binary, cfg) as (rpc, monitor):
            args = [port, width, rounds, mode == "mixed"]
            driver.stdin.write(json.dumps(args).encode() + b"\n")
            await driver.stdin.drain()
            data = await asyncio.wait_for(driver.stdout.readline(), 25 * rounds + 30)
            if await driver.wait():
                raise ValueError("loopback fixture failed")
            calls, rates, samples = json.loads(data)
            values = [ms for _, ms in samples]
            good = [ms for kind, ms in samples if kind == 0]
            if calls[0] != len(good) or len(values) != width * rounds:
                raise ValueError((calls, len(good), len(values)))
            info = await rpc({"id": 1, "op": "metrics"})
            if info["circuitsOpened"] or info["circuitsPending"]:
                raise ValueError((binary.name, width, calls, info["circuitsOpened"], info["circuitsPending"]))
            result = dict(pps=round(statistics.median(rates), 1), good99=latency(good)["p99"],
                          batchPps=[round(rate, 1) for rate in rates],
                          calls=sum(calls), faults=len(values) - len(good),
                          suppressed=info.get("suppressedTargetRetries", 0), **latency(values))
            if mode == "mixed":
                if grouped and "suppressedTargetRetries" not in info:
                    raise ValueError("unexpected candidate binary")
                for view in ([False, True] if grouped else [False]):
                    times = []
                    for i in range(40):
                        start = time.perf_counter()
                        data = await rpc({"op": "incidents", "id": i+2, "grouped": view})
                        times.append((time.perf_counter() - start) * 1000)
                        rows = data["incidents"]
                        if not 0 < len(rows) <= 48 or any(x["recovered"] for x in rows):
                            raise ValueError("invalid event list")
                        if view and sum(x["count"] for x in rows) != result["faults"] + 6:
                            raise ValueError("event count mismatch")
                    result["grouped" if view else "raw"] = statistics.median(times)
            result["peak"] = peak(monitor)
            return result


async def main():
    parser = argparse.ArgumentParser()
    for key in ("before", "after"):
        parser.add_argument("--" + key, type=Path, required=True)
    parser.add_argument("--fixture", type=Path, required=True)
    parser.add_argument("--previous", type=Path,
                        help="also compare the previous candidate in counterbalanced order")
    parser.add_argument("--widths", nargs="+", type=int, default=[64, 256, 512, 1024])
    parser.add_argument("--modes", nargs="+", choices=["mixed", "clean", "dns"], default=["mixed", "clean", "dns"])
    parser.add_argument("--rounds", type=int, default=3)
    parser.add_argument("--pairs", type=int, default=5)
    parser.add_argument("--start-pair", type=int, default=0,
                        help="resume at this zero-based pair after a cooldown")
    parser.add_argument("--pause", type=float, default=0,
                        help="idle seconds between pairs to allow local ports to drain")
    args = parser.parse_args()
    if not 0 <= args.start_pair < args.pairs or args.rounds < 1 or args.pause < 0:
        parser.error("invalid run range")
    if any(width < 4 or width % 4 for width in args.widths):
        parser.error("widths must be positive multiples of four")
    first = True
    for mode in args.modes:
        for width in ([256] if mode == "dns" else args.widths):
            for pair in range(args.start_pair, args.pairs):
                if not first and args.pause:
                    await asyncio.sleep(args.pause)
                first = False
                rows = {}
                order = ["before", "after"]
                if args.previous:
                    order.insert(1, "previous")
                    offset = (pair // 2) % len(order)
                    order = order[offset:] + order[:offset]
                if pair % 2:
                    order.reverse()
                for key in order:
                    binary = getattr(args, key)
                    if mode == "dns":
                        rows[key] = await dns(binary, width)
                    else:
                        rows[key] = await workload(binary, args.fixture, width, args.rounds, mode, key != "before")
                print(json.dumps(dict(mode=mode, width=width, pair=pair, **rows)), flush=True)


if __name__ == "__main__":
    asyncio.run(main())
