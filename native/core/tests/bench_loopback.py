"""Compare two release binaries on loopback. Requires Python 3.11+ and psutil.

Run with --before and --after pointing at separate builds. Supply --openssl
to exercise TLS 1.3 with a temporary pinned loopback certificate. Each width gets
fresh processes. CONNECT setup is excluded from echo timing. Memory includes
only the core. Windows peak working set is cumulative per process.
"""

import argparse
import asyncio
import hashlib
import json
import math
import socket
import ssl
import statistics
import subprocess
import tempfile
import time
from contextlib import AsyncExitStack, asynccontextmanager
from pathlib import Path

import psutil


HOST = "127.0.0.1"
REQUEST = b"CONNECT bench.example:443 HTTP/1.1\r\nHost: bench.example:443\r\n\r\n"


def certificate(executable):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.set_alpn_protocols(["http/1.1"])
    with tempfile.TemporaryDirectory() as directory:
        cert = Path(directory) / "cert.pem"
        key = Path(directory) / "key.pem"
        subprocess.run([
            executable, "req", "-x509", "-newkey", "ec", "-pkeyopt",
            "ec_paramgen_curve:prime256v1", "-nodes", "-days", "1",
            "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost",
            "-keyout", key, "-out", cert,
        ], check=True, capture_output=True)
        ctx.load_cert_chain(cert, key)
        pin = hashlib.sha256(ssl.PEM_cert_to_DER_cert(cert.read_text())).hexdigest()
    return ctx, dict(tls=True, fingerprint=pin, sni="localhost", alpn=["http/1.1"])


async def echo(reader, writer, sessions):
    try:
        await reader.readuntil(b"\r\n\r\n")
        channel = writer.get_extra_info("ssl_object")
        if channel:
            if channel.selected_alpn_protocol() != "http/1.1":
                raise ValueError("unexpected ALPN")
            sessions.append(channel.session_reused)
        writer.write(b"HTTP/1.1 200 OK\r\n\r\n")
        await writer.drain()
        while block := await reader.read(65536):
            writer.write(block)
            await writer.drain()
    finally:
        writer.close()


@asynccontextmanager
async def core(binary, upstream, tls):
    with socket.socket() as sock:
        sock.bind((HOST, 0))
        port = sock.getsockname()[1]
    node = dict(name="N0", type="http", server=HOST, port=upstream, **tls)
    cfg = {"mixed-port": port, "proxies": [node], "rules": ["MATCH,N0"]}
    proc = await asyncio.create_subprocess_exec(
        str(binary.resolve()), stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE
    )
    try:
        proc.stdin.write(json.dumps(cfg).encode() + b"\n")
        await proc.stdin.drain()
        if not json.loads(await proc.stdout.readline())["result"]["ready"]:
            raise RuntimeError("startup failed")
        yield port, psutil.Process(proc.pid)
    finally:
        proc.stdin.close()
        try:
            await asyncio.wait_for(proc.wait(), 5)
        except TimeoutError:
            proc.kill()
            await proc.wait()


async def connect(port, stack, setup):
    start = time.perf_counter_ns()
    reader, writer = await asyncio.open_connection(HOST, port)
    stack.callback(writer.close)
    writer.write(REQUEST)
    await writer.drain()
    result = await reader.readuntil(b"\r\n\r\n")
    if b" 200 " not in result:
        raise RuntimeError(f"CONNECT failed with status {result.split()[1]!r}")
    setup.append((time.perf_counter_ns() - start) / 1e6)
    return reader, writer


async def finish(pairs):
    # Allow both halves of each relay to shut down before closing core stdin.
    for _, writer in pairs:
        writer.write_eof()
    async with asyncio.timeout(15):
        tails = await asyncio.gather(*(reader.read() for reader, _ in pairs))
        if any(tails):
            raise ValueError("unexpected trailing bytes")


async def burst(pairs, block):
    async def exchange(reader, writer):
        start = time.perf_counter_ns()
        writer.write(block)
        await writer.drain()
        if await reader.readexactly(len(block)) != block:
            raise ValueError("echo mismatch")
        return (time.perf_counter_ns() - start) / 1e6

    start = time.perf_counter()
    times = await asyncio.gather(*(exchange(*pair) for pair in pairs))
    return len(pairs) * len(block) / 2**20 / (time.perf_counter() - start), times


def summary(values):
    values.sort()
    return [round(values[math.ceil(p * len(values) / 100) - 1], 3) for p in (50, 95, 99)]


async def sweep(args):
    ctx, tls = certificate(args.openssl) if args.openssl else (None, {})
    sessions = []
    async with await asyncio.start_server(
        lambda r, w: echo(r, w, sessions), HOST, 0, backlog=1024, ssl=ctx
    ) as server:
        upstream = server.sockets[0].getsockname()[1]
        order = ["before", "after"]
        if args.reverse:
            order.reverse()
        block = bytes(range(256)) * 256
        # A synthetic record exercises the replay classifier before steady traffic.
        initial = bytes([22, 3, 3, 7, 251, 1, 0, 7, 247]) + bytes(2039)
        for width in args.widths:
            async with AsyncExitStack() as stack, asyncio.timeout(60 + 6 * args.rounds):
                engines = {}
                metrics = {}
                for name in order:
                    port, proc = await stack.enter_async_context(core(getattr(args, name), upstream, tls))
                    pairs, setup = [], []
                    sessions.clear()
                    try:
                        for _ in range(width // 32):
                            batch = await asyncio.gather(*(connect(port, stack, setup) for _ in range(32)))
                            pairs.extend(batch)
                    except Exception as exc:
                        exc.add_note(f"{name}, width={width}, established={len(setup)}")
                        raise
                    stack.push_async_callback(finish, pairs)
                    if tls and len(sessions) != width:
                        raise ValueError("missing handshakes")
                    metrics[name] = dict(setup_32_ms=summary(setup), resumed=sum(sessions), burst_p99=[])
                    engines[name] = proc, pairs, [], []
                await asyncio.sleep(0.05)
                parked = {name: proc.memory_info().rss / 2**20
                          for name, (proc, *_) in engines.items()}
                for trial in range(-1, args.rounds):
                    for name in order:
                        _, pairs, rates, times = engines[name]
                        rate, samples = await burst(pairs, initial if trial < 0 else block)
                        if trial < 0:
                            metrics[name]["first_ms"] = summary(samples)
                        else:
                            rates.append(rate)
                            times.extend(samples)
                            metrics[name]["burst_p99"].append(summary(samples)[2])
                    order.reverse()
                for name, (proc, _, rates, times) in engines.items():
                    mem = proc.memory_info()
                    median = statistics.median(rates)
                    mad = statistics.median(abs(r - median) for r in rates)
                    typical_tail = statistics.median(metrics[name].pop("burst_p99"))
                    print(json.dumps(dict(
                        engine=name, width=width, rounds=args.rounds, tls=bool(tls), **metrics[name],
                        median_burst_p99_ms=round(typical_tail, 3),
                        waiting_mib=round(parked[name], 2),
                        peak_mib=round(mem.peak_wset / 2**20, 2) if hasattr(mem, "peak_wset") else None,
                        mib_s=round(median, 2), mad_pct=round(100 * mad / median, 2),
                        p50_p95_p99_ms=summary(times),
                    )), flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--before", type=Path, required=True)
    parser.add_argument("--after", type=Path, required=True)
    parser.add_argument("--openssl", help="OpenSSL executable for the TLS case")
    parser.add_argument("--reverse", action="store_true", help="reverse the initial process order")
    parser.add_argument("--rounds", type=int, default=12)
    parser.add_argument("--widths", type=int, nargs="+", choices=[64, 256, 512, 1024],
                        default=[64, 256, 512, 1024])
    options = parser.parse_args()
    if options.rounds < 2:
        parser.error("at least two rounds required")
    asyncio.run(sweep(options))
