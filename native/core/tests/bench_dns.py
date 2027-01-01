"""Compare warm A/AAAA cache hits on two loopback DNS listeners.

The isolated upstream answers exactly two initial queries per process. No
external name service is configured. Requires Python 3.10 or later and psutil.
"""
import argparse
import json
import math
import socket
import statistics
import subprocess
import time
from contextlib import ExitStack, contextmanager
from pathlib import Path

import psutil

HOST = "127.0.0.1"
QUESTION = b"\x01\x00\x00\x01" + bytes(6) + b"\x04host\x04test\x00"
ADDRESSES = {1: bytes([192, 0, 2, 17]), 28: bytes.fromhex("20010db8000000000000000000000011")}


def query(seq):
    kind = 28 if seq % 2 else 1
    return seq.to_bytes(2, "big") + QUESTION + bytes([0, kind, 0, 1])


def response(request):
    addr = ADDRESSES[request[-3]]
    return (request[:2] + b"\x81\x80\x00\x01\x00\x01" + bytes(4) + request[12:] +
            b"\xc0\x0c" + request[-4:] + (300).to_bytes(4, "big") + bytes([0, len(addr)]) + addr)


@contextmanager
def engine(path, upstream):
    with socket.socket() as probe:
        probe.bind((HOST, 0))
        port = probe.getsockname()[1]
    cfg = {"proxies": [], "rules": ["MATCH,DIRECT"], "dns": {
        "enable": True, "listen": f"{HOST}:{port}", "ipv6": True,
        "nameserver": [f"{HOST}:{upstream.getsockname()[1]}"],
    }}
    with subprocess.Popen([str(path.resolve())], stdin=subprocess.PIPE,
                          stdout=subprocess.PIPE) as proc:
        try:
            proc.stdin.write(json.dumps(cfg).encode() + b"\n")
            proc.stdin.flush()
            if not json.loads(proc.stdout.readline())["result"]["ready"]:
                raise RuntimeError("DNS listener unavailable")
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 * 1024 * 1024)
                sock.connect((HOST, port))
                sock.settimeout(2)
                for seq in range(2):
                    msg = query(seq)
                    sock.send(msg)
                    req, peer = upstream.recvfrom(4096)
                    if req != msg:
                        raise ValueError("unexpected query")
                    answer = response(req)
                    upstream.sendto(answer, peer)
                    if sock.recv(4096) != answer:
                        raise ValueError("cold reply mismatch")
                sock.settimeout(0.15)
                yield sock, psutil.Process(proc.pid)
        finally:
            proc.stdin.close()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()


def burst(sock, messages):
    sent = {}
    replies = []
    start = time.perf_counter_ns()
    for request in messages:
        sent[request[:2]] = time.perf_counter_ns()
        sock.send(request)
    while sent:
        try:
            reply = sock.recv(4096)
        except TimeoutError:
            break
        end = time.perf_counter_ns()
        key = reply[:2]
        replies.append((reply, (end - sent.pop(key)) / 1000))
    elapsed = (time.perf_counter_ns() - start) / 1e9
    for reply, _ in replies:
        seq = int.from_bytes(reply[:2], "big")
        ref = response(query(seq))
        offset = len(ref) - len(ADDRESSES[ref[24]]) - 6
        ttl = int.from_bytes(reply[offset:offset+4], "big")
        if not 0 < ttl <= 300 or (reply[:offset] + reply[offset+4:] != ref[:offset] + ref[offset+4:]):
            raise ValueError("cached response mismatch")
    return [latency for _, latency in replies], len(sent), len(replies) / elapsed


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--before", type=Path, required=True)
    parser.add_argument("--after", type=Path, required=True)
    parser.add_argument("--rounds", type=int, default=24, choices=range(2, 64))
    args = parser.parse_args()
    with ExitStack() as stack:
        upstream = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
        upstream.bind((HOST, 0))
        upstream.settimeout(2)
        engines = {key: stack.enter_context(engine(getattr(args, key), upstream))
                   for key in ("before", "after")}
        for width in (64, 256, 512, 1024):
            data = {key: ([], []) for key in engines}
            def cpu(key):
                usage = engines[key][1].cpu_times()
                return usage.user + usage.system
            start = {key: cpu(key) for key in engines}
            for i in range(args.rounds):
                messages = [query(i * width + j) for j in range(width)]
                for key in reversed(engines) if i % 2 else engines:
                    samples, missing, rate = burst(engines[key][0], messages)
                    data[key][0].extend(samples)
                    if not missing:
                        data[key][1].append(rate)
            for name, (samples, rates) in data.items():
                samples.sort()
                pct = [round(samples[math.ceil(p * len(samples) / 100) - 1], 1)
                       for p in (50, 95, 99)] if samples else None
                print(json.dumps(dict(engine=name, n=width, p50_p95_p99_us=pct,
                                      cpu_ms=round(1000 * (cpu(name) - start[name]), 2),
                                      qps=round(statistics.median(rates)) if rates else None,
                                      full_rounds=len(rates), missing=args.rounds * width - len(samples))),
                      flush=True)
        upstream.setblocking(False)
        try:
            upstream.recv(4096)
        except BlockingIOError:
            return
        raise RuntimeError("unexpected cache miss")


if __name__ == "__main__":
    main()
