"""Measure first datagram delivery through fresh SOCKS associations on loopback."""
import argparse
import asyncio
from collections import Counter
import json
import secrets

from phase2_lab import Echo, HOST, client, datagram, peer, relay


class CountingEcho(Echo):
    def __init__(self):
        self.expected = None
        self.received = False

    def datagram_received(self, data, addr):
        if data == self.expected:
            self.received = True
        super().datagram_received(data, addr)


async def measure(engine, protocol, count):
    counts = Counter()
    loop = asyncio.get_running_loop()
    transport, echo = await loop.create_datagram_endpoint(CountingEcho, local_addr=(HOST, 0))
    try:
        dest = transport.get_extra_info("sockname")[1]
        async with peer(protocol) as (nodes, _), client(engine, nodes) as (port, _):
            for _ in range(count):
                async with relay(port) as sock:
                    echo.expected = secrets.token_bytes(1024)
                    echo.received = False
                    try:
                        await datagram(sock, dest, echo.expected)
                    except TimeoutError:
                        counts["timeout_after_echo" if echo.received else "timeout_before_echo"] += 1
                    else:
                        counts["success"] += 1
    finally:
        transport.close()
    print(json.dumps(dict(engine=engine, protocol=protocol, sessions=count, counts=counts)), flush=True)


async def main(count):
    for protocol in ("direct", "vmess"):
        for engine in ("rust", "mihomo"):
            await measure(engine, protocol, count)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--sessions", type=int, default=250)
    asyncio.run(main(parser.parse_args().sessions))
