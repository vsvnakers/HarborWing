"""Alternating RSS samples for two native builds with 64 live echo streams."""
import argparse
import asyncio
from contextlib import AsyncExitStack
from pathlib import Path
from statistics import median
from unittest.mock import patch

import cores
from bench_cores import process_memory_mib
from phase2_lab import client, connect, lab


async def sample(binary, dest):
    with patch.object(cores, "rust_binary", return_value=binary):
        async with client("rust", []) as (port, core), AsyncExitStack() as stack:
            streams = [await stack.enter_async_context(connect(port, dest)) for _ in range(64)]
            data = bytes(range(256)) * 256

            async def exercise(r, w):
                w.write(data)
                await w.drain()
                if await r.readexactly(len(data)) != data:
                    raise ValueError("echo mismatch")

            await asyncio.gather(*(exercise(*pair) for pair in streams))
            await asyncio.sleep(.1)
            assert (await core.metrics())["activeTcp"] == len(streams)
            return process_memory_mib(core.proc.pid)[0]


async def main(builds):
    results = {path: [] for path in builds}
    async with lab() as (dest, _):
        for i in range(6):
            for binary in builds[::1 if i % 2 else -1]:
                rss = await sample(binary, dest)
                if i:
                    results[binary].append(rss)
    for binary, values in results.items():
        print(binary.name, "RSS MiB", round(median(values), 2), [round(v, 2) for v in values])


if __name__ == "__main__":
    cli = argparse.ArgumentParser()
    cli.add_argument("builds", type=Path, nargs=2)
    asyncio.run(asyncio.wait_for(main([p.resolve() for p in cli.parse_args().builds]), 60))
