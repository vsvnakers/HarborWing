"""Compare same-region subscription memory against a saved HarborWing binary."""
import argparse
import asyncio
import json
from pathlib import Path
from statistics import median
from time import perf_counter
from unittest.mock import patch

import bridge
import cores
from bench_cores import process_memory_mib


async def sample(binary, cfg):
    core = cores.create("rust")
    with patch.object(cores, "rust_binary", return_value=binary):
        try:
            start = perf_counter()
            await core.start(cfg)
            elapsed = (perf_counter() - start) * 1000
            await asyncio.sleep(0.05)
            rss, _ = process_memory_mib(core.proc.pid)
            if not rss:
                raise RuntimeError("RSS unavailable")
            return elapsed, rss
        finally:
            await core.stop()


async def main(previous):
    binaries = {"before": previous, "current": cores.rust_binary()}
    for size in (100, 1000, 2000):
        nodes = [dict(type="http", server="127.0.0.1", port=10000+i) for i in range(size)]
        cfg = bridge.config(nodes, 0, 0, "PROXY", "")
        cfg["node-regions"] = ["US"] * size
        results = {k: [] for k in binaries}
        for i in range(6):
            for key in (binaries if i % 2 else reversed(binaries)):
                value = await sample(binaries[key], cfg)
                if i:
                    results[key].append(value)
        for key, rows in results.items():
            latency, rss = map(median, zip(*rows))
            print(json.dumps(dict(nodes=size, version=key, ms=round(latency, 2), rss_mib=round(rss, 2))))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("previous", type=Path)
    asyncio.run(main(parser.parse_args().previous.resolve()))
