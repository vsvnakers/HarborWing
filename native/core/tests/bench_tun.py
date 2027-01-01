"""Paired packet-provider sweep. Build tun_pressure from each snapshot first.

Requires psutil. Run with --before and --after pointing to the two examples.
All latency samples include the entire burst's submission time up to that reply.
"""

import argparse
import json
import statistics
import subprocess
import time
from pathlib import Path

import psutil


def run(path, mode, width, rounds):
    with subprocess.Popen([str(path.resolve()), mode, str(width), str(rounds)],
                          stdout=subprocess.PIPE, text=True) as child:
        proc = psutil.Process(child.pid)
        peak = 0
        start = time.monotonic()
        while child.poll() is None:
            try:
                mem = proc.memory_info()
                peak = max(peak, getattr(mem, "peak_wset", mem.rss))
            except psutil.NoSuchProcess:
                break
            if time.monotonic() - start > 90:
                child.kill()
                raise TimeoutError(mode)
            time.sleep(0.01)
        line = child.stdout.read()
        if child.wait():
            raise RuntimeError(f"{path.name} {mode} {width} failed")
    return dict(json.loads(line), peak_mib=round(peak / 2**20, 2))


def main():
    parser = argparse.ArgumentParser()
    for key in ("before", "after"):
        parser.add_argument("--" + key, type=Path, required=True)
    parser.add_argument("--rounds", type=int, default=24)
    parser.add_argument("--pairs", type=int, default=5)
    parser.add_argument("--widths", nargs="+", type=int, default=[64, 256, 512, 1024])
    parser.add_argument("--modes", nargs="+", default=["tcp", "bulk", "udp", "dns", "mixed"])
    args = parser.parse_args()
    for width in args.widths:
        for mode in args.modes:
            results = {"before": [], "after": []}
            for trial in range(args.pairs):
                for key in reversed(results) if trial % 2 else results:
                    row = run(getattr(args, key), mode, width, args.rounds)
                    results[key].append(row)
            incomplete = False
            for key, rows in results.items():
                complete = [
                    r for r in rows
                    if r["samples"] == width * args.rounds
                    and not (r["warmup_missing"] or r["missing"] or r["queue_drops"])
                ]
                incomplete |= len(complete) != len(rows)

                def median(field):
                    if complete:
                        return round(statistics.median(r[field] for r in complete), 2)
                    return None
                print(json.dumps(dict(
                    mode=mode, n=width, engine=key, complete=len(complete),
                    medians={field: median(field) for field in
                             ("p50_us", "p95_us", "p99_us", "pps", "peak_mib",
                              "burst_mad_pct", "pps_p10", "send_p99_us")
                             if all(field in r for r in rows)},
                    trials=rows,
                )), flush=True)
            if incomplete:
                raise RuntimeError(f"incomplete {mode} {width} sweep")


if __name__ == "__main__":
    main()
