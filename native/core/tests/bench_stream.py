"""Paired TUN long downloads. Requires the tun_pressure example and psutil."""
import argparse
import json
import statistics
from pathlib import Path

from bench_tun import run


def summary(rows):
    def median(field):
        return statistics.median(r[field] for r in rows)

    rate = median("mib_s")
    mad = statistics.median(abs(r["mib_s"] - rate) for r in rows)
    return {**{key: round(median(key), 3) for key in
               ("mib_s", "p50_ms", "p95_ms", "p99_ms", "peak_mib")},
            "mad_pct": round(100 * mad / rate, 2),
            "repeated": sum(r["repeated"] for r in rows)}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--before", type=Path, required=True)
    parser.add_argument("--after", type=Path, required=True)
    parser.add_argument("--pairs", type=int, default=5)
    parser.add_argument("--widths", nargs="+", type=int, default=[1, 64, 256, 512, 1024])
    parser.add_argument("--mib", type=int, default=64)
    args = parser.parse_args()
    for width in args.widths:
        results = {"before": [], "after": []}
        for i in range(args.pairs):
            for key in reversed(results) if i % 2 else results:
                row = run(getattr(args, key), "stream", width, args.mib)
                if row["mib"] != args.mib or row["n"] != width:
                    raise ValueError("incomplete stream")
                results[key].append(row)
        for key, rows in results.items():
            print(json.dumps(dict(n=width, engine=key, medians=summary(rows), trials=rows)),
                  flush=True)


if __name__ == "__main__":
    main()

