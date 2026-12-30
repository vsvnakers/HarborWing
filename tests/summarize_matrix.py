"""Summarize interleaved bench_matrix and bench_scale JSONL without dropping failures."""

import argparse
import json
from collections import defaultdict
from math import ceil
from pathlib import Path
from statistics import median


def tails(records, key):
    samples = sorted(t for row in records for t in row[key])
    return [samples[ceil(q * len(samples)) - 1] for q in (0.95, 0.99)]


def metrics(records):
    scale = records[0]["case"] == "scale"
    dns = records[0]["case"] in ("fake", "dns")
    result = {}
    for key in ("rate", "rss", "ready_ms", "idle_pct", "reload_ms", "reload_rss"):
        if key in records[0]:
            result[key] = round(median(r[key] for r in records), 3)
    if scale:
        result["cpu_us_lookup"] = round(
            median(
                1000 * r["cpu_ms"] / (len(r["ip"]) + len(r["domain"])) for r in records
            ),
            3,
        )
        for key in ("ip", "domain"):
            result[f"{key}_p95_p99_us"] = tails(records, key)
    else:
        result["cpu_ms_1k" if dns else "cpu_ms_mib"] = round(
            median(r["cpu_ms"] / r["units"] for r in records) * (1000 if dns else 1), 3
        )
        result["p95_p99_us"] = tails(records, "us")
        if "upstream" in records[0]:
            result["upstream"] = sum(r["upstream"] for r in records)
    return result


def summarize(path, rounds):
    groups = defaultdict(lambda: defaultdict(dict))
    with path.open(encoding="utf-8") as stream:
        for line in stream:
            row = json.loads(line)
            if "error" in row:
                raise ValueError(f"benchmark failed: {row}")
            case = row["case"]
            if case == "scale":
                case += f"-{row['nodes']}-{row['count']}"
            trials = groups[case][row["engine"]]
            if row["trial"] in trials:
                raise ValueError("duplicate trial")
            trials[row["trial"]] = row
    if not groups:
        raise ValueError("no results")
    expected = set(range(rounds))
    engines = set(next(iter(groups.values())))
    if not {"rust", "mihomo"}.issubset(engines):
        raise ValueError("missing engine")
    results = {}
    for case, tables in groups.items():
        if set(tables) != engines or any(set(t) != expected for t in tables.values()):
            raise ValueError(f"incomplete trials for {case}")
        result = {name: metrics(list(t.values())) for name, t in tables.items()}
        for name in sorted(engines - {"rust"}):
            ratios = [
                tables["rust"][i]["rate"] / tables[name][i]["rate"] for i in expected
            ]
            result[f"vs_{name}_pct"] = round(100 * (median(ratios) - 1), 2)
            result[f"wins_{name}"] = sum(x > 1 for x in ratios)
        results[case] = result
    return results


if __name__ == "__main__":
    cli = argparse.ArgumentParser()
    cli.add_argument("path", type=Path)
    cli.add_argument("--rounds", type=int, required=True)
    args = cli.parse_args()
    print(json.dumps(summarize(args.path, args.rounds), indent=2))
