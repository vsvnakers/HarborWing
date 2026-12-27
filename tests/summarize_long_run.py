"""Summarize mixed-load JSONL without hiding missing operations or slow failures."""
import argparse
from collections import Counter, defaultdict
import json
import math
from pathlib import Path
import statistics

EXPECTED = dict(large=16, short=20, dns=40, udp=40)


def summary(rows):
    groups = defaultdict(list)
    for row in rows:
        groups[row["engine"]].append(row)
    if not groups:
        raise ValueError("empty run")
    for engine, samples in groups.items():
        counts, errors = Counter(), Counter()
        for wave, sample in enumerate(samples):
            if sample["wave"] != wave:
                raise ValueError("missing or repeated wave")
            counts.update(sample["counts"])
            errors.update(sample["errors"])
        times = sorted(s["seconds"] for s in samples)
        private = [s["private"] for s in samples if s["private"] > 0]
        n = len(samples)
        yield dict(engine=engine, waves=n, elapsed=samples[-1]["elapsed"],
                   successes=counts, missing={k:n*v-counts[k] for k,v in EXPECTED.items()},
                   errors=errors, nonempty=sum(bool(s["active"]) for s in samples),
                   median_ms=round(statistics.median(times)*1000, 1),
                   p95_ms=round(times[math.ceil(.95*n)-1]*1000, 1),
                   private_mib=[private[0],max(private),private[-1]] if private else None)


if __name__ == "__main__":
    cli = argparse.ArgumentParser()
    cli.add_argument("path", type=Path)
    with cli.parse_args().path.open(encoding="utf-8-sig") as log:
        for item in summary(json.loads(line) for line in log if line.strip()):
            print(json.dumps(item, ensure_ascii=False))
