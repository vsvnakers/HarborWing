"""Summarize complete VMess/Fake-IP trials, retaining failure counts by metric."""
import argparse
from collections import defaultdict
import json
import math
from pathlib import Path
from statistics import median


def summarize(rows):
    trials=defaultdict(dict)
    for row in rows:
        trial,engine=row["trial"],row["engine"]
        if engine in trials[trial]:
            raise ValueError("duplicate engine/trial")
        trials[trial][engine]=row
    if not trials or sorted(trials)!=list(range(len(trials))):
        raise ValueError("empty or non-contiguous trials")
    others=set().union(*(set(t) for t in trials.values()))-{"rust"}
    if "mihomo" not in others:
        raise ValueError("missing reference")
    for engine in sorted(others):
        for metric in ("vmess_mib_s","fake_qps"):
            pairs=[]
            for trial in trials.values():
                pair=[trial.get(k,{}).get(metric) for k in ("rust",engine)]
                if all(type(v) in (float,int) and math.isfinite(v) and v>0 for v in pair):
                    pairs.append(pair)
            record=dict(metric=metric,reference=engine,attempts=len(trials),valid=len(pairs),
                        invalid=len(trials)-len(pairs))
            if pairs:
                rust,ref=zip(*pairs)
                record.update(rust_median=median(rust),reference_median=median(ref),
                              median_ratio=round(median(a/b for a,b in pairs),4),
                              wins=sum(a>b for a,b in pairs))
            yield record


if __name__=="__main__":
    cli=argparse.ArgumentParser()
    cli.add_argument("path",type=Path)
    with cli.parse_args().path.open(encoding="utf-8-sig") as log:
        for entry in summarize(json.loads(line) for line in log if line.strip()):
            print(json.dumps(entry))
