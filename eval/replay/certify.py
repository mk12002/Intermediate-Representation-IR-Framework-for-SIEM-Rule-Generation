"""Certify rules by execution: does each one fire on a well-formed event?

    python -m eval.replay.certify gold                       human reference rules of the v2 set
    python -m eval.replay.certify eval/results/v2/<m>.jsonl  every condition of one model
"""
import json
import sys
from collections import Counter
from pathlib import Path

from eval.replay.run import ROOT, execute
from src.liveness.witness import certify


def main(arg):
    if arg == "gold":
        rows = [{"id": f"gold\n{d['rule_id']}", "kql": d["gt"]} for d in json.loads((ROOT / "eval/v2_set.json").read_text(encoding="utf-8")) if d["focus"]]
    else:
        rows = [{"id": f"{c}\n{r['rule_id']}", "kql": v["kql"]} for r in map(json.loads, open(arg, encoding="utf-8")) for c, v in r.items() if isinstance(v, dict)]
    R = certify(rows, execute)
    kql = {r["id"]: r["kql"] for r in rows}
    for g in dict.fromkeys(k.split("\n")[0] for k in R):
        S = [v for k, v in R.items() if k.split("\n")[0] == g]
        near = Counter((n.split(":")[0], f) for v in S for n, f in v.get("near", {}).items())
        print(f"{g:14} n={len(S)}", dict(Counter(v["status"] for v in S)), "| checker dead but fires:",
              sum(v["status"] == "certified" and v["live"]["dead"] for v in S), "| near misses (kind, still fires):", dict(near))
    out = ROOT / "eval/results/v2" / f"certified_{Path(arg).stem}.json"
    out.write_text(json.dumps({k: {**v, "kql": kql[k]} for k, v in R.items()}, indent=1), encoding="utf-8")


if __name__ == "__main__":
    main(sys.argv[1])
