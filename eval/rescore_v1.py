"""Rescore the stored v1 outputs with the official parser and liveness check."""
import collections
import json
from pathlib import Path

from src.liveness.run import analyze

rd = lambda p: [json.loads(l) for l in Path(p).read_text(encoding="utf-8").splitlines() if l.strip()]
R = rd("eval/results/primary/comparison_raw.jsonl")
rows = [{"id": f"{s}|{r['pair_id']}", "kql": r.get(k)} for r in R
        for s, k in (("A", "system_a_kql"), ("B", "system_b_kql"), ("GT", "ground_truth_kql"))]
raw = [r for f in ("detections_raw", "solutions_raw", "hunting_raw") for r in rd(f"data/raw/{f}.jsonl")]
rows += [{"id": f"MS|{r['rule_id']}", "kql": r["query"]} for r in raw]
res = analyze(rows)
for s in ("A", "B", "GT", "MS"):
    x = {k: v for k, v in res.items() if k.startswith(s + "|")}
    c = collections.Counter(e["code"] for v in x.values() for e in v["errors"])
    print(s, "n", len(x), "valid", sum(v["valid"] for v in x.values()), "crash", sum("crash" in v for v in x.values()),
          "| dead", sum(v["live"]["dead"] for v in x.values()), "dead_branch", sum(v["live"]["dead_branch"] for v in x.values()),
          "valid&dead", sum(v["valid"] and v["live"]["dead"] for v in x.values()), "vacuous", sum(v["live"]["vacuous"] for v in x.values()), c.most_common(5))
Path("eval/results/v2/rescore_v1.json").write_text(json.dumps(res, indent=1), encoding="utf-8")
m = collections.Counter(e["msg"] for k, v in res.items() if k[:2] in ("GT", "MS") for e in v["errors"])
print(*m.most_common(25), sep="\n")
for k, v in res.items():
    if k[:2] == "MS" and v["live"]["findings"]:
        print(k[3:11], v["live"]["findings"][:3])
