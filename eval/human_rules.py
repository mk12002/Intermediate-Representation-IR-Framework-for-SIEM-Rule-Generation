"""Checker precision stress test: human-written rules should almost never be flagged."""
import json
import re
from pathlib import Path

from src.liveness.run import analyze

rows = {}
for f in ("detections_raw", "hunting_raw", "solutions_raw", "detections_raw_non_asim"):
    for l in Path(f"data/raw/{f}.jsonl").read_text(encoding="utf-8").splitlines():
        r = json.loads(l); rows.setdefault(r["query"], {"id": f"{r['rule_id']}|{f}", "kql": r["query"], "src": r["source_file"]})
for n in ("Defender", "Sentinel"):
    for i, l in enumerate(x for x in Path(f"data/benchmarks/nl2kql/{n}_Evaluation.jsonl").read_text(encoding="utf-8").splitlines() if x.strip()):
        q = json.loads(l)["baseline"]; rows.setdefault(q, {"id": f"{i}|nl2kql_{n}", "kql": q, "src": n})
rows = list(rows.values()); src = {r["id"]: r for r in rows}
res = analyze(rows, workers=6)
shaped = lambda v: any(p["schemaCol"] for p in v["preds"])
for g in ("raw", "nl2kql"):
    x = {k: v for k, v in res.items() if g in k.split("|")[1]}
    val = {k: v for k, v in x.items() if v["valid"]}
    print(g, "distinct", len(x), "valid", len(val), "dead", sum(v["live"]["dead"] for v in x.values()), "valid&dead", sum(v["live"]["dead"] for v in val.values()),
          "dead_branch", sum(v["live"]["dead_branch"] for v in x.values()), "vacuous", sum(v["live"]["vacuous"] for v in x.values()), "crash", sum("crash" in v for v in x.values()))
flag = [{"id": k, "src": src[k]["src"].split("azure-sentinel")[-1], "valid": v["valid"], "dead": v["live"]["dead"], "findings": v["live"]["findings"]} for k, v in res.items() if v["live"]["findings"]]
Path("eval/results/v2/human_flags.json").write_text(json.dumps(flag, indent=1), encoding="utf-8")
for f in flag:
    print("DEAD" if f["dead"] else "arm ", f["src"][-70:], "|", *[(x["verdict"], re.sub(r"\s+", " ", x["text"])[:90]) for x in f["findings"][:2]])
