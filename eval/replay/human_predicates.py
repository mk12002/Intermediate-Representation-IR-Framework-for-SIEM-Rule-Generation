"""Run every shaped `column op literal` filter from human-written and
LLM-written rules on the recorded events. No DEAD filter should return rows.
"""
import json
import sys
from collections import Counter
from pathlib import Path

from eval.replay.run import ROOT, execute
from src.liveness.liveness import check
from src.liveness.run import SHAPES, analyze

IM = {"ASimProcessEvent": "_Im_ProcessCreate", "ASimFileEvent": "_Im_FileEvent", "ASimRegistryEvent": "_Im_RegistryEvent"}
TABLES = {**IM, **{t: t for t in ("DeviceProcessEvents", "DeviceFileEvents", "DeviceImageLoadEvents", "DeviceNetworkEvents", "DeviceRegistryEvents")}}
OPS = {"==", "!=", "=~", "in", "in~", "!in", "has", "contains", "startswith", "endswith", "has_any"}


def human():
    out = {}
    for f in ("detections_raw", "hunting_raw", "solutions_raw", "detections_raw_non_asim"):
        for l in (ROOT / f"data/raw/{f}.jsonl").read_text(encoding="utf-8").splitlines():
            out.setdefault(json.loads(l)["query"], 1)
    for n in ("Defender", "Sentinel"):
        for l in (ROOT / f"data/benchmarks/nl2kql/{n}_Evaluation.jsonl").read_text(encoding="utf-8").splitlines():
            if l.strip():
                out.setdefault(json.loads(l)["baseline"], 1)
    return list(out)


def main():
    if len(sys.argv) > 1:
        kql = {r[c]["kql"] for p in sys.argv[1:] for r in map(json.loads, open(p, encoding="utf-8")) for c in r if isinstance(r[c], dict)}
    else:
        kql = human()
    shapes = json.loads(SHAPES.read_text(encoding="utf-8"))
    seen = {}
    for r in analyze([{"id": i, "kql": q} for i, q in enumerate(sorted(kql))], workers=2).values():
        for p in r.get("preds", []):
            sh = shapes.get(p["table"], {}).get(p["col"])
            if not (p["schemaCol"] and p["table"] in TABLES and sh and p["values"] and p["op"] in OPS and not p["wrap"]):
                continue
            vals = [v for v in p["values"] if isinstance(v, str)][:200]
            if vals:
                l = ", ".join('"' + v.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n") + '"' for v in vals)
                if p["op"].strip("!~") == "in" or p["op"] == "has_any":
                    l = f"({l})"
                seen[f"{TABLES[p['table']]} | where {p['col']} {p['op']} {l}"] = check(sh, p["op"], vals)[0]
    q = [{"id": i, "kql": k + " | take 1", "v": v} for i, (k, v) in enumerate(seen.items())]
    E = execute(q)
    c = Counter((x["v"], "error" if E[x["id"]]["error"] else "match" if E[x["id"]]["rows"] else "no match") for x in q)
    print(len(kql), "queries,", len(q), "distinct filters:", dict(c))
    print(Counter(E[x["id"]]["error"] for x in q if E[x["id"]]["error"]).most_common(5))
    for x in q:
        if x["v"] == "DEAD":
            print("  DEAD", "MATCHED!" if E[x["id"]]["rows"] > 0 else "", x["kql"][:170])


if __name__ == "__main__":
    main()
