"""Build the v2 prevalence set: every distinct ASIM rule description whose
Microsoft-written query passes the official parser. Flags v1 contamination."""
import json
import re
from pathlib import Path

from src.liveness.run import analyze

rd = lambda f: [json.loads(l) for l in Path(f"data/raw/{f}.jsonl").read_text(encoding="utf-8").splitlines()]
ids = lambda p: {x["rule_id"] if isinstance(x, dict) else x for x in json.loads(Path(p).read_text(encoding="utf-8"))}
raw = rd("detections_raw") + rd("hunting_raw") + rd("solutions_raw")
res = analyze([{"id": r["rule_id"], "kql": r["query"]} for r in raw])
v1 = {"test": ids("data/splits/test_ids.json"), "train": ids("data/splits/train_ids.json"),
      "heldout": ids("eval/held_out_test.json"), "clarification": ids("eval/clarification_eval_set.json")}
seen, out, drop = set(), [], {"deprecated": 0, "duplicate": 0, "not_single_asim_or_invalid": 0}
for r in raw:
    d = re.sub(r"\s+", " ", r["description_raw"]).strip(" '\"")
    key = re.sub(r"\W+", "", d.lower())
    if "deprecated" in d.lower():
        drop["deprecated"] += 1; continue
    if key in seen:
        drop["duplicate"] += 1; continue
    a = res[r["rule_id"]]
    if not a["valid"] or len(a["tables"]) != 1:
        drop["not_single_asim_or_invalid"] += 1; continue
    seen.add(key)
    out.append({"rule_id": r["rule_id"], "nl": d, "gt": r["query"], "table": a["tables"][0],
                "v1_use": next((k for k, s in v1.items() if r["rule_id"] in s), "none"), "source_file": r["source_file"].split("azure-sentinel")[-1]})
Path("eval/v2_set.json").write_text(json.dumps(out, indent=1), encoding="utf-8")
import collections
print(len(raw), "->", len(out), drop, collections.Counter(o["table"] for o in out), collections.Counter(o["v1_use"] for o in out))

# NL2KQL (MIT) items: an independent benchmark v1 never touched.
nk = []
for n in ("Defender", "Sentinel"):
    for i, l in enumerate(x for x in Path(f"data/benchmarks/nl2kql/{n}_Evaluation.jsonl").read_text(encoding="utf-8").splitlines() if x.strip()):
        r = json.loads(l); nk.append({"rule_id": f"nl2kql_{n}_{i}", "nl": r["context"].strip(), "gt": r["baseline"]})
res = analyze([{"id": r["rule_id"], "kql": r["gt"]} for r in nk])
for r in nk:
    a = res[r["rule_id"]]
    if a["valid"] and len(a["tables"]) == 1:
        out.append({**r, "table": a["tables"][0], "v1_use": "none", "source_file": "NL2KQL"})
FOCUS = {"ASimProcessEvent", "ASimFileEvent", "ASimRegistryEvent", "SecurityEvent", "DeviceProcessEvents", "DeviceFileEvents",
         "DeviceRegistryEvents", "DeviceImageLoadEvents", "DeviceEvents", "DeviceNetworkEvents"}
for o in out:
    o["focus"] = o["table"] in FOCUS
out.sort(key=lambda o: not o["focus"])  # stable: focus items first
Path("eval/v2_set.json").write_text(json.dumps(out, indent=1), encoding="utf-8")
print("total", len(out), "focus", sum(o["focus"] for o in out), collections.Counter((o["source_file"] == "NL2KQL", o["table"]) for o in out if o["focus"]))
