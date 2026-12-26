"""Check and repair one KQL rule.

    python -m src.liveness rule.kql [--request "what the rule should detect"] [--prove]

--prove also builds an event the rule should catch and runs the rule on it
(needs the replay engine, see docs/NL-KQL/V2_FINDINGS.md).
"""
import argparse
import json
import sys
from pathlib import Path

from .repair import repair
from .run import analyze

sys.stdout.reconfigure(encoding="utf-8")
ap = argparse.ArgumentParser(prog="python -m src.liveness", description="Find and repair KQL filters that can never match.")
ap.add_argument("rule")
ap.add_argument("--request", default="")
ap.add_argument("--prove", action="store_true")
a = ap.parse_args()
kql = Path(a.rule).read_text(encoding="utf-8")
r = repair([{"id": 0, "kql": kql, "nl": a.request}])[0]
print("Result:", {"ok": "no dead filter found", "fixed": "repaired", "ask": "needs your input", "invalid": "not valid KQL"}[r["status"]])
if r["status"] == "invalid":
    print(*("  " + e["msg"] for e in analyze([{"id": 0, "kql": kql}])[0]["errors"]), sep="\n")
for old, new in r["changes"]:
    print(f"  {old}\n    -> {new}")
print(*("  Question: " + q for q in r["questions"]), *("  Warning: " + w for w in r["warnings"]), sep="\n")
if r["status"] == "fixed":
    print("\n" + r["kql"])
if a.prove and r["status"] in ("ok", "fixed"):
    from eval.replay.run import execute

    from .witness import certify
    c = certify([{"id": 0, "kql": r["kql"]}], execute)[0]
    print("\nProof:", {"certified": "the rule fires on this event"}.get(c["status"], c["status"]))
    if c["status"] == "certified":
        used = [k for k in c["event"] if k in r["kql"]]
        print(json.dumps({k: c["event"][k] for k in used}, indent=2, ensure_ascii=False))
        print(*(f"  Warning: still fires after {n}" for n, f in c["near"].items() if f), sep="\n")
sys.exit(r["status"] in ("ask", "invalid"))
