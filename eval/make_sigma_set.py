"""Freeze the fresh test set: SigmaHQ rules nobody tuned on.

    python eval/sigma_convert.py <rules> <out.jsonl>      (pySigma environment)
    python -m eval.make_sigma_set <out.jsonl>

Eligibility is decided from the reference rule alone, before any model runs:
converted by pySigma, accepted by the official parser, filters on a full-path
or file-name column, has a real description, not dead, and certified (it fires
on an event built from its own logic). Then a seeded random sample is drawn.
"""
import json
import random
import sys
from collections import Counter
from pathlib import Path

from eval.replay.run import execute
from src.liveness.run import SHAPES, analyze
from src.liveness.witness import certify

QUOTA, POOL = {"process_creation": 120, "file_event": 40}, 1.7
TABLE = {"process_creation": "ASimProcessEvent", "file_event": "ASimFileEvent"}


def main():
    shapes = json.loads(SHAPES.read_text(encoding="utf-8"))
    R = [json.loads(l) for l in open(sys.argv[1], encoding="utf-8")]
    rng = random.Random(20261226)
    rng.shuffle(R)
    A = analyze([{"id": r["rule_id"], "kql": r["gt"]} for r in R], workers=2)

    def eligible(r):
        a, t = A[r["rule_id"]], TABLE[r["category"]]
        return (a["valid"] and a["tables"] == [t] and not a["live"]["findings"] and len(r["description"]) >= 40
                and any(shapes[t].get(p["col"], {}).get("shape") in ("win_path", "basename") for p in a["preds"]))

    E = [r for r in R if eligible(r)]
    print("converted", len(R), "eligible before certification", len(E), Counter(r["category"] for r in E))
    print("reference rules with a dead or vacuous filter:", sum(bool(a["live"]["findings"]) for a in A.values()))
    out = []
    for c, q in QUOTA.items():
        pool = [r for r in E if r["category"] == c][: int(q * POOL)]
        C = certify([{"id": r["rule_id"], "kql": r["gt"]} for r in pool], execute)
        print(c, Counter(C[r["rule_id"]]["status"] for r in pool))
        ok = [r for r in pool if C[r["rule_id"]]["status"] == "certified"][:q]
        out += [{"rule_id": r["rule_id"], "nl": f"{r['title']}. {r['description']}", "gt": r["gt"], "table": TABLE[c], "v1_use": "none",
                 "focus": True, "author": r["author"], "source": "SigmaHQ r2026-07-01, Detection Rule License 1.1"} for r in ok]
    rng.shuffle(out)
    Path("eval/sigma_set.json").write_text(json.dumps(out, indent=1, ensure_ascii=False), encoding="utf-8")
    print("frozen", len(out), Counter(r["table"] for r in out))


if __name__ == "__main__":
    main()
