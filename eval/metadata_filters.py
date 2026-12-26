"""How many valid rules carry an impossible bookkeeping filter (src/liveness/metadata.py)?

    python -m eval.metadata_filters
Supplementary analysis, designed after the test results were seen.
`form` keeps only the dead filters whose rule was validated on recorded events
(path, file name, hash, IP). `frozen` is the protocol's count, which also holds
EventSubType values outside a list that the docs introduce with "include".
"""
import json
from pathlib import Path

from eval.analyze_v2 import ci
from src.liveness.metadata import findings
from src.liveness.run import analyze


def main():
    for s in ("eval/v2_set.json", "eval/sigma_set.json"):
        D = json.loads(Path(s).read_text(encoding="utf-8"))
        A = analyze([{"id": d["rule_id"], "kql": d["gt"]} for d in D], workers=2)
        F = {i: findings(r) for i, r in A.items()}
        print(f"human references {s}: impossible {sum(any(f['level'] == 'impossible' for f in x) for x in F.values())},"
              f" undocumented {sum(any(f['level'] == 'undocumented' for f in x) for x in F.values())} of {len(D)}")
    out = {}
    for p in sorted(Path("eval/results").glob("*/*.jsonl")):
        if p.parent.name not in ("v2", "sigma_strict"):
            continue
        R = [json.loads(l) for l in p.read_text(encoding="utf-8").splitlines()]
        for c in ("parser", "docs+parser", "parser+live"):
            V = {r["rule_id"]: r[c] for r in R if r[c]["valid"]}
            A = {k: v for k, v in analyze([{"id": i, "kql": v["kql"]} for i, v in V.items()], workers=2).items() if v["valid"]}
            frozen = {i for i in A if V[i]["dead"]}
            form = {i for i in A if any(f["verdict"] == "DEAD" and not f["in_or"] and f["shape"] != "enum" for f in V[i]["findings"])}
            F = {i: findings(r) for i, r in A.items()}
            imp = {i for i, x in F.items() if any(f["level"] == "impossible" and not f["in_or"] for f in x)}
            und = {i for i, x in F.items() if any(f["level"] == "undocumented" and not f["in_or"] for f in x)}
            n = len(A)
            print(f"{p.parent.name}/{p.stem:18} {c:12} frozen {len(frozen):3} form {ci(len(form), n):24} impossible metadata {ci(len(imp), n):24}"
                  f" either {ci(len(form | imp), n):24} undocumented EventType {len(und)}")
            out[f"{p.parent.name}/{p.stem}/{c}"] = {"valid": n, "dead_frozen": len(frozen), "wrong_form": len(form), "impossible_metadata": len(imp),
                                                    "either": len(form | imp), "undocumented_event_type": len(und)}
    Path("eval/results/metadata_filters.json").write_text(json.dumps(out, indent=1), encoding="utf-8")


if __name__ == "__main__":
    main()
