"""Summarise eval/results/v2/<model>.jsonl. Each rule appears once, so items
are independent; tests are paired (exact McNemar), CIs are Wilson.

`kept` guards against gaming: of the dead literals in the first draft, how
many still appear (as a file name / hash / address) after repair? Deleting the
filter also silences the checker, and must not count as a fix.
"""
import json
import re
import sys
from pathlib import Path

from scipy.stats import binomtest
from statsmodels.stats.proportion import proportion_confint

CONDS = ("direct", "direct+docs", "parser", "docs+parser", "parser+review", "parser+live")
good = lambda v: v["valid"] and not v["dead"]
core = lambda x: re.split(r"[\\/]", str(x).lower())[-1].removesuffix(".exe")


def ci(k, n):
    if not n:
        return "n/a"
    lo, hi = proportion_confint(k, n, method="wilson")
    return f"{k}/{n} = {k/n:5.1%} [{lo:.0%}, {hi:.0%}]"


def mcnemar(a, b):
    x, y = sum(p and not q for p, q in zip(a, b)), sum(q and not p for p, q in zip(a, b))
    return x, y, (binomtest(x, x + y).pvalue if x + y else 1.0)


def report(R, title):
    n = len(R)
    print(f"\n## {title} (n={n})")
    for c in CONDS:
        V = [r[c] for r in R]
        val = sum(v["valid"] for v in V)
        print(f"{c:14} valid {ci(val, n):28} dead|valid {ci(sum(v['valid'] and v['dead'] for v in V), val):28}"
              f" valid&live {ci(sum(map(good, V)), n):28} calls {sum(v.get('calls', 1) for v in V)/n:.2f}")
    G = {c: [good(r[c]) for r in R] for c in CONDS}
    for a in CONDS[1:-1]:
        l, w, p = mcnemar(G[a], G["parser+live"])
        print(f"  valid&live, parser+live vs {a}: gained {w}, lost {l}, exact McNemar p={p:.3g}")
    D = [r for r in R if r["direct"]["dead"]]
    kept = gone = 0
    for r in D:
        lits = {core(x) for f in r["direct"]["findings"] if f["verdict"] == "DEAD" and not f["in_or"] for x in f["values"]}
        if good(r["parser+live"]):
            k = any(t and t in r["parser+live"]["kql"].lower() for t in lits)
            kept += k; gone += not k
    print(f"  first drafts dead: {len(D)}; repaired to valid&live: {kept + gone}, literal kept {kept}, literal deleted {gone}")


def main():
    files = [Path(p) for p in sys.argv[1:]] or sorted(p for p in Path("eval/results").glob("*/*.jsonl") if not p.name.startswith(("smoke", "pilot")))
    focus = {d["rule_id"]: d["focus"] for f in ("eval/v2_set.json", "eval/sigma_set.json")
             for d in json.loads(Path(f).read_text(encoding="utf-8"))}
    for p in files:
        R = [json.loads(l) for l in p.read_text(encoding="utf-8").splitlines()]
        if not R:
            continue
        name = f"{R[0]['model']} [{p.parent.name}]"
        report([r for r in R if focus[r["rule_id"]]], f"{name}: tables with path/name/hash columns")
        for lab, f in (("ASIM", lambda t: t.startswith("ASim")), ("native Defender", lambda t: not t.startswith("ASim"))):
            S = [r for r in R if focus[r["rule_id"]] and f(r["table"])]
            if S:
                report(S, f"{name}: {lab}")


if __name__ == "__main__":
    main()
