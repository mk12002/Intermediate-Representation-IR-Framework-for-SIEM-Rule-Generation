r"""Score rules by behaviour, independently of the liveness checker.

The reference rule (human-written) defines the events; the open engine decides.
  detects   fires on an event the reference rule fires on, with the program in
            C:\Windows\System32 or in another folder (either one is enough)
  robust    fires wherever the program sits, whenever the reference does
  quiet     stays silent on an ordinary event and on every near miss that also
            silences the reference rule
  pass      detects and quiet
Deleting a filter gains `detects` but loses `quiet`, so it cannot win. A rule
that looks at a field the reference ignores can fail although it is reasonable:
absolute numbers are a lower bound, comparisons between conditions are fair.

`parser+fix` (this work) = the `parser` result, then the deterministic repair of
src/liveness/repair.py. It costs no model call. `ask` counts as no rule.
"""
import json
import re
import sys
from collections import Counter
from pathlib import Path

from eval.analyze_v2 import ci, mcnemar
from eval.replay.run import ROOT, execute
from src.liveness.repair import repair
from src.liveness.run import analyze
from src.liveness.witness import _event, _load, candidates, near_misses

OURS = "parser+fix"
CONDS = ("direct", "direct+docs", "parser", "docs+parser", "parser+review", "parser+live", OURS, "docs+parser+fix")


def reference_events(items):
    """rule_id -> (table, [firing event sets], [silent event sets]); checked on the reference rule itself."""
    recs = analyze([{"id": d["rule_id"], "kql": d["gt"]} for d in items], workers=2)
    gt, jobs, cand = {d["rule_id"]: d["gt"] for d in items}, [], {}
    for i, rec in recs.items():
        cand[i] = candidates(rec, gt[i])
        jobs += [{"id": f"{i}\t{k}", "kql": gt[i], "events": {c["table"]: c["events"]}} for k, c in enumerate(cand[i])]
        jobs += [{"id": f"{i}\tempty", "kql": gt[i], "events": {c["table"]: []}} for c in cand[i][:1]]
    E, pick, jobs = execute(jobs), {}, []
    for i, cs in cand.items():
        hit = next((c for k, c in enumerate(cs) if E[f"{i}\t{k}"]["rows"] > 0), None)
        if hit is None or E[f"{i}\tempty"]["rows"] > 0:
            continue
        schema, shapes = _load()
        t, plain = hit["table"], _event(hit["table"], [], schema[hit["table"]], shapes.get(hit["table"], {}))
        plain.update({k: v for k, v in hit["events"][0].items() if k == "_time"})
        off = [ev for _, ev in near_misses(hit)] + [[plain] * len(hit["events"])]
        moved = [{k: re.sub(r"^C:\\Windows\\(?=[^\\]+$)", lambda _: "C:\\Windows\\System32\\", v) if isinstance(v, str) else v for k, v in e.items()}
                 for e in hit["events"]]
        pick[i] = (t, [hit["events"], moved] if moved != hit["events"] else [hit["events"]], off)
        jobs += [{"id": f"{i}\ton{k}", "kql": gt[i], "events": {t: ev}} for k, ev in enumerate(pick[i][1])]
        jobs += [{"id": f"{i}\t{k}", "kql": gt[i], "events": {t: ev}} for k, ev in enumerate(off)]
    E = execute(jobs)
    return {i: (t, [ev for k, ev in enumerate(on) if E[f"{i}\ton{k}"]["rows"] > 0], [ev for k, ev in enumerate(off) if E[f"{i}\t{k}"]["rows"] == 0]) for i, (t, on, off) in pick.items()}


def score(rules: dict, ref: dict) -> dict:
    """{(cond, rule_id): kql} -> {(cond, rule_id): {detects, quiet, error}}"""
    jobs = []
    for (c, i), q in rules.items():
        t, on, off = ref[i]
        jobs += [{"id": f"{c}\t{i}\t{k}", "kql": q, "events": {t: ev}} for k, ev in enumerate([*on, *off])]
    E, out = execute(jobs), {}
    for c, i in rules:
        n = len(ref[i][1])
        got = [E[f"{c}\t{i}\t{k}"] for k in range(n + len(ref[i][2]))]
        out[c, i] = {"detects": any(g["rows"] > 0 for g in got[:n]), "robust": all(g["rows"] > 0 for g in got[:n]),
                     "quiet": all(g["rows"] <= 0 for g in got[n:]), "error": next((g["error"] for g in got if g["error"]), None)}
    return out


def main(path, set_path):
    items = {d["rule_id"]: d for d in json.loads(Path(set_path).read_text(encoding="utf-8"))}
    R = [json.loads(l) for l in open(path, encoding="utf-8")]
    ref = reference_events([items[r["rule_id"]] for r in R])
    n_all, R = len(R), [r for r in R if r["rule_id"] in ref]
    fix = repair([{"id": f"{c}\t{r['rule_id']}", "kql": r[c]["kql"], "nl": items[r["rule_id"]]["nl"]} for r in R for c in ("parser", "docs+parser")])
    rules = {(c, r["rule_id"]): r[c]["kql"] for r in R for c in CONDS[:6] if r[c]["valid"]}
    for r in R:
        for c in ("parser", "docs+parser"):
            f = fix[f"{c}\t{r['rule_id']}"]
            if f["status"] in ("ok", "fixed"):
                rules[c + "+fix", r["rule_id"]] = f["kql"]
    S = score(rules, ref)
    ok = lambda c, i, k: (S[c, i]["detects"] and S[c, i]["quiet"]) if k == "pass" else S[c, i][k]
    get = lambda c, k: [(c, r["rule_id"]) in S and bool(ok(c, r["rule_id"], k)) for r in R]
    n = len(R)
    print(f"\n## {R[0]['model']} on {Path(set_path).stem}: {n} rules ({n_all - n} without reference events)")
    st = Counter(fix[f"parser\t{r['rule_id']}"]["status"] for r in R)
    print("deterministic repair of the parser result:", dict(st))
    for c in CONDS:
        det = get(c, "detects")
        print(f"{c:16} detects {ci(sum(det), n):26} pass {ci(sum(get(c, 'pass')), n):26} robust {ci(sum(get(c, 'robust')), n):26} engine errors {sum(bool(S[c, r['rule_id']]['error']) for r in R if (c, r['rule_id']) in S)}")
    for c in CONDS[:6]:
        l, w, p = mcnemar(get(c, "pass"), get(OURS, "pass"))
        print(f"  pass, {OURS} vs {c}: gained {w}, lost {l}, exact McNemar p={p:.3g}")
    out = Path(path).with_suffix(".intent.json")
    out.write_text(json.dumps({"n": n, "repair": {k: v for k, v in fix.items() if v["status"] in ("fixed", "ask")},
                               "scores": [{"cond": c, "rule_id": i, **v, "kql": rules[c, i]} for (c, i), v in S.items()]}, indent=1), encoding="utf-8")


if __name__ == "__main__":
    main(*sys.argv[1:3])
