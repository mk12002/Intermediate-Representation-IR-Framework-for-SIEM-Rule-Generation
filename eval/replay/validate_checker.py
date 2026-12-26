"""Does the liveness verdict agree with what real events do?

For every program in the recordings and every name/path column, write the
filter in the forms rule authors use, run it on the recorded events with an
independent engine, and compare. The checker only sees documentation; it never
sees the recordings. A DEAD filter that returns rows is a false alarm; a LIVE
filter that returns none, for a program that IS in the recordings, is a miss.
"""
import json
import re
from collections import Counter, defaultdict
from pathlib import Path

from eval.replay.run import execute
from src.liveness.run import analyze

ROOT = Path(__file__).resolve().parents[2]
COLS = {"_Im_ProcessCreate": ["Process", "ActingProcessName"], "_Im_FileEvent": ["Process", "TargetFilePath"],
        "DeviceProcessEvents": ["FileName", "FolderPath", "InitiatingProcessFileName"], "DeviceFileEvents": ["FileName", "FolderPath"]}
lit = lambda s: '"' + s.replace("\\", "\\\\").replace('"', '\\"') + '"'
FORMS = {'== name': lambda n, p: f"== {lit(n)}", '=~ name': lambda n, p: f"=~ {lit(n)}", 'in~ (name)': lambda n, p: f"in~ ({lit(n)})",
         'has name': lambda n, p: f"has {lit(n)}", 'endswith name': lambda n, p: f"endswith {lit(n)}",
         'endswith \\name': lambda n, p: f"endswith {lit(chr(92) + n)}", 'startswith name': lambda n, p: f"startswith {lit(n)}",
         '=~ full path': lambda n, p: f"=~ {lit(p)}", '!= name': lambda n, p: f"!= {lit(n)}"}


def main():
    qs, size = [], {}
    for t, cols in COLS.items():
        R = [json.loads(l) for l in (ROOT / f".local/replay/{t}.jsonl").open(encoding="utf-8")]
        for c in cols:
            size[t, c] = len(R)
            seen = defaultdict(str)
            for r in R:
                # full path of the same thing the column names
                src = {"FileName": "FolderPath", "InitiatingProcessFileName": "InitiatingProcessFolderPath"}.get(c, c)
                p = r.get(src) or ""
                if "\\" in p:
                    seen[p.split("\\")[-1].lower()] = p
            for n, p in list(seen.items())[:60]:
                n = p.split("\\")[-1]
                qs += [{"id": len(qs) + k, "t": t, "c": c, "form": f, "n": n, "kql": f"{t} | where {c} {g(n, p)}"} for k, (f, g) in enumerate(FORMS.items())]
    A, E = analyze(qs), execute(qs)
    table, conf, wrong = defaultdict(Counter), Counter(), []
    for q in qs:
        L, e = A[q["id"]]["live"], E[q["id"]]
        v = "DEAD" if L["dead"] else "VACUOUS" if L["vacuous"] else "LIVE"
        real = "error" if e["error"] else "none" if e["rows"] == 0 else "all" if e["rows"] == size[q["t"], q["c"]] else "some"
        conf[v, real] += 1
        table[q["c"] if q["t"].startswith("Device") else "ASIM " + q["c"], q["form"]][v, real] += 1
        if (v, real) in {("DEAD", "some"), ("DEAD", "all"), ("LIVE", "none"), ("LIVE", "all"), ("VACUOUS", "some"), ("VACUOUS", "none")} or real == "error":
            wrong.append((v, real, q["kql"], e["error"]))
    print(len(qs), "filters;", "verdict x events returned:", dict(conf))
    for k, v in table.items():
        print(f"{k[0]:28}{k[1]:18}", dict(v))
    print("disagreements:", len(wrong), *wrong[:25], sep="\n  ")
    (ROOT / "eval/results/v2/checker_validation.json").write_text(json.dumps(
        {"filters": len(qs), "confusion": {" / ".join(k): v for k, v in conf.items()}, "disagreements": wrong}, indent=1), encoding="utf-8")


if __name__ == "__main__":
    main()
