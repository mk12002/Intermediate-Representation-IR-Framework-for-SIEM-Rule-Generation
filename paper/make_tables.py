"""Write the paper's tables from the saved results.   python -m paper.make_tables"""
import json
from pathlib import Path

from statsmodels.stats.proportion import proportion_confint

M = [("qwen2_5_coder_7b", "Qwen2.5-Coder 7B"), ("gemma3_4b", "Gemma 3 4B"), ("llama3_1_8b", "Llama 3.1 8B"), ("phi4_mini", "Phi-4-mini 3.8B")]
C = [("direct", "Direct"), ("direct+docs", "\\ + example values"), ("parser", "Parser repair"), ("docs+parser", "\\ + example values"),
     ("parser+review", "\\ + self-review"), ("parser+live", "\\ + checker feedback"), ("parser+fix", "\\ + our repair")]
RES = Path("eval/results/sigma_strict")


def pct(k, n):
    lo, hi = proportion_confint(k, n, method="wilson")
    return f"{k} ({k/n:.0%}) [{lo*100:.0f}, {hi*100:.0f}]".replace("%", "\\%")


def main():
    meta = json.loads(Path("eval/results/metadata_filters.json").read_text(encoding="utf-8"))
    rows = []
    for f, n in M:
        d = meta[f"sigma_strict/{f}/parser"]
        v = d["valid"]
        cells = [pct(d[k], v) if v > 10 else str(d[k]) for k in ("wrong_form", "impossible_metadata", "either")]
        rows.append(f"{n} & {v} & " + " & ".join(cells) + r" \\")
    Path("paper/tab_dead.tex").write_text("\n".join(rows) + "\n", encoding="utf-8")
    rows = []
    for f, n in M[:3]:
        R = {(r := json.loads(l))["rule_id"]: r for l in (RES / f"{f}.jsonl").open(encoding="utf-8")}
        S = {(s["cond"], s["rule_id"]): s for s in json.loads((RES / f"{f}.intent.json").read_text(encoding="utf-8"))["scores"]}
        rows.append(rf"\multicolumn{{6}}{{l}}{{\emph{{{n}}}}} \\")
        for c, lab in C:
            s = [S[c, i] for i in R if (c, i) in S]
            valid = sum(r[c]["valid"] for r in R.values()) if c in next(iter(R.values())) else len(s)
            dead = sum(r[c]["valid"] and r[c]["dead"] for r in R.values()) if c != "parser+fix" else "0$^\\dagger$"
            rows.append(f"{lab} & {valid} & {dead} & {sum(x['detects'] for x in s)} & {sum(x['robust'] for x in s)} & {sum(x['detects'] and x['quiet'] for x in s)}" + r" \\")
        rows.append(r"\midrule")
    Path("paper/tab_behaviour.tex").write_text("\n".join(rows[:-1]) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
