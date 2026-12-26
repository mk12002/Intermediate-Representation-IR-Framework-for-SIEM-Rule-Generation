"""v2 experiment: how often do LLMs write valid-but-dead rules, and what fixes it?

    python -m eval.run_v2 --model qwen2.5-coder:7b [--limit N]

Conditions (paired: all repair arms start from the same first draft):
  direct        field names, types and parser name in the prompt
  direct+docs   same, plus Microsoft's documented example value per field
  parser        direct, then up to 3 repairs driven by official-parser errors
  parser+live   direct, then up to 3 repairs driven by parser errors AND
                liveness errors (this work); same call budget as `parser`
The gold table is given to every condition, so table choice is not measured.
Results append to eval/results/v2/<model>.jsonl and reruns resume.
"""
import argparse
import json
import os
import re
import time
from pathlib import Path

import ollama

from src.liveness.run import SCHEMA, SHAPES, analyze, unfence

PARSER = {"ASimProcessEvent": "_Im_ProcessCreate", "ASimNetworkSession": "_Im_NetworkSession", "ASimDns": "_Im_Dns",
          "ASimWebSession": "_Im_WebSession", "ASimFileEvent": "_Im_FileEvent", "ASimAuthentication": "_Im_Authentication",
          "ASimRegistryEvent": "_Im_RegistryEvent", "ASimAuditEvent": "_Im_AuditEvent"}
SYSTEM = """You are a Microsoft Sentinel detection engineer. Write one KQL query implementing the detection the user describes.
Query the table {parser} (use exactly that name as the source table).
Only these columns exist:
{fields}
Return only the KQL query in one ```kql code block, no explanation."""
BUDGET = 3


def fields(table: str, docs: bool) -> str:
    cols = json.loads(SCHEMA.read_text(encoding="utf-8"))["tables"][table]
    sh = json.loads(SHAPES.read_text(encoding="utf-8"))[table]
    out = []
    for c, t in cols.items():
        s = sh.get(c, {})
        eg = s.get("example") or (", ".join(s["values"][:8]) if s.get("shape") == "enum" else "")
        out.append(f"{c}:{t}" + (f" (e.g. {eg})" if docs and eg else ""))
    return ("\n" if docs else ", ").join(out)


def ask(client, model, msgs) -> str:
    r = client.chat(model=model, messages=msgs, options={"temperature": 0, "seed": 7, "num_ctx": 8192, "num_predict": 700})
    txt = r["message"]["content"]
    m = re.search(r"```\w*\s*\n(.*?)```", txt, re.S)
    return (m.group(1) if m else unfence(txt)).strip()


def verdict(kql: str) -> dict:
    r = analyze([{"id": 0, "kql": kql}])[0]
    return {"kql": kql, "valid": r["valid"], "errors": [e["msg"] for e in r["errors"]][:4] or ([r["crash"]] if r.get("crash") else []),
            "dead": r["live"]["dead"], "dead_branch": r["live"]["dead_branch"], "vacuous": r["live"]["vacuous"],
            "findings": r["live"]["findings"]}


HINT = {"win_path": "it holds a full path such as {eg}, so compare with endswith \"\\\\name.exe\" (or has) instead",
        "basename": "it holds a bare file name such as {eg}, without folders",
        "hash": "it holds a hexadecimal hash of fixed length; use a real hash or remove the filter",
        "ip": "it holds a single IP address; use a real address or remove the filter",
        "enum": "its only documented values are: {vals}"}


def live_errors(v: dict, table: str) -> list[str]:
    sh = json.loads(SHAPES.read_text(encoding="utf-8"))[table]
    out = []
    for f in v["findings"]:
        s = sh.get(f["col"], {})
        why = "can never match" if f["verdict"] == "DEAD" else "is always true, so it filters nothing"
        out.append(f"`{f['text']}` {why}: for column {f['col']}, " + HINT[f["shape"]].format(
            eg=s.get("example") or "C:\\Windows\\explorer.exe", vals=", ".join(s.get("values", []))))
    return out


def repair(client, model, base, first, table, live: bool) -> dict:
    cur, msgs, trace = first, list(base), [first]
    for _ in range(BUDGET):
        errs = list(cur["errors"]) + (live_errors(cur, table) if live else [])
        if cur["valid"] and not (live and (cur["dead_branch"] or cur["vacuous"])):
            break
        errs = errs or ["the query does not read from the required table"]
        msgs = msgs + [{"role": "assistant", "content": f"```kql\n{cur['kql']}\n```"},
                       {"role": "user", "content": "The query was rejected:\n- " + "\n- ".join(errs) +
                        "\nFix only these problems, keep the detection logic, and return the full corrected query in one ```kql block."}]
        cur = verdict(ask(client, model, msgs))
        trace.append(cur)
    return {**trace[-1], "calls": len(trace), "trace": [t["kql"] for t in trace[:-1]]}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--model", required=True)
    ap.add_argument("--limit", type=int)
    ap.add_argument("--focus", action="store_true", help="only tables with path/name/hash columns")
    a = ap.parse_args()
    client = ollama.Client(host=os.getenv("OLLAMA_BASE_URL", "http://127.0.0.1:11434"), timeout=300)
    data = [d for d in json.loads(Path("eval/v2_set.json").read_text(encoding="utf-8")) if d["focus"] or not a.focus][: a.limit]
    out = Path("eval/results/v2") / (re.sub(r"\W+", "_", a.model) + ".jsonl")
    done = {json.loads(l)["rule_id"] for l in out.read_text(encoding="utf-8").splitlines()} if out.exists() else set()
    with out.open("a", encoding="utf-8") as f:
        for i, d in enumerate(data):
            if d["rule_id"] in done:
                continue
            t0 = time.time()
            prompt = lambda docs: [{"role": "system", "content": SYSTEM.format(parser=PARSER.get(d["table"], d["table"]), fields=fields(d["table"], docs))},
                                   {"role": "user", "content": d["nl"]}]
            base = prompt(False)
            first = verdict(ask(client, a.model, base))
            rec = {"rule_id": d["rule_id"], "table": d["table"], "v1_use": d["v1_use"], "model": a.model, "direct": first,
                   "direct+docs": verdict(ask(client, a.model, prompt(True))),
                   "parser": repair(client, a.model, base, first, d["table"], False),
                   "parser+live": repair(client, a.model, base, first, d["table"], True)}
            rec["secs"] = round(time.time() - t0, 1)
            f.write(json.dumps(rec) + "\n"); f.flush()
            print(i + 1, len(data), d["table"], rec["secs"], *(f"{c}:{'V' if rec[c]['valid'] else 'x'}{'D' if rec[c]['dead'] else '-'}"
                  for c in ("direct", "direct+docs", "parser", "parser+live")), flush=True)


if __name__ == "__main__":
    main()
