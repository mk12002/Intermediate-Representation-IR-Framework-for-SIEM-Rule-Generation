"""v2 experiment: how often do LLMs write valid-but-dead rules, and what fixes it?

    python -m eval.run_v2 --model qwen2.5-coder:7b [--limit N]

Conditions (paired: all repair arms start from the same first draft):
  direct        field names, types and parser name in the prompt
  direct+docs   same, plus Microsoft's documented example value per field
  parser        direct, then up to 3 repairs driven by official-parser errors
  parser+live   direct, then up to 3 repairs driven by parser errors AND
                liveness errors (this work); same call budget as `parser`
  docs+parser   direct+docs, then the `parser` loop
  parser+review `parser`, and once the query is valid, one generic request to
                re-check every filter against real column values (no checker);
                same call budget. Tests whether the checker is needed at all.
Generation is deterministic (temperature 0, fixed seed), so an identical
conversation is sent once and its answer reused across conditions.
The gold table is given to every condition, so table choice is not measured.
Results append to eval/results/v2/<model>.jsonl and reruns resume.
"""
import argparse
import functools
import hashlib
import json
import os
import re
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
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


OPTIONS = {"temperature": 0, "seed": 7, "num_ctx": 6144, "num_predict": 700}
CACHE = Path(".local/llm_cache")


def extract(txt: str) -> str:
    """The first code block; a block cut off by the length limit still counts."""
    m = re.search(r"```\w*[ \t]*\n(.*?)(?:```|\Z)", txt, re.S)
    return (m.group(1) if m else unfence(txt)).strip()


def looping(txt: str, k: int = 60, times: int = 3) -> bool:
    """Greedy decoding of small models can repeat forever; the third copy of
    the last 60 characters ends the answer (applied to every condition)."""
    return len(txt) > k * times and txt.count(txt[-k:]) >= times


def ask(client, model, msgs) -> str:
    key = hashlib.sha256(json.dumps([model, msgs, OPTIONS]).encode()).hexdigest()
    f = CACHE / f"{key}.json"
    if not f.exists():
        txt, n, stop = "", 0, "stop"
        stream = client.chat(model=model, messages=msgs, options=OPTIONS, stream=True)
        for r in stream:
            txt += r["message"]["content"]
            n += 1
            if r["done"]:
                stop = r["done_reason"]
            elif n % 5 == 0 and looping(txt):
                stop = "loop"
                stream.close()
                break
        CACHE.mkdir(parents=True, exist_ok=True)
        f.write_text(json.dumps({"text": txt, "stop": stop, "chunks": n}), encoding="utf-8")
    return extract(json.loads(f.read_text(encoding="utf-8"))["text"])


@functools.lru_cache(maxsize=None)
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


REVIEW = ("The query parses. Now check every filter: could it match the values this column really holds in Microsoft Sentinel data? "
          "Fix any filter that could not, keep the detection logic, and return the full query in one ```kql block.")


def repair(client, model, base, first, table, live: bool = False, review: bool = False) -> dict:
    cur, msgs, trace = first, list(base), [first]
    for _ in range(BUDGET):
        if cur["valid"] and review:
            review = False
            msgs = msgs + [{"role": "assistant", "content": f"```kql\n{cur['kql']}\n```"}, {"role": "user", "content": REVIEW}]
            cur = verdict(ask(client, model, msgs))
            trace.append(cur)
            continue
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
    ap.add_argument("--set", default="eval/v2_set.json", help="eval/sigma_set.json is the fresh, untuned test set")
    ap.add_argument("--out", help="result folder name under eval/results")
    ap.add_argument("--focus", action="store_true", help="only tables with path/name/hash columns")
    a = ap.parse_args()
    client = ollama.Client(host=os.getenv("OLLAMA_BASE_URL", "http://127.0.0.1:11434"), timeout=300)
    data = [d for d in json.loads(Path(a.set).read_text(encoding="utf-8")) if d["focus"] or not a.focus][: a.limit]
    out = Path("eval/results", a.out or ("sigma" if "sigma" in a.set else "v2")) / (re.sub(r"\W+", "_", a.model) + ".jsonl")
    out.parent.mkdir(parents=True, exist_ok=True)
    done = {json.loads(l)["rule_id"] for l in out.read_text(encoding="utf-8").splitlines()} if out.exists() else set()
    lock = threading.Lock()

    def one(d):
        t0 = time.time()
        msgs = lambda docs: [{"role": "system", "content": SYSTEM.format(parser=PARSER.get(d["table"], d["table"]), fields=fields(d["table"], docs))},
                             {"role": "user", "content": d["nl"]}]
        base, dbase = msgs(False), msgs(True)
        first, dfirst = verdict(ask(client, a.model, base)), verdict(ask(client, a.model, dbase))
        rec = {"rule_id": d["rule_id"], "table": d["table"], "v1_use": d["v1_use"], "model": a.model, "direct": first,
               "direct+docs": dfirst,
               "parser": repair(client, a.model, base, first, d["table"]),
               "docs+parser": repair(client, a.model, dbase, dfirst, d["table"]),
               "parser+review": repair(client, a.model, base, first, d["table"], review=True),
               "parser+live": repair(client, a.model, base, first, d["table"], live=True)}
        rec["secs"] = round(time.time() - t0, 1)
        with lock, out.open("a", encoding="utf-8") as f:
            f.write(json.dumps(rec) + "\n")
            print(d["table"], rec["secs"], *(f"{c}:{'V' if rec[c]['valid'] else 'x'}{'D' if rec[c]['dead'] else '-'}" for c in list(rec)[4:10]), flush=True)

    # The model server handles one request at a time; the extra worker only lets
    # parser checks run while another item is generating.
    def safe(d):
        try:
            one(d)
        except Exception as e:  # machine failure, not a model result: leave it for the next run
            print("SKIPPED", d["rule_id"], type(e).__name__, str(e)[:200], flush=True)
            return 1
        return 0

    with ThreadPoolExecutor(2) as ex:
        skipped = sum(ex.map(safe, [d for d in data if d["rule_id"] not in done]))
    sys.exit(f"{skipped} items skipped; run again to finish them" if skipped else 0)


if __name__ == "__main__":
    main()
