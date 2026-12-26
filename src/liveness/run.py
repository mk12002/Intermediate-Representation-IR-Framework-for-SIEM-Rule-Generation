"""Run the official parser plus liveness analysis over many queries.

    analyze([{"id":..., "kql":...}]) -> {id: {"diags","tables","preds","live"}}
Work is split over a few node processes; each is independent.
"""
import json
import re
import subprocess
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from .liveness import classify

ROOT = Path(__file__).resolve().parents[2]
SCHEMA = ROOT / "data/schema/asim_typed_schema.json"
SHAPES = ROOT / "data/schema/asim_value_shapes.json"
_FENCE = re.compile(r"^\s*```\w*\s*\n(.*?)\n?```\s*$", re.S)

NO_QUERY = "the script only defines variables with let and never runs a query, so it returns nothing; end it with a query expression"


def unfence(q: str | None) -> str:
    m = _FENCE.match(q or "")
    return m.group(1) if m else (q or "")


def _shard(args):
    rows, d, i = args
    a, b = Path(d) / f"in{i}.jsonl", Path(d) / f"out{i}.jsonl"
    a.write_text("\n".join(json.dumps(r) for r in rows), encoding="utf-8")
    cmd = ["node", str(ROOT / "tools/kqlcheck/check.js"), str(SCHEMA), str(a), str(b)]
    for wait in (5, 20, None):  # node itself can die when the machine is short of memory
        try:
            subprocess.run(cmd, check=True, timeout=300, capture_output=wait is not None)
            break
        except subprocess.CalledProcessError:
            if wait is None:
                raise
            time.sleep(wait)
    return [json.loads(l) for l in b.read_text(encoding="utf-8").splitlines() if l]


def analyze(rows: list[dict], workers: int = 4) -> dict:
    shapes = json.loads(SHAPES.read_text(encoding="utf-8"))
    rows = [{"id": r["id"], "kql": unfence(r["kql"])} for r in rows]
    n = min(workers, max(1, len(rows) // 20))
    with tempfile.TemporaryDirectory() as d, ThreadPoolExecutor(n) as ex:
        recs = [x for part in ex.map(_shard, [(rows[i::n], d, i) for i in range(n)]) for x in part]
    out = {}
    for r in recs:
        r["live"] = classify(r, shapes)
        r["errors"] = [x for x in r["diags"] if x["sev"] == "Error"]
        if not r.get("crash") and not r["runs"]:
            r["errors"].append({"code": "NO_QUERY", "sev": "Error", "msg": NO_QUERY})
        r["valid"] = not r["errors"] and not r.get("crash") and bool(r["tables"])
        out[r["id"]] = r
    return out
