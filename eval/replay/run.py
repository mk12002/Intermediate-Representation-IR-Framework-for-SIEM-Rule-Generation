"""Run queries on the recorded events with the open KustoLoco engine.

Build once (needs the .NET 10 SDK):
    dotnet build tools/kqlrun -c Release -o .local/kqlrun
"""
import json
import os
import re
import subprocess
import tempfile
from datetime import timezone
from pathlib import Path

from dateutil.parser import parse

ROOT = Path(__file__).resolve().parents[2]


IM = {"ASimProcessEvent": "_Im_ProcessCreate", "ASimNetworkSession": "_Im_NetworkSession", "ASimDns": "_Im_Dns", "ASimWebSession": "_Im_WebSession",
      "ASimFileEvent": "_Im_FileEvent", "ASimAuthentication": "_Im_Authentication", "ASimRegistryEvent": "_Im_RegistryEvent", "ASimAuditEvent": "_Im_AuditEvent"}
_FUNCS = {f: IM.get(d["table"], d["table"]) for f, d in json.loads((ROOT / "data/schema/asim_typed_schema.json").read_text(encoding="utf-8"))["functions"].items()}
_CALL = re.compile(r"(?<![\w\"'])(" + "|".join(sorted(map(re.escape, _FUNCS), key=len, reverse=True)) + r")(?!\w)(\s*\([^()]*(?:\([^()]*\)[^()]*)*\))?")


def plain_tables(kql: str) -> str:
    """Every parser spelling (imProcessCreate, _Im_ProcessCreate(starttime=...)) reads
    the one table that holds its events; parser arguments are dropped."""
    return _DATE.sub(_utc, _CALL.sub(lambda m: _FUNCS[m[1]], kql))


# Kusto reads every datetime literal as UTC. The open engine shifts the ones that
# end in "Z" by the local time zone, so all literals are written the same way.
_DATE = re.compile(r"\bdatetime\(\s*[\"']?([^\"')]+)[\"']?\s*\)")


def _utc(m):
    try:
        d = parse(m[1].strip())
    except (ValueError, OverflowError):
        return m[0]
    if d.tzinfo:
        d = d.astimezone(timezone.utc).replace(tzinfo=None)
    return f"datetime({d.isoformat()})"


def _times(events):
    fix = lambda e: {**e, "_time": _utc(_DATE.match(f"datetime({e['_time']})"))[9:-1]} if "_time" in e else e
    return events and {t: [fix(e) for e in ev] for t, ev in events.items()}


def execute(rows: list[dict], batch: int = 600) -> dict:
    """[{id, kql, events?}] -> {id: {rows, error}}; rows is -1 on error.

    Queries that bring their own events are independent, so they run in batches
    to limit memory. Queries on the recordings share one load of the tables.
    """
    if len(rows) > batch and all(r.get("events") for r in rows):
        return {k: v for i in range(0, len(rows), batch) for k, v in execute(rows[i:i + batch], batch).items()}
    local = ROOT / ".local/dotnet/dotnet.exe"
    with tempfile.TemporaryDirectory() as d:
        a, b = Path(d) / "q.jsonl", Path(d) / "o.jsonl"
        with a.open("w", encoding="utf-8") as f:
            for r in rows:
                f.write(json.dumps({"id": r["id"], "kql": plain_tables(r["kql"]), "events": _times(r.get("events"))}) + "\n")
        subprocess.run([str(local) if local.exists() else os.getenv("DOTNET", "dotnet"), str(ROOT / ".local/kqlrun/kqlrun.dll"),
                        str(ROOT / "data/schema/asim_typed_schema.json"), str(ROOT / ".local/replay"), str(a), str(b)],
                       check=True, timeout=1200)
        return {r["id"]: r for r in map(json.loads, b.read_text(encoding="utf-8").splitlines())}
