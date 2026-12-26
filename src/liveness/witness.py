"""Build events that a rule should fire on, and prove it by running the rule.

`candidates` turns the filters found by the official parser into events whose
values follow the documented form of every column. `certify` runs the rule on
them with an engine that knows nothing about the liveness checker:

  certified      the rule fired on at least one well-formed event
  returns a row without any event   e.g. ends in `| count`; firing means nothing
  not certified  no candidate worked; says nothing on its own (the generator
                 does not cover regexes, joins, thresholds over 30, ...)

For a certified rule, near-miss events change one filtered column at a time:
  drop:<col>     the column gets an ordinary value; a filter that matters must
                 stop the rule from firing
  exclude:<col>  the column gets the very value the rule excludes; if the rule
                 still fires, the exclusion does nothing
"""
import json
import re

from .liveness import _NEG, LIVE, check
from .run import SCHEMA, SHAPES, analyze

ALIASES = {
    "ASimProcessEvent": [("Process", "TargetProcessName"), ("CommandLine", "TargetProcessCommandLine"), ("User", "TargetUsername"), ("Dvc", "DvcHostname")],
    "ASimFileEvent": [("Process", "ActingProcessName"), ("FilePath", "TargetFilePath"), ("FileName", "TargetFileName"), ("User", "ActorUsername"),
                      ("CommandLine", "ActingProcessCommandLine"), ("Dvc", "DvcHostname")],
    "ASimRegistryEvent": [("Process", "ActingProcessName"), ("User", "ActorUsername"), ("Dvc", "DvcHostname")]}
# A full-path column and the bare name of the same file must agree in one event.
SAME_FILE = [("FolderPath", "FileName"), ("InitiatingProcessFolderPath", "InitiatingProcessFileName"),
             ("TargetProcessName", "TargetProcessFilename"), ("ActingProcessName", "ActingProcessFilename"), ("TargetFilePath", "TargetFileName")]
ORDINARY = {"win_path": "C:\\Program Files\\Contoso\\ordinary.exe", "basename": "ordinary.exe", "ip": "192.0.2.10"}
COPIES = 30


def ordinary(shape: dict, typ: str):
    if typ in ("int", "long"):
        return 1
    if typ != "string":
        return None
    s = shape.get("shape")
    if s == "hash":
        return "0" * shape["len"]
    if s == "enum":
        return shape["values"][0]
    return ORDINARY.get(s) or shape.get("example") or "ordinary"


def conforms(shape: dict, v) -> bool:
    return not isinstance(v, str) or shape.get("shape") not in ("win_path", "basename", "hash", "ip", "enum") or check(shape, "==", [v])[0] == LIVE


def value(shape: dict, typ: str, preds: list[tuple]):
    """One value meeting all (op, literals) at once if the simple recipe can, else None."""
    if typ in ("int", "long"):
        for op, vs in preds:
            n = next((float(v) for v in vs if re.fullmatch(r"-?\d+(\.\d+)?", str(v))), None)
            if n is None:
                return None
            return int({">": n + 1, "<": n - 1}.get(op, n))
    if typ != "string":
        return None
    start, mid, end, eq = "", [], "", None
    for op, vs in preds:
        vs = [str(v) for v in vs if v not in (None, "")]
        op = op.removesuffix("_cs")
        if not vs:
            return None
        if op in ("==", "=~", "in", "in~"):
            eq = next((v for v in vs if conforms(shape, v)), None)
            if eq is None:
                return None
        elif op == "startswith":
            start = start or vs[0]
        elif op == "endswith":
            end = end or vs[0]
        elif op == "has_all":
            mid += vs
        elif op in ("has", "contains", "has_any", "hasprefix", "hassuffix"):
            mid.append(vs[0])
        else:
            return None
    if eq is not None:
        return eq
    s = shape.get("shape")
    if s == "enum":
        return next((x for x in shape["values"] if x.lower().startswith(start.lower()) and x.lower().endswith(end.lower())
                     and all(m.lower() in x.lower() for m in mid)), None)
    mid = [m for m in mid if m.lower() not in (start + "\0" + end).lower()]
    if s == "win_path":
        parts = [start.rstrip("\\") or "C:\\Windows", *(m.strip("\\") for m in mid)]
        if mid and mid[0][1:3] == ":\\" and not start:
            parts = parts[1:]
        # `end` without a separator is taken as a whole file name
        out = "\\".join(parts) + ("\\" + end.lstrip("\\") if end else "" if mid else "\\ordinary.exe")
        if mid and not end and mid[-1].endswith("\\"):
            out += "\\ordinary.exe"
    elif s in ("basename", "hash", "ip"):
        out = start + "".join(mid) + end
    else:
        out = " ".join(x for x in (start, *mid, end) if x)
    return out if conforms(shape, out) else None


def _event(table, preds, cols, shapes, force=None):
    canon = dict(ALIASES.get(table, []))
    want = {}
    for p in preds:
        if p["schemaCol"] and p["table"] == table and p["values"] and p["op"] not in _NEG and not p["neg"] and cols.get(p["col"]) != "datetime":
            want.setdefault(canon.get(p["col"], p["col"]), []).append((p["op"], p["values"]))
    ev = {c: ordinary(shapes.get(c, {}), t) for c, t in cols.items() if not c.startswith("_")}
    fixed = {}
    for c, ps in want.items():
        v = value(shapes.get(c, {}), cols[c], ps)
        if v is None:
            return None
        fixed[c] = v
    fixed.update({canon.get(c, c): v for c, v in (force or {}).items()})
    for path, name in SAME_FILE:
        if path in cols and name in cols:
            if name in fixed and path not in fixed:
                fixed[path] = "C:\\Windows\\System32\\" + fixed[name]
            elif path in fixed and name not in fixed:
                fixed[name] = str(fixed[path]).split("\\")[-1]
            elif path in fixed and str(fixed[path]).split("\\")[-1].lower() != str(fixed[name]).lower():
                fixed[path] = (fixed[path].rsplit("\\", 1)[0] if "." in fixed[path].split("\\")[-1] else fixed[path].rstrip("\\")) + "\\" + fixed[name]
    # Recorded command lines start with the program; keep an exact or anchored one as it is.
    for cmd, name in (("TargetProcessCommandLine", "TargetProcessFilename"), ("ProcessCommandLine", "FileName")):
        ops = {op for op, _ in want.get(cmd, [])}
        if cmd in fixed and name in fixed and ops <= {"has", "contains", "has_any", "has_all", "endswith"} and str(fixed[name]).lower() not in fixed[cmd].lower():
            fixed[cmd] = f"{fixed[name]} {fixed[cmd]}"
    ev.update(fixed)
    ev.update({a: ev[c] for a, c in canon.items() if a in cols and c in ev})
    return {k: v for k, v in ev.items() if v is not None}


def _sets(ev, fixed_cols):
    """One event, 30 equal ones (counts), 30 that differ in unfiltered text (dcount)."""
    yield [ev]
    yield [ev] * COPIES
    yield [{k: f"{v}{i}" if k in ("DvcHostname", "Dvc", "DeviceName", "TargetUsername", "User", "ActorUsername", "AccountName") and k not in fixed_cols else v
            for k, v in ev.items()} for i in range(COPIES)]


def candidates(rec: dict, kql: str = "") -> list[dict]:
    """[{table, preds, events}] for a query that reads one known table."""
    schema, shapes = _load()
    if not rec["valid"] or len(rec["tables"]) != 1:
        return []
    t = rec["tables"][0]
    cols, sh = schema[t], shapes.get(t, {})
    conj = [p for p in rec["preds"] if not p["disj"]]
    opt = [p for p in rec["preds"] if p["disj"] and p["schemaCol"]]
    picks = [conj, conj + opt] + [conj + [p] for p in opt[:10]] if opt else [conj]
    out = []
    # A fixed time window (`between (datetime(a) .. ...)`): put the event just inside it.
    at = re.search(r"(?:between\s*\(\s*|>=?\s*)datetime\(\s*[\"']?([^\"')]+)", kql)
    for pick in picks:
        ev = _event(t, pick, cols, sh)
        if ev and at:
            ev["_time"] = at[1].strip()
        if ev:
            used = {p["col"] for p in pick}
            out += [{"table": t, "preds": pick, "events": e} for e in _sets(ev, used)]
    return out


def near_misses(cand: dict) -> list[tuple[str, list[dict]]]:
    schema, shapes = _load()
    t, n = cand["table"], len(cand["events"])
    cols, sh, out = schema[t], shapes.get(t, {}), []
    for p in cand["preds"]:
        if p["disj"] or not p["schemaCol"] or p["table"] != t or not p["values"] or cols[p["col"]] != "string":
            continue
        s, base = sh.get(p["col"], {}), _NEG.get(p["op"], p["op"])
        if (p["op"] in _NEG) != p["neg"]:
            v = next((v for v in p["values"] if isinstance(v, str) and v), None)
            if v and s.get("shape") == "win_path":  # the excluded program, as real data writes it
                v = v if check(s, "==", [v])[0] == LIVE else "C:\\Windows\\System32\\" + v.lstrip("\\")
            kind = "exclude"
        else:
            v, kind = ordinary(s, "string"), "drop"
        if v:
            ev = _event(t, cand["preds"], cols, sh, force={p["col"]: v})
            if ev:
                ev.update({k: v for k, v in cand["events"][0].items() if k == "_time"})
                out.append((f"{kind}:{p['col']} {base}", [ev] * n))
    return out


_cache = None


def _load():
    global _cache
    _cache = _cache or (json.loads(SCHEMA.read_text(encoding="utf-8"))["tables"], json.loads(SHAPES.read_text(encoding="utf-8")))
    return _cache


def certify(rows: list[dict], execute) -> dict:
    """[{id, kql}] -> {id: {status, event, copies, near: {name: fired}}}; `execute` runs [{id, kql, events}]."""
    recs = analyze(rows, workers=2)
    kql = {r["id"]: r["kql"] for r in rows}
    cand = {i: candidates(r, kql[i]) for i, r in recs.items()}
    jobs = [{"id": f"{i}\t{k}", "kql": kql[i], "events": {c["table"]: c["events"]}} for i, cs in cand.items() for k, c in enumerate(cs)]
    jobs += [{"id": f"{i}\tempty", "kql": kql[i], "events": {cs[0]["table"]: []}} for i, cs in cand.items() if cs]
    res = execute(jobs) if jobs else {}
    out, near = {}, []
    for i, cs in cand.items():
        got = [res[f"{i}\t{k}"] for k in range(len(cs))]
        hit = next((k for k, g in enumerate(got) if g["rows"] > 0), None)
        if cs and res[f"{i}\tempty"]["rows"] > 0:
            out[i] = {"status": "returns a row without any event"}
            continue
        if hit is None:
            err = next((g["error"] for g in got if g["error"]), None)
            out[i] = {"status": "invalid" if not recs[i]["valid"] else "no candidate" if not cs else "engine error" if err else "not certified", "error": err}
            continue
        c = cs[hit]
        out[i] = {"status": "certified", "copies": len(c["events"]), "event": c["events"][0], "near": {}}
        near += [{"id": f"{i}\t{n}", "kql": kql[i], "events": {c["table"]: ev}} for n, ev in near_misses(c)]
    for k, g in (execute(near) if near else {}).items():
        i, n = k.rsplit("\t", 1)
        i = next(x for x in out if str(x) == i)
        out[i]["near"][n] = None if g["error"] else g["rows"] > 0
    for i, r in recs.items():
        out[i]["live"] = r["live"]
    return out
