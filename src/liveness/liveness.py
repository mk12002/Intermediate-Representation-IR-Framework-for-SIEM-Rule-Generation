"""Decide whether a `column <op> literal` predicate can match ANY value the
column is documented to hold.

Verdicts per predicate:
  DEAD     no value of the documented shape satisfies it
  VACUOUS  every value of the documented shape satisfies it (a filter that
           filters nothing, e.g. `Process != "sdelete.exe"`)
  LIVE     a satisfying value was constructed (returned as the witness)
  UNKNOWN  the docs do not pin the shape down, or the operand is not constant

DEAD is relative to the documented normal form. Some connectors deviate from
it (SentinelOne maps a bare process name into TargetProcessName), so a DEAD
verdict means "dead on every source that follows the schema", not "dead on
all conceivable data". Case-only mismatches are deliberately not reported.
"""
import ipaddress
import re

DEAD, VACUOUS, LIVE, UNKNOWN = "DEAD", "VACUOUS", "LIVE", "UNKNOWN"
_NEG = {"!=": "==", "!~": "=~", "!in": "in", "!in~": "in~", "!has": "has", "!contains": "contains",
        "!startswith": "startswith", "!endswith": "endswith", "!has_cs": "has_cs", "!contains_cs": "contains_cs",
        "!startswith_cs": "startswith_cs", "!endswith_cs": "endswith_cs"}
_EQ = {"==", "=~", "in", "in~"}
DIR = "C:\\Windows\\System32\\"
# Values without a folder that path columns really hold. "System", "-" and
# "<unknown process>" were observed in the OTRF Security-Datasets recordings;
# the rest are the other kernel processes that have no image file.
PSEUDO = {"system", "-", "<unknown process>", "registry", "memcompression", "memory compression", "secure system",
          "idle", "system idle process", "vmmem"}


def _ip(v: str) -> bool:
    try:
        ipaddress.ip_address(v)
        return True
    except ValueError:
        return False


def _one(shape: dict, op: str, v) -> tuple[str, str | None]:
    """Positive operator against one literal -> (verdict, witness)."""
    s = shape["shape"]
    if not isinstance(v, str) or v == "":
        return UNKNOWN, None
    if op.endswith("_cs"):
        op = op[:-3]
    if s == "win_path":
        sep = "\\" in v or "/" in v
        if v.lower() in PSEUDO:
            return LIVE, v
        # A Windows path never contains "*": written as a wildcard, it is
        # compared literally. A full path never ends in a separator either.
        if "*" in v and op in _EQ | {"startswith", "endswith", "contains"}:
            return DEAD, None
        if op in _EQ | {"endswith"} and v[-1] in "\\/":
            return DEAD, None
        if op in _EQ:
            return (LIVE, v) if sep else (DEAD, None)
        if op == "startswith":
            # A path starts with a drive, UNC/device prefix, env var or "/".
            ok = sep or re.match(r"^([A-Za-z]:?$|%)", v)
            return (LIVE, v + ("x.exe" if v.endswith("\\") else "\\x.exe")) if ok else (DEAD, None)
        if op == "endswith":
            return LIVE, (v if re.match(r"^[A-Za-z]:\\", v) else DIR + v.lstrip("\\"))
        if op in ("has", "contains", "has_any"):
            return LIVE, (v if re.match(r"^[A-Za-z]:\\", v) else DIR + v.strip("\\"))
        return UNKNOWN, None
    if s == "basename":
        if "\\" in v or ("*" in v and op in _EQ | {"startswith", "endswith", "contains"}):
            return DEAD, None
        return LIVE, v
    if s == "hash":
        n = shape["len"]
        if op in _EQ:
            return (LIVE, v) if re.fullmatch(rf"[0-9A-Fa-f]{{{n}}}", v) else (DEAD, None)
        return UNKNOWN, None
    if s == "ip":
        if op in _EQ:
            return (LIVE, v) if _ip(v) else (DEAD, None)
        return UNKNOWN, None
    if s == "enum":
        vals = shape["values"]
        lo = v.lower()
        hit = [x for x in vals if {"startswith": x.lower().startswith(lo), "endswith": x.lower().endswith(lo),
                                   "contains": lo in x.lower(), "has": lo in x.lower(),
                                   "has_any": lo in x.lower()}.get(op, x.lower() == lo)]
        return (LIVE, hit[0]) if hit else (DEAD, None)
    return UNKNOWN, None


def check(shape: dict | None, op: str, values, negated: bool = False) -> tuple[str, str | None]:
    if not shape or values is None:
        return UNKNOWN, None
    base = _NEG.get(op, op)
    neg = (base != op) != negated
    res = [_one(shape, base, v) for v in values]
    if not res:
        return UNKNOWN, None
    if base == "has_all":
        return UNKNOWN, None
    if any(r[0] == LIVE for r in res):  # an `in` list is alive if any element is
        verdict, wit = next(r for r in res if r[0] == LIVE)
    elif all(r[0] == DEAD for r in res):
        verdict, wit = DEAD, None
    else:
        verdict, wit = UNKNOWN, None
    if neg:
        return (VACUOUS, None) if verdict == DEAD else (UNKNOWN, None) if verdict == UNKNOWN else (LIVE, None)
    return verdict, wit


def classify(record: dict, shapes: dict) -> dict:
    """Query-level verdict from one check.js record.

    A query is DEAD only if a dead predicate sits outside every `or`, i.e. it
    is a conjunct every result row must pass. Dead branches inside an `or` are
    reported separately (`dead_branch`), never counted as a dead query.
    """
    found = []
    for p in record.get("preds", []):
        if not p["schemaCol"] or p["wrap"] in ("toint", "tolong"):
            continue
        sh = shapes.get(p["table"], {}).get(p["col"])
        v, w = check(sh, p["op"], p["values"], p["neg"])
        if v in (DEAD, VACUOUS):
            found.append({"verdict": v, "col": p["col"], "op": p["op"], "values": p["values"][:6], "in_or": p["disj"],
                          "shape": sh["shape"], "text": p["text"][:160]})
    dead = [f for f in found if f["verdict"] == DEAD]
    return {"dead": any(not f["in_or"] for f in dead), "dead_branch": bool(dead),
            "vacuous": any(f["verdict"] == VACUOUS for f in found), "findings": found}
