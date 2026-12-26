"""Repair a dead filter without a language model, or ask the user.

A filter is dead for one of two reasons:
  wrong form   the value is right but written in a form the column never holds
               (`Process == "net.exe"`). There is a rewrite that keeps the
               value, so apply it.
  impossible   no column of the table could hold the value (a 16-character
               "MD5"). Deleting the filter would silence the checker and make
               the rule match far too much, so ask the user instead.

`repair` never deletes a filter and never returns a rule that is still dead.
"""
import ipaddress
import json
import re

from difflib import SequenceMatcher
from pathlib import Path

from .liveness import _EQ, _NEG, DEAD, VACUOUS, check
from .run import SCHEMA, SHAPES, analyze
from .witness import SAME_FILE

VOCAB = json.loads((Path(__file__).resolve().parents[2] / "data/schema/actiontype_vocab.json").read_text(encoding="utf-8"))
PATH_OF = {name: path for path, name in SAME_FILE}
HASH = {32: "MD5", 40: "SHA1", 64: "SHA256", 128: "SHA512"}
lit = lambda s: '"' + s.replace("\\", "\\\\").replace('"', '\\"') + '"'


def nearest(v: str, values: list[str]) -> str | None:
    """The one known value that `v` misspells (`ProcessCreate` -> `ProcessCreated`), if it is clear."""
    r = sorted(((SequenceMatcher(None, v.lower(), x.lower()).ratio(), x) for x in values), reverse=True)[:2]
    if r and r[0][0] >= 0.85 and (len(r) == 1 or r[0][0] - r[1][0] >= 0.05):
        return r[0][1]
    pre = [x for x in values if len(v) >= 8 and x.lower().startswith(v.lower())]
    return pre[0] if len(pre) == 1 else None


def unattested(p: dict) -> list[str]:
    """Defender ActionType values that no public source mentions. Not proof: the
    full list is only published inside the Defender portal."""
    if p["col"] != "ActionType" or not (p["table"] or "").startswith("Device") or not p["values"] or p["neg"] or p["op"] in _NEG:
        return []
    op, low = p["op"].removesuffix("_cs"), [x.lower() for x in VOCAB]
    hit = {"has": lambda v: any(v in x for x in low), "contains": lambda v: any(v in x for x in low), "has_any": lambda v: any(v in x for x in low),
           "startswith": lambda v: any(x.startswith(v) for x in low), "endswith": lambda v: any(x.endswith(v) for x in low)}.get(op, lambda v: v in low)
    return [str(v) for v in p["values"] if isinstance(v, str) and not hit(v.lower())]


def _path(col, op, v):
    """A full-path column compared with something that is not a full path."""
    head, tail, v = v.startswith("*"), v.endswith("*"), v.strip("*")
    if not v or "*" in v:
        return None
    if head and tail:
        return f"{col} contains {lit(v)}"
    if "\\" in v or "/" in v:
        if v[-1] in "\\/":  # a folder: everything below it
            return f"{col} startswith {lit(v)}" if re.match(r"[A-Za-z]:|\\\\", v) else f"{col} contains {lit(v)}"
        return f"{col} endswith {lit(v)}" if head or op == "endswith" else f"{col} startswith {lit(v)}"
    if tail or op == "startswith" or "." not in v:  # the start of a file name
        return f"{col} contains {lit(chr(92) + v + ('' if tail or op == 'startswith' else '.'))}"
    return f"{col} endswith {lit(v if head or op == 'endswith' else chr(92) + v)}"


def _name(col, op, v, cols):
    """A bare-name column compared with a path or a wildcard."""
    head, tail, v = v.startswith("*"), v.endswith("*"), v.strip("*")
    if not v or "*" in v:
        return None
    folder, _, name = v.rpartition("\\")
    if not folder.strip("\\"):
        word = "contains" if head and tail else "endswith" if head and "\\" not in v else "startswith" if tail else "=~"
        return f"{col} {word} {lit(name)}" if name else None
    path = PATH_OF.get(col)
    if path not in cols or not name:
        return None
    where = "startswith" if re.match(r"[A-Za-z]:", folder) else "contains"
    return f"({col} =~ {lit(name)} and {path} {where} {lit(folder if where == 'startswith' else chr(92) + folder.lstrip(chr(92)))})"


def _one(col, op, v, shape, cols):
    s = shape["shape"]
    if s == "win_path":
        return _path(col, op, v)
    if s == "basename":
        return _name(col, op, v, cols)
    if s == "hash" and re.fullmatch(r"[0-9A-Fa-f]+", v):
        want, have = HASH.get(len(v)), HASH.get(shape["len"])
        other = have and want and re.sub(have + "$", want, col)
        if other and other != col and other in cols:
            return f"{other} =~ {lit(v)}"
    if s == "enum" and op == "==" and nearest(v, shape["values"]):
        return f"{col} =~ {lit(nearest(v, shape['values']))}"
    if s == "ip":
        try:
            ipaddress.ip_network(v, strict=False)
            return f"ipv4_is_in_range({col}, {lit(v)})" if ":" not in v else f"ipv6_is_in_range({col}, {lit(v)})"
        except ValueError:
            if re.fullmatch(r"(\d{1,3}\.){1,3}\*?", v):
                return f"{col} startswith {lit(v.rstrip('*'))}"
    return None


def _question(p, shape, bad, nl):
    whose = "Your request contains" if any(str(b).lower() in nl.lower() for b in bad) else "The draft rule uses"
    vals = ", ".join(f"`{b}`" for b in bad[:3])
    form = {"hash": f"a {HASH.get(shape.get('len'), 'hash')} value, which has {shape.get('len')} hexadecimal characters",
            "ip": "a single IP address", "win_path": f"a full path such as {shape.get('example') or 'C:' + chr(92) + 'Windows' + chr(92) + 'explorer.exe'}",
            "basename": "a file name without folders", "enum": "one of: " + ", ".join(shape.get("values", []))}[shape["shape"]]
    return f"{whose} {vals} for {p['col']}, but that column holds {form}. Which value should the rule look for?"


def _cut(s: str, edits: list[tuple[int, int, str]]) -> str:
    b = s.encode("utf-16-le")  # the parser counts UTF-16 units
    for a, z, t in sorted(edits, reverse=True):
        b = b[:2 * a] + t.encode("utf-16-le") + b[2 * z:]
    return b.decode("utf-16-le")


def plan(rec: dict, nl: str = "") -> tuple[list, list[str], list[str]]:
    schema, shapes = json.loads(SCHEMA.read_text(encoding="utf-8"))["tables"], json.loads(SHAPES.read_text(encoding="utf-8"))
    edits, questions, warnings = [], [], []
    for p in rec["preds"]:
        if not p["schemaCol"] or not p["values"] or p["wrap"] in ("toint", "tolong"):
            continue
        sh = shapes.get(p["table"], {}).get(p["col"])
        if odd := unattested(p):
            to = {v: nearest(v, VOCAB) for v in odd}
            if p["op"] in _EQ and all(to.values()):
                vals = ", ".join(lit(str(to.get(v, v))) for v in p["values"])
                edits.append((p["start"], p["end"], f"ActionType in~ ({vals})" if len(p["values"]) > 1 else f"ActionType =~ {vals}"))
            else:
                warnings += [f"No public source lists the ActionType `{v}`; check it in the Defender schema reference." for v in odd if not to[v]]
            continue
        if check(sh, p["op"], p["values"], p["neg"])[0] not in (DEAD, VACUOUS):
            continue
        base, cols = _NEG.get(p["op"], p["op"]).removesuffix("_cs"), schema[p["table"]]
        new, bad = [], []
        for v in p["values"]:
            if check(sh, base, [v])[0] != DEAD:
                new.append(f"{p['col']} {'=~' if base in _EQ else 'has' if base == 'has_any' else base} {lit(str(v))}")
            else:
                r = _one(p["col"], "==" if base in _EQ else base, str(v), sh, cols)
                (new if r else bad).append(r or v)
        if bad:
            questions.append(_question(p, sh, bad, nl))
            continue
        new = list(dict.fromkeys(new))
        text = new[0] if len(new) == 1 else "(" + " or ".join(new) + ")"
        edits.append((p["start"], p["end"], f"not({text})" if p["op"] in _NEG else text))
    return edits, questions, warnings


def repair(rows: list[dict]) -> dict:
    """[{id, kql, nl}] -> {id: {status, kql, changes, questions, warnings}}

    status: ok (nothing to do) | fixed | ask | invalid (the parser rejects it)
    """
    first = analyze(rows, workers=2)
    out, again = {}, []
    for r in rows:
        rec = first[r["id"]]
        if not rec["valid"]:
            out[r["id"]] = {"status": "invalid", "kql": r["kql"], "changes": [], "questions": [], "warnings": []}
            continue
        edits, qs, warn = plan(rec, r.get("nl", ""))
        kql = _cut(r["kql"], edits)
        texts = [(_slice(r["kql"], a, z), t) for a, z, t in edits]
        out[r["id"]] = {"status": "ask" if qs else "fixed" if edits else "ok", "kql": kql, "changes": texts, "questions": qs, "warnings": warn}
        if edits and not qs:
            again.append({"id": r["id"], "kql": kql})
    for i, rec in (analyze(again, workers=2) if again else {}).items():
        if not rec["valid"] or rec["live"]["findings"]:
            out[i].update(status="ask", questions=["The rule could not be repaired automatically. Please check: "
                                                   + "; ".join(a for a, _ in out[i]["changes"])])
    return out


def _slice(s, a, z):
    return s.encode("utf-16-le")[2 * a:2 * z].decode("utf-16-le").strip()
