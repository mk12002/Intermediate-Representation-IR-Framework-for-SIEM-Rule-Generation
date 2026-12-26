"""Add native Sentinel/Defender tables to the typed schema and shape catalogue.

    python -m src.liveness.build_native --html <dir of saved Azure Monitor table pages>

Columns: Azure Monitor table reference pages plus the NL2KQL (MIT) schemas.
Shapes: only from the reference page's own wording ("Full path ...", "Name of
the file/process ...") or from unambiguous name suffixes (SHA256, IpAddress).
Run after build_schema.
"""
import argparse
import html
import json
import re
from pathlib import Path

from .build_schema import HASHLEN, OUT, ROOT

T = {"System.DateTime": "datetime", "System.String": "string", "System.Int64": "long", "System.Int32": "int",
     "System.Double": "real", "System.Boolean": "bool", "System.SByte": "bool", "System.Object": "dynamic",
     "System.Guid": "guid", "System.TimeSpan": "timespan", "System.Data.SqlTypes.SqlDecimal": "decimal"}
ROW = re.compile(r"<tr>\s*<td>(\w+)</td>\s*<td>(\w+)</td>\s*<td>(.*?)</td>", re.S)
OKTYPES = {"string", "int", "long", "real", "bool", "datetime", "dynamic", "guid", "timespan", "decimal"}


def shape(name: str, typ: str, desc: str) -> dict:
    if typ != "string":
        return {"shape": "unknown"}
    for h, n in HASHLEN.items():
        if name.upper().endswith(h):
            return {"shape": "hash", "len": n}
    if re.match(r"Full path (?:and|of)", desc) or (name.endswith("FolderPath") and desc.startswith("Folder containing")):
        return {"shape": "win_path", "example": "C:\\Windows\\System32\\cmd.exe"}
    if name.endswith("FileName") and re.match(r"Name of the (?:file|process|parent process)", desc):
        return {"shape": "basename", "example": "cmd.exe"}
    return {"shape": "unknown"}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--html", required=True)
    d = Path(ap.parse_args().html)
    sp, vp = OUT / "asim_typed_schema.json", OUT / "asim_value_shapes.json"
    schema, shapes = (json.loads(p.read_text(encoding="utf-8")) for p in (sp, vp))
    for f in ("Defender", "Sentinel"):
        for db in json.loads((ROOT / f"data/benchmarks/nl2kql/{f}_Schema.json").read_text(encoding="utf-8")):
            for t in db["Tables"]:
                cols = schema["tables"].setdefault(t["Table"], {})
                for c in t["Columns"]:
                    if re.fullmatch(r"\w+", c["Name"]):
                        cols.setdefault(c["Name"], T.get(c["Type"], "dynamic"))
    for p in d.glob("*.html"):
        txt = p.read_text(encoding="utf-8", errors="replace")
        m = re.search(r"/tables/(\w+)", txt)
        h1 = re.search(r"<h1[^>]*>\s*([\w]+)", txt)
        name = next((t for t in schema["tables"] if t.lower() == p.stem), h1.group(1) if h1 else None)
        rows = ROW.findall(txt)
        if not name or not rows:
            print("skip", p.name); continue
        cols, sh = schema["tables"].setdefault(name, {}), {}
        for c, ty, desc in rows:
            if ty in OKTYPES:
                cols[c] = ty
                sh[c] = shape(c, ty, html.unescape(desc).strip())
        # Defender's own portal calls the same column Timestamp.
        if name.startswith(("Device", "Email", "CloudApp")):
            cols.setdefault("Timestamp", "datetime"); cols.setdefault("TimeGenerated", "datetime")
        shapes[name] = sh
        known = {k: v["shape"] for k, v in sh.items() if v["shape"] in ("win_path", "basename")}
        print(name, len(cols), known)
    sp.write_text(json.dumps(schema, indent=1), encoding="utf-8")
    vp.write_text(json.dumps(shapes, indent=1), encoding="utf-8")


if __name__ == "__main__":
    main()
