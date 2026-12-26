"""Build a typed ASIM schema (for the official KQL parser) and a value-shape
catalogue (for liveness checking) from Microsoft's published ASIM docs.

    python -m src.liveness.build_schema --docs .rag_corpora/defender-docs/sentinel

Every shape is derived from the documented type or example. A field whose docs
say nothing usable is `unknown`, and the checker never flags unknown fields.
"""
import argparse
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "data" / "schema"

SCHEMAS = {  # table -> (doc, parser names)
    "ProcessEvent": ("process-event", ["_Im_ProcessCreate", "_Im_ProcessEvent", "_Im_ProcessTerminate", "imProcess",
                                        "imProcessCreate", "imProcessTerminate", "imProcessEvent", "_ASim_ProcessEvent"]),
    "NetworkSession": ("network", ["_Im_NetworkSession", "imNetworkSession", "_ASim_NetworkSession"]),
    "Dns": ("dns", ["_Im_Dns", "imDns", "_ASim_Dns"]),
    "WebSession": ("web", ["_Im_WebSession", "imWebSession", "_ASim_WebSession"]),
    "FileEvent": ("file-event", ["_Im_FileEvent", "imFileEvent", "_ASim_FileEvent"]),
    "Authentication": ("authentication", ["_Im_Authentication", "imAuthentication", "_ASim_Authentication"]),
    "RegistryEvent": ("registry-event", ["_Im_RegistryEvent", "_Im_Registry", "imRegistry", "imRegistryEvent",
                                          "_ASim_RegistryEvent"]),
    "AuditEvent": ("audit", ["_Im_AuditEvent", "imAuditEvent", "_ASim_AuditEvent"]),
}
# Filtering-parser parameters, as documented; all optional.
PARAMS = {
    "Dns": ["srcipaddr", "domain_has_any:dynamic", "responsecodename", "response_has_ipv4", "response_has_any_prefix:dynamic",
            "eventtype"],
    "NetworkSession": ["srcipaddr_has_any_prefix:dynamic", "dstipaddr_has_any_prefix:dynamic",
                       "ipaddr_has_any_prefix:dynamic", "dstportnumber:int", "hostname_has_any:dynamic",
                       "dvcaction:dynamic", "eventresult"],
    "WebSession": ["srcipaddr_has_any_prefix:dynamic", "ipaddr_has_any_prefix:dynamic", "url_has_any:dynamic",
                   "httpuseragent_has_any:dynamic", "eventresultdetails_in:dynamic", "eventresult",
                   "eventresultdetails_has_any:dynamic"],
    "ProcessEvent": ["commandline_has_any:dynamic", "commandline_has_all:dynamic", "commandline_has_any_ip_prefix:dynamic",
                     "actingprocess_has_any:dynamic", "targetprocess_has_any:dynamic", "parentprocess_has_any:dynamic",
                     "actorusername_has", "targetusername_has", "actorusername_has_any:dynamic",
                     "targetusername_has_any:dynamic", "dvcipaddr_has_any_prefix:dynamic", "dvchostname_has_any:dynamic",
                     "dvcname_has_any:dynamic", "eventtype", "hashes_has_any:dynamic"],
}
ROW = re.compile(r"^\|\s*(?:<a[^>]*>\s*(?:</a>)?)?\s*\*\*(\w+)\*\*\s*\|([^|]*)\|([^|]*)\|(.*)\|\s*$", re.M)
EXAMPLE = re.compile(r"[Ee]xamples?:?(?:\s|<br>)*`([^`]+)`")
HASHLEN = {"MD5": 32, "SHA1": 40, "SHA256": 64, "SHA512": 128}


def kql_type(t: str) -> str:
    t = t.strip().lower()
    if t.startswith("bool"):
        return "bool"
    if t in ("integer", "int"):
        return "int"
    if t == "long":
        return "long"
    if t.startswith("date"):
        return "datetime"
    if t == "double":
        return "real"
    if t == "dynamic":
        return "dynamic"
    return "string"


def shape(name: str, typ: str, desc: str) -> dict:
    ex = EXAMPLE.findall(desc)
    first = ex[0].strip() if ex else ""
    for h, n in HASHLEN.items():
        if name.upper().endswith(h):
            return {"shape": "hash", "len": n}
    if re.fullmatch(r"[A-Za-z]:\\.*\\[^\\]+\.\w+", first):
        return {"shape": "win_path", "example": first}
    if name.endswith("Filename"):
        return {"shape": "basename", "example": first}
    if name.endswith("IpAddr"):
        return {"shape": "ip"}
    return {"shape": "unknown", "example": first}


ENUM_INTRO = re.compile(r"(?:[Pp]ossible|[Ss]upported|[Aa]llowed) values(?: are| include)?:?(.*)")


def enum_values(typ: str, desc: str) -> list[str]:
    """Only closed lists stated inline in the docs; anything vaguer is skipped."""
    if "enum" not in typ.lower():
        return []
    m = ENUM_INTRO.search(desc)
    if not m or "include" in m.group(0)[:30].lower():
        return []
    return re.findall(r"`([^`]+)`", m.group(1).split("Example")[0])


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--docs", required=True)
    docs = Path(ap.parse_args().docs)
    read = lambda n: ROW.findall((docs / f"normalization-{n}.md").read_text(encoding="utf-8"))
    common = read("common-fields")
    network = read("schema-network")

    tables, functions, shapes = {}, {}, {}
    for table, (doc, parsers) in SCHEMAS.items():
        rows = common + (network if table == "WebSession" else []) + read(f"schema-{doc}")
        cols, sh = {"TimeGenerated": "datetime", "Type": "string", "_ResourceId": "string", "TenantId": "string",
                    "SourceSystem": "string", "AdditionalFields": "dynamic"}, {}
        alias = {}
        for name, klass, typ, desc in rows:
            cols[name] = kql_type(typ)
            sh[name] = shape(name, typ, desc)
            ev = enum_values(typ, desc)
            if ev:
                sh[name] = {"shape": "enum", "values": ev}
            m = re.search(r"[Aa]lias (?:to|of|for)(?: the)? \[(\w+)\]", desc)
            if klass.strip() == "Alias" and m:
                alias[name] = m.group(1)
        for a, target in alias.items():
            if target in cols:
                cols[a] = cols[target]
                sh[a] = {**sh[target], "alias_of": target}
        tables[f"ASim{table}"] = cols
        shapes[f"ASim{table}"] = sh
        ps = ["starttime:datetime=datetime(null)", "endtime:datetime=datetime(null)"]
        for p in PARAMS.get(table, []):
            n, _, t = p.partition(":")
            ps.append(f"{n}:dynamic=dynamic([])" if t == "dynamic" else f"{n}:int=int(null)" if t == "int" else f"{n}:string='*'")
        ps += ["disabled:bool=false", "pack:bool=false"]
        for p in parsers:
            functions[p] = {"params": "(" + ", ".join(ps) + ")", "table": f"ASim{table}"}

    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "asim_typed_schema.json").write_text(json.dumps({"tables": tables, "functions": functions}, indent=1), encoding="utf-8")
    (OUT / "asim_value_shapes.json").write_text(json.dumps(shapes, indent=1), encoding="utf-8")
    for t, s in shapes.items():
        by = {}
        for f, v in s.items():
            by.setdefault(v["shape"], []).append(f)
        print(t, len(tables[t]), "cols |", {k: (len(v) if k in ("unknown", "hash") else v) for k, v in by.items()})


if __name__ == "__main__":
    main()
