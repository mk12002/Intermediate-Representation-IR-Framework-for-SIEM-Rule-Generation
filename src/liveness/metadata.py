"""Filters on bookkeeping columns that no event can satisfy, reported separately.

    findings(record) -> [{"col", "value", "text", "level", "in_or"}]

Added after the test results were seen, so it never changes `dead` in
liveness.py or any result of the frozen protocol. Sources, all Microsoft:
  Type           "The original table from which the record was fetched"
                 (normalization-common-fields). Allowed: the tables read by the
                 ASIM process and file parsers in Azure-Sentinel, any table in
                 our schema, and any custom table (`*_CL`).
  EventSeverity  "Valid values are: Informational, Low, Medium, or High" (same
                 page). Parsers map a source's "Critical" to "High".
  EventType      "supported values include ..." per schema. An open list, and
                 one parser writes `ProcessTerminate`, so only `undocumented`.
level: `impossible` for the first two, `undocumented` for EventType.
"""
import json

from .run import SCHEMA

SEVERITY = {"informational", "low", "medium", "high"}
# Tables read by the 63 process and file parsers (Azure-Sentinel master, 2026-12-26).
SOURCES = {"syslog", "windowsevent", "event", "securityevent", "deviceprocessevents", "devicefileevents", "asimprocesseventlogs",
           "asimfileeventlogs", "securityiotrawevent", "awscloudtrail", "officeactivity", "storagebloblogs", "storagefilelogs",
           "storagequeuelogs", "storagetablelogs", "gworkspace_reportsapi_drive_cl"}
EVENT_TYPE = {
    "ASimProcessEvent": {"processcreated", "processterminated"},
    "ASimFileEvent": {"fileaccessed", "filecreated", "filemodified", "filedeleted", "filerenamed", "filecopied", "filemoved",
                      "foldercreated", "folderdeleted", "foldermoved", "foldermodified", "filecreatedormodified"},
}
_EQ = {"==", "=~", "in", "in~"}


def _tables() -> set[str]:
    s = json.loads(SCHEMA.read_text(encoding="utf-8"))["tables"]
    return SOURCES | {t.lower() for t in s if not t.startswith("ASim")}


def findings(record: dict) -> list[dict]:
    out, tables = [], _tables()
    for p in record.get("preds", []):
        t, vals = p["table"] or "", p["values"]
        # Only plain positive equality on the ASIM process and file schemas.
        if t not in EVENT_TYPE or not p["schemaCol"] or p["wrap"] or p["neg"] or p["op"] not in _EQ or not vals:
            continue
        if not all(isinstance(v, str) and v for v in vals):
            continue
        ok = {"Type": lambda v: v in tables or v.endswith("_cl"), "EventSeverity": SEVERITY.__contains__,
              "EventType": EVENT_TYPE[t].__contains__}.get(p["col"])
        if ok and not any(ok(v.lower()) for v in vals):
            out.append({"col": p["col"], "value": vals[0], "text": p["text"][:160], "in_or": p["disj"],
                        "level": "undocumented" if p["col"] == "EventType" else "impossible"})
    return out
