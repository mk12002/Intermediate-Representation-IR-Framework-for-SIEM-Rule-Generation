import pytest

from src.liveness.metadata import findings
from src.liveness.run import analyze

CASES = [
    ('Type == "ProcessCreate"', "impossible"),
    ('Type == "SecurityEvent"', None),
    ('Type =~ "windowsevent"', None),
    ('Type == "MyEdr_CL"', None),
    ('Type in ("ProcessCreate", "Event")', None),
    ('Type != "ProcessCreate"', None),
    ('EventSeverity == "Critical"', "impossible"),
    ('EventSeverity == "High"', None),
    ('EventSeverity in ("High", "Critical")', None),
    ('EventType == "ProcessCreate"', "undocumented"),
    ('EventType == "ProcessCreated"', None),
    ('CommandLine == "ProcessCreate"', None),
]


def test_metadata_filters_do_not_change_the_main_verdict():
    recs = analyze([{"id": i, "kql": f"_Im_ProcessCreate | where {q}"} for i, (q, _) in enumerate(CASES)], workers=1)
    for i, (q, want) in enumerate(CASES):
        got = findings(recs[i])
        assert (got[0]["level"] if got else None) == want, q
        assert recs[i]["valid"] and not recs[i]["live"]["dead"], q


def test_or_branch_is_marked():
    r = analyze([{"id": 0, "kql": '_Im_ProcessCreate | where Type == "x" or CommandLine has "y"'}])[0]
    assert findings(r)[0]["in_or"]
