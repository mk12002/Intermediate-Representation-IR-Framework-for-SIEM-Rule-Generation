import json

import pytest

from src.liveness.liveness import DEAD, LIVE, UNKNOWN, VACUOUS, check
from src.liveness.run import SHAPES, analyze

PATH, BASE, SHA = {"shape": "win_path"}, {"shape": "basename"}, {"shape": "hash", "len": 64}


@pytest.mark.parametrize("shape,op,vals,neg,want", [
    (PATH, "==", ["net.exe"], False, DEAD), (PATH, "in~", ["a.exe", "b.exe"], False, DEAD),
    (PATH, "in", ["a.exe", "C:\\b.exe"], False, LIVE), (PATH, "endswith", ["\\net.exe"], False, LIVE),
    (PATH, "has", ["net.exe"], False, LIVE), (PATH, "!=", ["sdelete.exe"], False, VACUOUS),
    (PATH, "==", ["sdelete.exe"], True, VACUOUS), (PATH, "startswith", ["net"], False, DEAD),
    (PATH, "startswith", ["C:\\Users"], False, LIVE), (PATH, "==", ["/usr/bin/curl"], False, LIVE),
    (PATH, "matches regex", ["net"], False, UNKNOWN), (PATH, "==", None, False, UNKNOWN),
    (BASE, "==", ["net.exe"], False, LIVE), (BASE, "endswith", ["\\net.exe"], False, DEAD),
    (SHA, "==", ["a" * 64], False, LIVE), (SHA, "==", ["a" * 63], False, DEAD),
    ({"shape": "ip"}, "==", ["10.0.0.1"], False, LIVE), ({"shape": "ip"}, "==", ["<IoC_IP>"], False, DEAD),
    ({"shape": "enum", "values": ["Allow", "Deny"]}, "==", ["Blocked"], False, DEAD),
    ({"shape": "unknown"}, "==", ["x"], False, UNKNOWN), (None, "==", ["x"], False, UNKNOWN)])
def test_check(shape, op, vals, neg, want):
    assert check(shape, op, vals, neg)[0] == want


D = 'imProcessCreate | where Process == "net.exe"'
CASES = {  # kql -> (dead query, dead somewhere)
    D: (True, True),
    f"{D} | summarize count() by Dvc": (True, True),
    'imProcessCreate | where Process == "a.exe" or CommandLine has "b"': (False, True),
    f"union (SecurityEventX), ({D})": (False, True),
    f"imProcessCreate | join kind=inner ({D}) on Dvc": (True, True),
    f"imProcessCreate | join kind=leftanti ({D}) on Dvc": (False, True),
    f"let x = {D}; imProcessCreate": (False, True),
    'imProcessCreate | extend F=tostring(split(Process,"\\\\")[-1]) | where F == "net.exe"': (False, False),
    'let l=dynamic([\'net.exe\',"b.exe"]); imProcessCreate | where Process in~ (l)': (True, True),
    f"let h=dynamic(['{'a' * 64}']); imFileEvent | where TargetFileSHA256 in~ (h)": (False, False),
    'imProcessCreate | where not(Process == "net.exe")': (False, False),
    # same column name, different table: SecurityEvent.Process is a bare name
    'union (imProcessCreate | where Dvc == "x"), (SecurityEvent | where Process == "cmd.exe")': (False, False),
    'SecurityEvent | where NewProcessName == "cmd.exe"': (True, True),
    'DeviceProcessEvents | where FileName == "cmd.exe"': (False, False),
    'DeviceProcessEvents | where FileName == @"C:\\a\\cmd.exe"': (True, True),
}


def test_query_level():
    r = analyze([{"id": i, "kql": q} for i, q in enumerate(CASES)])
    got = {q: (r[i]["live"]["dead"], r[i]["live"]["dead_branch"]) for i, q in enumerate(CASES)}
    assert got == CASES


def test_official_parser_verdicts():
    qs = {"_Im_Dns(responsecodename='NXDOMAIN') | take 5": True, "imProcessCreate | where Foo == 1": False,
          "NetworkSession | take 1": False, "imWebSession | where HttpStatusCode >= 500": False,
          "```kql\nimDns | count\n```": True}
    r = analyze([{"id": q, "kql": q} for q in qs])
    assert {q: r[q]["valid"] for q in qs} == qs


def test_shape_catalogue_is_doc_derived():
    s = json.loads(SHAPES.read_text(encoding="utf-8"))["ASimProcessEvent"]
    assert s["Process"]["shape"] == s["ActingProcessName"]["shape"] == "win_path"
    assert s["TargetProcessFilename"]["shape"] == "basename" and s["CommandLine"]["shape"] == "unknown"


def test_kernel_process_without_a_folder_is_not_dead():
    """Real Sysmon logs record the kernel as plain `System`, with no path."""
    from src.liveness.liveness import DEAD, LIVE, check
    path = {"shape": "win_path"}
    assert check(path, "==", ["System"])[0] == LIVE
    assert check(path, "!=", ["System"])[0] == LIVE
    assert check(path, "==", ["systeminfo.exe"])[0] == DEAD


def _cands(kql):
    from src.liveness.witness import candidates
    return candidates(analyze([{"id": 0, "kql": kql}])[0])


def test_witness_events_follow_the_documented_form():
    ev = _cands('_Im_ProcessCreate | where Process endswith "\\\\net.exe" and CommandLine has_all ("user", "/add")')[0]["events"][0]
    assert ev["Process"] == ev["TargetProcessName"] == "C:\\Windows\\net.exe"
    assert ev["TargetProcessFilename"] == "net.exe"
    assert "user" in ev["CommandLine"] and "/add" in ev["CommandLine"]


def test_no_witness_is_invented_for_a_dead_rule():
    assert _cands('_Im_ProcessCreate | where Process == "net.exe"') == []


def test_near_miss_puts_the_excluded_program_in_real_form():
    from src.liveness.witness import near_misses
    c = _cands('_Im_ProcessCreate | where Process endswith "\\\\net.exe" and ActingProcessName != "cmd.exe"')[0]
    near = dict(near_misses(c))
    assert near["exclude:ActingProcessName =="][0]["ActingProcessName"] == "C:\\Windows\\System32\\cmd.exe"
    assert not near["drop:Process endswith"][0]["Process"].endswith("net.exe")


def test_script_that_never_runs_a_query_is_invalid():
    """Microsoft's parser reports no error for a lone `let`, but it returns nothing."""
    q = '_Im_ProcessCreate | where CommandLine has "x"'
    r = analyze([{"id": "alone", "kql": f"let X = {q}"}, {"id": "semicolon", "kql": f"let X = {q};"},
                 {"id": "used", "kql": f"let X = {q}; X"}, {"id": "plain", "kql": q}])
    assert {i: x["valid"] for i, x in r.items()} == {"alone": False, "semicolon": False, "used": True, "plain": True}
    assert "never runs a query" in r["alone"]["errors"][0]["msg"]
