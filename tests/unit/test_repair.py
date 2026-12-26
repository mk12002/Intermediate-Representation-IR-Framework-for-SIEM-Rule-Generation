import pytest

from src.liveness.repair import repair

PATH = "_Im_ProcessCreate | where "


@pytest.mark.parametrize("kql,want", [
    (PATH + 'Process == "net.exe"', PATH + 'Process endswith "\\\\net.exe"'),
    (PATH + 'Process in~ ("net.exe", "net1.exe")', PATH + '(Process endswith "\\\\net.exe" or Process endswith "\\\\net1.exe")'),
    (PATH + 'ActingProcessName != "cmd.exe"', PATH + 'not(ActingProcessName endswith "\\\\cmd.exe")'),
    (PATH + 'Process == "*\\\\net.exe"', PATH + 'Process endswith "\\\\net.exe"'),
    ('let x = dynamic(["a.exe"]); ' + PATH + 'User has "é😀" or Process in (x)',
     'let x = dynamic(["a.exe"]); ' + PATH + 'User has "é😀" or Process endswith "\\\\a.exe"'),
    ('DeviceProcessEvents | where FileName == "C:\\\\Temp\\\\a.exe"',
     'DeviceProcessEvents | where (FileName =~ "a.exe" and FolderPath startswith "C:\\\\Temp")'),
    ('DeviceFileEvents | where SHA256 == "35cc086a8bb43808f9586ee890b04a64726a60d6"',
     'DeviceFileEvents | where SHA1 =~ "35cc086a8bb43808f9586ee890b04a64726a60d6"'),
    ('DeviceProcessEvents | where ActionType == "ProcessCreate"', 'DeviceProcessEvents | where ActionType =~ "ProcessCreated"'),
])
def test_wrong_form_is_rewritten_and_keeps_the_value(kql, want):
    r = repair([{"id": 0, "kql": kql}])[0]
    assert (r["status"], r["kql"]) == ("fixed", want)


def test_impossible_value_is_asked_about_and_never_deleted():
    q = 'DeviceFileEvents | where MD5 == "563651253bfda673"'
    r = repair([{"id": 0, "kql": q, "nl": "files with hash 563651253bfda673"}])[0]
    assert r["status"] == "ask" and r["kql"] == q
    assert r["questions"][0].startswith("Your request contains `563651253bfda673`")


def test_unknown_action_type_is_a_warning_not_a_verdict():
    """The public vocabulary is incomplete, so absence proves nothing."""
    r = repair([{"id": 0, "kql": 'DeviceNetworkEvents | where ActionType == "HTTP Request"'}])[0]
    assert r["status"] == "ok" and "HTTP Request" in r["warnings"][0]


def test_live_rule_is_left_untouched():
    q = PATH + 'Process endswith "\\\\net.exe" and User != "SYSTEM"'
    r = repair([{"id": 0, "kql": q}])[0]
    assert (r["status"], r["kql"], r["changes"]) == ("ok", q, [])


def test_datetime_literals_are_utc_for_the_open_engine():
    from eval.replay.run import plain_tables
    assert plain_tables('T | where Timestamp > datetime("2022-10-06T01:39Z")') == "T | where Timestamp > datetime(2022-10-06T01:39:00)"
    assert plain_tables('imProcessCreate | where Process has "imProcessCreate"') == '_Im_ProcessCreate | where Process has "imProcessCreate"'
