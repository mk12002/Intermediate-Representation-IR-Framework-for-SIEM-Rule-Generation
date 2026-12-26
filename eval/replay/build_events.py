"""Turn the OTRF Security-Datasets recordings (MIT) into typed tables.

    python -I eval/replay/build_events.py <folder of zips> <output folder>

ASIM tables use the column mapping of Microsoft's own ASIM parsers for Sysmon
and Security Events (vimProcessCreateMicrosoftSysmonWindowsEvent and
vimProcessCreateMicrosoftSecurityEvents for process creation). Only columns
the recordings can fill are written; every other column stays empty.
Defender (Device*) tables are OUR mapping from Sysmon, because no public
Defender recordings exist: treat results on them as weaker evidence.
`_age` = seconds before the end of the recording; the runner turns it into a
recent TimeGenerated so that `ago(1d)` filters do not hide old recordings.
"""
import io
import json
import re
import sys
import zipfile
from collections import Counter
from datetime import datetime
from pathlib import Path

base = lambda p: re.split(r"[\\/]", p or "")[-1]
HIVE = {"HKLM": "HKEY_LOCAL_MACHINE", "HKU": "HKEY_USERS", "HKCR": "HKEY_CLASSES_ROOT", "HKCU": "HKEY_CURRENT_USER"}


def when(e):
    for k in ("@timestamp", "UtcTime", "EventTime", "TimeCreated"):
        m = re.match(r"(\d{4}-\d\d-\d\d)[T ](\d\d:\d\d:\d\d)", str(e.get(k) or ""))
        if m:
            return datetime.fromisoformat(f"{m[1]} {m[2]}").timestamp()
    return None


def num(v):
    try:
        return int(str(v), 0)
    except ValueError:
        return None


def hashes(e):
    return dict(x.split("=", 1) for x in str(e.get("Hashes") or "").split(",") if "=" in x)


def acct(u):
    d, _, n = str(u or "").rpartition("\\")
    return d, n


def key(k):
    h, _, r = str(k or "").partition("\\")
    return HIVE.get(h, h) + "\\" + r


def rows(e, src):
    i, host = e.get("EventID"), e.get("Hostname") or e.get("Computer")
    asim = {"EventCount": 1, "EventVendor": "Microsoft", "EventResult": "Success", "DvcOs": "Windows", "DvcHostname": host, "Dvc": host}
    if src == "sec" and i == 4688:
        a = f"{e.get('SubjectDomainName')}\\{e.get('SubjectUserName')}"
        t = a if e.get("TargetUserName") in (None, "-") else f"{e.get('TargetDomainName')}\\{e['TargetUserName']}"
        new, par, cmd = e.get("NewProcessName"), e.get("ParentProcessName"), e.get("CommandLine")
        yield "_Im_ProcessCreate", {**asim, "EventProduct": "Security Events", "EventSchema": "ProcessEvent", "EventType": "ProcessCreated",
            "EventOriginalType": "4688", "ActorUsername": a, "TargetUsername": t, "User": t, "ActingProcessId": str(num(e.get("ProcessId"))),
            "TargetProcessId": str(num(e.get("NewProcessId"))), "TargetProcessCommandLine": cmd, "CommandLine": cmd,
            "ActingProcessName": par, "TargetProcessName": new, "Process": new, "ActingProcessFilename": base(par),
            "TargetProcessFilename": base(new)}
    if src != "sysmon":
        return
    img, u, h = e.get("Image"), e.get("User"), hashes(e)
    d, n = acct(u)
    ini = {"InitiatingProcessFileName": base(img), "InitiatingProcessFolderPath": img, "InitiatingProcessId": num(e.get("ProcessId")),
           "InitiatingProcessAccountDomain": d, "InitiatingProcessAccountName": n, "DeviceName": host}
    if i == 1:
        par, cmd = e.get("ParentImage"), e.get("CommandLine")
        yield "_Im_ProcessCreate", {**asim, "EventProduct": "Security Events", "EventSchema": "ProcessEvent", "EventType": "ProcessCreated",
            "EventOriginalType": "1", "TargetProcessMD5": h.get("MD5"), "TargetProcessSHA1": h.get("SHA1"),
            "TargetProcessSHA256": h.get("SHA256"), "TargetProcessIMPHASH": h.get("IMPHASH"), "TargetUsername": u, "User": u,
            "TargetProcessCommandLine": cmd, "CommandLine": cmd, "TargetProcessCurrentDirectory": e.get("CurrentDirectory"),
            "TargetProcessId": str(e.get("ProcessId")), "TargetProcessGuid": e.get("ProcessGuid"), "TargetProcessName": img, "Process": img,
            "TargetProcessFilename": e.get("OriginalFileName"), "TargetProcessIntegrityLevel": e.get("IntegrityLevel"),
            "TargetProcessFileCompany": e.get("Company"), "TargetProcessFileDescription": e.get("Description"),
            "TargetProcessFileVersion": e.get("FileVersion"), "TargetProcessFileProduct": e.get("Product"),
            "ActingProcessId": str(e.get("ParentProcessId")), "ActingProcessGuid": e.get("ParentProcessGuid"),
            "ActingProcessCommandLine": e.get("ParentCommandLine"), "ActingProcessName": par}
        yield "DeviceProcessEvents", {"ActionType": "ProcessCreated", "DeviceName": host, "FileName": base(img), "FolderPath": img,
            "ProcessCommandLine": cmd, "ProcessId": num(e.get("ProcessId")), "MD5": h.get("MD5"), "SHA1": h.get("SHA1"),
            "SHA256": h.get("SHA256"), "AccountDomain": d, "AccountName": n, "ProcessIntegrityLevel": e.get("IntegrityLevel"),
            "ProcessVersionInfoOriginalFileName": e.get("OriginalFileName"), "ProcessVersionInfoCompanyName": e.get("Company"),
            "ProcessVersionInfoFileDescription": e.get("Description"), "ProcessVersionInfoProductName": e.get("Product"),
            "InitiatingProcessFileName": base(par), "InitiatingProcessFolderPath": par,
            "InitiatingProcessCommandLine": e.get("ParentCommandLine"), "InitiatingProcessId": num(e.get("ParentProcessId"))}
    elif i == 3:
        yield "DeviceNetworkEvents", {**ini, "ActionType": "ConnectionSuccess", "RemoteIP": e.get("DestinationIp"),
            "RemotePort": num(e.get("DestinationPort")), "RemoteUrl": e.get("DestinationHostname"), "LocalIP": e.get("SourceIp"),
            "LocalPort": num(e.get("SourcePort")), "Protocol": str(e.get("Protocol") or "").capitalize()}
    elif i == 7:
        lib = e.get("ImageLoaded")
        yield "DeviceImageLoadEvents", {**ini, "ActionType": "ImageLoaded", "FileName": base(lib), "FolderPath": lib,
            "MD5": h.get("MD5"), "SHA1": h.get("SHA1"), "SHA256": h.get("SHA256")}
    elif i == 11:
        f = e.get("TargetFilename")
        yield "_Im_FileEvent", {**asim, "EventProduct": "Sysmon", "EventSchema": "FileEvent", "EventType": "FileCreated", "EventOriginalType": "11",
            "TargetFilePath": f, "FilePath": f, "TargetFileName": base(f), "FileName": base(f), "ActingProcessName": img, "Process": img,
            "ActingProcessId": str(e.get("ProcessId")), "ActorUsername": u, "User": u}
        yield "DeviceFileEvents", {**ini, "ActionType": "FileCreated", "FileName": base(f), "FolderPath": f}
    elif i in (12, 13):
        k, _, v = key(e.get("TargetObject")).rpartition("\\")
        full, val = f"{k}\\{v}", e.get("Details")
        kind = "RegistryValueSet" if i == 13 else {"CreateKey": "RegistryKeyCreated", "DeleteKey": "RegistryKeyDeleted",
                                                   "DeleteValue": "RegistryValueDeleted"}.get(e.get("EventType"), "RegistryKeyCreated")
        is_val = "Value" in kind
        reg = {"RegistryKey": k if is_val else full, "RegistryValueName": v if is_val else None, "RegistryValueData": val}
        yield "DeviceRegistryEvents", {**ini, **reg, "ActionType": kind}
        yield "_Im_RegistryEvent", {**asim, "EventProduct": "Sysmon", "EventSchema": "RegistryEvent",
            "EventType": kind, "EventOriginalType": str(i), "RegistryKey": reg["RegistryKey"],
            "RegistryValue": reg["RegistryValueName"], "RegistryValueData": val, "ActingProcessName": img, "Process": img,
            "ActingProcessId": str(e.get("ProcessId")), "ActorUsername": u, "User": u}


def main(src, dst):
    dst.mkdir(parents=True, exist_ok=True)
    files, count = {}, Counter()
    for z in sorted(src.glob("*.zip")):
        Z, got = zipfile.ZipFile(z), []
        for n in Z.namelist():
            for l in io.TextIOWrapper(Z.open(n), "utf-8", errors="replace") if n.endswith(".json") else ():
                try:
                    e = json.loads(l)
                except ValueError:
                    count["unreadable lines"] += 1
                    continue
                s = f"{e.get('Channel')} {e.get('SourceName')}"
                kind = "sysmon" if "Sysmon" in s else "sec" if "ecurity" in s else ""
                t = when(e)
                got += [(name, t, r) for name, r in rows(e, kind)]
        ts = [t for _, t, _ in got if t]
        end = max(ts, default=0)
        for name, t, r in got:
            if name not in files:
                files[name] = (dst / f"{name}.jsonl").open("w", encoding="utf-8")
            files[name].write(json.dumps({"_age": min(end - t, 3000) if t else 0, "_rec": z.stem, **{k: v for k, v in r.items() if v not in (None, "", "None")}}) + "\n")
            count[name] += 1
    for f in files.values():
        f.close()
    print(dict(count))


if __name__ == "__main__":
    main(Path(sys.argv[1]), Path(sys.argv[2]))
