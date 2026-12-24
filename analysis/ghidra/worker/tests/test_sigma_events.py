#!/usr/bin/env python3
"""sigma_events (#4417): a sandbox run document becomes events named as Sigma names them,
per log source category, and the values that belong to one guest are found."""

from __future__ import annotations

import sys
from pathlib import Path

import hermetic  # noqa: F401 - closes every live default (#4172)

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
import sigma_events  # noqa: E402

fails: list[str] = []


def check(cond, label):
    print(("  PASS  " if cond else "  FAIL  ") + label)
    if not cond:
        fails.append(label)


SID = "S-1-5-21-4075154221-3842808766-262536205-1000"
RUN = {
    "job": "windows-1",
    "platform": "Windows",
    "sha256": "aa",
    "process_tree": [
        {
            "image": r"C:\Users\s.iverson\Downloads\83fb.exe",
            "command_line": r'"C:\Users\s.iverson\Downloads\83fb.exe"',
            "parent_image": r"C:\Windows\System32\svchost.exe",
            "integrity": "Medium",
            "user": r"DESKTOP-HJDP6TC\s.iverson",
        },
        {
            "image": r"C:\Windows\System32\cmd.exe",
            "command_line": "cmd /c x",
            "user": "NT AUTHORITY\\SYSTEM",
        },
    ],
    "registry_changes": [
        rf'SetValue HKU\{SID}\Software\Microsoft\Windows\CurrentVersion\Run\ApiaryRebootProof = cmd.exe /c "C:\x\after-boot.bat" (83fb.exe)',
        r"SetValue HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Notifications\Data\418A = Binary Data (cmd.exe)",
        r"CreateKey HKLM\SOFTWARE\Vendor\Key (installer.exe)",
        "garbage",
    ],
    "files_written": [
        {
            "path": r"C:\Users\s.iverson\AppData\Roaming\ApiaryRebootProof\after-boot.bat",
            "process": "83fb.exe",
        },
        {"op": "create"},
    ],
    "network_summary": {
        "connections": [{"dst": "10.10.10.1:443", "proto": "tcp"}, {"dst": "198.18.0.1:80"}],
        "dns_queries": ["www.msftconnecttest.com", ""],
    },
}


def test_mapping():
    ev = sigma_events.run_events(RUN)
    check(len(ev["process_creation"]) == 2, "every process of the tree is a process_creation event")
    p = ev["process_creation"][0]
    check(
        p["Image"].endswith("83fb.exe")
        and p["ParentImage"].endswith("svchost.exe")
        and p["IntegrityLevel"] == "Medium"
        and p["User"] == r"DESKTOP-HJDP6TC\s.iverson",
        "process fields use Sigma's names",
    )
    reg = ev["registry_set"]
    check(
        len(reg) == 2 and ev["registry_add"][0]["TargetObject"].endswith(r"Vendor\Key"),
        "SetValue is registry_set, CreateKey registry_add",
    )
    check(
        reg[0]["TargetObject"].startswith("HKU\\" + SID)
        and reg[0]["Details"].startswith("cmd.exe /c")
        and reg[0]["Image"] == "83fb.exe"
        and reg[0]["EventType"] == "SetValue",
        "a registry line splits into TargetObject, Details and the writing process",
    )
    check(
        reg[1]["TargetObject"].endswith(r"Notifications\Data\418A")
        and reg[1]["Details"] == "Binary Data",
        "keys with spaces survive the split",
    )
    check(
        len(ev["file_event"]) == 1 and ev["file_event"][0]["Image"] == "83fb.exe",
        "file writes without a path are skipped",
    )
    nc = ev["network_connection"]
    check(
        nc[0] == {"DestinationIp": "10.10.10.1", "Initiated": "true", "DestinationPort": 443}
        and len(nc) == 2,
        "connections split into address and port",
    )
    check(
        ev["dns_query"] == [{"QueryName": "www.msftconnecttest.com"}],
        "DNS names are dns_query events",
    )
    check(
        sigma_events.run_events({}) == {c: [] for c in sigma_events.CATEGORIES},
        "an empty run has no events",
    )


def test_host_tokens():
    tokens = sigma_events.host_tokens(RUN)
    check(
        tokens == ["DESKTOP-HJDP6TC", "s.iverson"],
        f"the computer and user names are per-host, SYSTEM is not ({tokens})",
    )
    check(
        sigma_events.host_tokens({"process_tree": [{"user": "jhartmann"}, {"user": "root"}]})
        == ["jhartmann"],
        "a Linux user name is per-host, root is not",
    )


def test_load():
    calls = []

    def request(es, method, path, body):
        calls.append(body)
        if body["size"] == 1:
            return {"hits": {"hits": [{"_source": {"sandbox": RUN}}]}}
        other = dict(RUN, job="w2", sha256="bb", risk_score=10)
        same = dict(RUN, job="w3", sha256="aa")
        high = dict(RUN, job="w4", sha256="cc", risk_score=90)
        return {"hits": {"hits": [{"_source": {"sandbox": r}} for r in (other, same, high)]}}

    out = sigma_events.load("http://es", "windows-1", None, request=request)
    check(
        out["baseline_runs"] == 1,
        "baseline: other samples below the risk bar only (not a rerun, not a high score)",
    )
    check(
        len(out["baseline"]["process_creation"]) == 2 and len(out["own"]["registry_set"]) == 2,
        "own and baseline events are kept apart",
    )
    check(
        calls[1]["query"]["bool"]["must_not"] == [{"term": {"sandbox.job": "windows-1"}}]
        and calls[1]["query"]["bool"]["filter"] == [{"term": {"sandbox.platform": "Windows"}}],
        "the baseline is the same platform, never the run itself",
    )
    check(out["host_tokens"] == ["DESKTOP-HJDP6TC", "s.iverson"], "host tokens ride along")

    def down(*a, **k):
        raise OSError("es down")

    fb = sigma_events.load("http://es", "windows-1", RUN, request=down)
    check(
        fb["own"]["process_creation"] and fb["baseline_runs"] == 0 and fb["baseline_error"],
        "unreadable ES: own events from the payload, the baseline failure is recorded",
    )
    check(
        sigma_events.load("http://es", "x", None, request=down) is None,
        "no events at all means no gate",
    )


if __name__ == "__main__":
    test_mapping()
    test_host_tokens()
    test_load()
    if fails:
        print(f"{len(fails)} check(s) failed")
        sys.exit(1)
    print("all checks passed")
