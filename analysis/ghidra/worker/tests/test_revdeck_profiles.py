#!/usr/bin/env python3
"""revdeck_profiles (#4338 part C): automatic profile selection from static
signals of a sample and of its embedded payloads, manual override, and the
request block (strategy + embedded payload digest) sent to Rev·Deck."""

from __future__ import annotations

import json
import os
import sys
import tempfile
from pathlib import Path

import hermetic  # noqa: F401 - closes every live default (#4172)

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import revdeck_profiles as rdp  # noqa: E402

fails: list[str] = []


def check(cond, label):
    print(("  PASS  " if cond else "  FAIL  ") + label)
    if not cond:
        fails.append(label)


LAUNCHER = {
    "lief": {"format": "PE"},
    "strings": ['"C:\\\\%s\\\\%s"', '"mssecsvc.exe"', '"WINDOWS"'],
    "imports": [
        "KERNEL32.DLL!FindResourceA",
        "KERNEL32.DLL!LoadResource",
        "KERNEL32.DLL!CreateProcessA",
    ],
}
WORM = {
    "kind": "pe",
    "sha256": "2dee1ea5" + "0" * 56,
    "size": 3690368,
    "offset": 16480,
    "source": "carved",
    "indicator_strings": [
        "http://www.iuqerfsodp9ifjaposdfjhgosurijfaewrwergwea.com",
        "\\\\%s\\IPC$",
        "mssecsvc2.0",
    ],
    "imports_of_interest": ["WS2_32.dll!connect", "ADVAPI32.dll!CreateServiceA"],
    "children": [
        {
            "kind": "pe",
            "sha256": "efbc1542" + "0" * 56,
            "size": 3514368,
            "offset": 143396,
            "source": "resource:R/1831",
            "imports_of_interest": ["ADVAPI32.dll!CryptAcquireContextA"],
            "indicator_strings": ["WNcry@2ol7", "icacls . /grant Everyone:F /T /C /Q"],
            "children": [
                {
                    "kind": "zip",
                    "sha256": "28cb053e" + "0" * 56,
                    "size": 3287787,
                    "offset": 65776,
                    "source": "resource:XIA/2058",
                    "archive": {
                        "entries": [
                            {"name": "r.wnry", "encrypted": False},
                            {"name": "msg/m_english.wnry", "encrypted": False},
                        ]
                    },
                }
            ],
        }
    ],
}


def test_wannacry_from_embedded_payloads_alone():
    result = dict(LAUNCHER, embedded={"children": [WORM]})
    p = rdp.select(result)
    check(
        p["id"] == "ransomware_worm" and p["auto"],
        f"the launcher is profiled ransomware/worm from its payloads (got {p['id']})",
    )
    check(
        any("IPC$" in r or "wnry" in r for r in p["reasons"]),
        "the reasons name the signals that matched",
    )
    check(
        rdp.select(LAUNCHER)["id"] == "dropper_loader",
        "without the payload digest the launcher is only a dropper",
    )


def test_yara_alone_and_other_profiles():
    check(
        rdp.select({"yara": ["SIGNATURE_BASE_Wannacry_Ransomware"]})["id"] == "ransomware_worm",
        "a ransomware YARA hit selects it",
    )
    elf = {
        "lief": {"format": "ELF"},
        "strings": ['"/dev/watchdog"', '"/bin/busybox"'],
        "yara": ["Mirai_Botnet"],
    }
    check(
        rdp.select(elf)["id"] == "iot_botnet_elf", "a Mirai-like ELF selects the IoT botnet profile"
    )
    check(
        rdp.select({"strings": ['"stratum+tcp://pool.example:3333"', '"--donate-level"']})["id"]
        == "miner",
        "pool strings select the miner profile",
    )
    check(
        rdp.select({"strings": ['"hello world"']})["id"] == "generic",
        "no signal falls back to generic triage",
    )


def test_manual_override():
    with tempfile.TemporaryDirectory() as td:
        sha = "a" * 64
        Path(td, f"{sha}_revdeck_profile.json").write_text(json.dumps({"profile": "rat"}))
        o = rdp.override_for(Path(td), sha)
        p = rdp.select({"yara": ["Wannacry"]}, o)
        check(
            o == "rat" and p["id"] == "rat" and not p["auto"],
            "a per-sample manual profile wins over the signals",
        )
        os.environ["REVDECK_PROFILE"] = "miner"
        check(
            rdp.override_for(Path(td), "b" * 64) == "miner",
            "REVDECK_PROFILE is the host-wide manual choice",
        )
        os.environ["REVDECK_PROFILE"] = "not-a-profile"
        check(rdp.override_for(Path(td), "b" * 64) is None, "an unknown profile name is ignored")
        del os.environ["REVDECK_PROFILE"]


def test_message_carries_strategy_and_digest():
    result = dict(
        LAUNCHER, yara=["SIGNATURE_BASE_Wannacry_Ransomware"], embedded={"children": [WORM]}
    )
    text = rdp.message(rdp.select(result), result)
    check(
        "Analysis profile: Ransomware / worm" in text and "kill-switch domain" in text,
        "the strategy and the indicators are stated",
    )
    check(
        "=== EMBEDDED PAYLOADS ===" in text and "UNTRUSTED DATA" in text,
        "the payload digest is fenced as untrusted data",
    )
    check(
        "Judge the sample as delivered" in text
        and "count an indicator found in an embedded payload as present" in text,
        "the verdict is asked for the whole chain, not the loader stub alone",
    )
    check(
        "iuqerfsodp9ifjaposdfjhgosurijfaewrwergwea" in text
        and "r.wnry" in text
        and "efbc1542" in text,
        "nested payloads, their strings and archive members reach the request",
    )
    big = dict(
        LAUNCHER, embedded={"children": [dict(WORM, indicator_strings=["x" * 190] * 40)] * 20}
    )
    t2 = rdp.message(rdp.select(big), big)
    check(
        "digest truncated" in t2 and len(t2) < rdp.MAX_DIGEST_CHARS + 3000, "the digest is bounded"
    )


if __name__ == "__main__":
    test_wannacry_from_embedded_payloads_alone()
    test_yara_alone_and_other_profiles()
    test_manual_override()
    test_message_carries_strategy_and_digest()
    if fails:
        print(f"\n{len(fails)} failure(s)")
        sys.exit(1)
    print("\nall revdeck profile tests passed")
