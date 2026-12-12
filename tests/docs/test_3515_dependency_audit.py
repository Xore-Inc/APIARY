"""#3515: the dependency-audit policy gates our own fixable HIGH/CRITICAL
advisories, reports vendored upstream without failing, and refuses an empty scan."""

import importlib.util
import json
import pathlib

ROOT = pathlib.Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("cda", ROOT / "scripts" / "check-dependency-audit.py")
cda = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cda)


def result(target, kind, vulns=()):
    return {
        "Target": target,
        "Type": kind,
        "Vulnerabilities": [
            {
                "Severity": "HIGH",
                "VulnerabilityID": v,
                "PkgName": "p",
                "InstalledVersion": "1",
                "FixedVersion": "2",
            }
            for v in vulns
        ],
    }


def run(tmp_path, results):
    path = tmp_path / "r.json"
    path.write_text(json.dumps({"Results": results}))
    return cda.main([str(path)])


BASE = [result("go.mod", "gomod"), result("requirements.txt", "pip"), result("Cargo.lock", "cargo")]


def test_clean_scan_passes(tmp_path):
    assert run(tmp_path, BASE) == 0


def test_our_advisory_fails(tmp_path):
    assert run(tmp_path, [*BASE, result("svc/go.mod", "gomod", ["CVE-1"])]) == 1


def test_vendored_advisory_is_reported_not_gating(tmp_path, capsys):
    assert (
        run(
            tmp_path,
            [*BASE, result("sandbox/ghosts/vendor/x/packages.lock.json", "nuget", ["CVE-2"])],
        )
        == 0
    )
    assert "vendored upstream (reported, not gating): 1" in capsys.readouterr().out


def test_empty_scan_is_broken_not_clean(tmp_path):
    assert run(tmp_path, [result("go.mod", "gomod")]) == 1
