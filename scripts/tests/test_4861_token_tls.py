"""The token names' certificate reaches the VPS as a matching pair (#4861)."""

import base64
import json
import os
import pathlib
import subprocess

ROOT = pathlib.Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "ops/lan-access/apiary-token-tls.sh"
# Runs the remote command here, with the VPS's directory moved into the test.
SSH = """#!/bin/bash
cmd=${@: -1}
case "$cmd" in
  *s_client*) cat "$FAKE_VPS/tls.crt" ;;
  *) bash -c "${cmd//\\/root\\/vps\\/secrets\\/token-edge/$FAKE_VPS}" ;;
esac
"""


def _pair(tmp, name, days=60):
    key, crt = tmp / f"{name}.key", tmp / f"{name}.crt"
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
            "-nodes",
        ]
        + ["-subj", "/CN=test", "-days", str(days), "-keyout", str(key), "-out", str(crt)],
        check=True,
        capture_output=True,
    )
    return crt.read_bytes(), key.read_bytes()


def _run(tmp, crt, key, main="*.t.example.test"):
    (tmp / "bin").mkdir(exist_ok=True)
    (tmp / "bin/ssh").write_text(SSH)
    (tmp / "bin/ssh").chmod(0o755)
    (tmp / "env").write_text("ADMIN_TLS_DOMAIN=int.example.test\nTOKEN_TLS_ZONE=t.example.test\n")
    b64 = lambda raw: base64.b64encode(raw).decode()  # noqa: E731
    certs = [
        {
            "domain": {"main": "*.int.example.test"},
            "certificate": b64(b"other"),
            "key": b64(b"other"),
        },
        {"domain": {"main": main}, "certificate": b64(crt), "key": b64(key)},
    ]
    (tmp / "acme.json").write_text(json.dumps({"le": {"Certificates": certs}}))
    env = os.environ | {
        "PATH": f"{tmp}/bin:{os.environ['PATH']}",
        "ADMIN_TLS_ENV": str(tmp / "env"),
        "ACME_STORE": str(tmp / "acme.json"),
        "FAKE_VPS": str(tmp / "vps"),
    }
    return subprocess.run(
        ["bash", str(SCRIPT)], env=env, capture_output=True, text=True, timeout=60
    )


def test_copies_once_and_again_after_a_renewal(tmp_path):
    crt, key = _pair(tmp_path, "one")
    first = _run(tmp_path, crt, key)
    assert first.returncode == 0 and "copied" in first.stdout, first.stderr
    vps = tmp_path / "vps"
    assert (vps / "tls.crt").read_bytes() == crt and (vps / "tls.key").read_bytes() == key
    assert (vps / "zone").read_text() == "t.example.test\n"
    assert {p.name: oct(p.stat().st_mode & 0o777) for p in vps.iterdir()} == dict.fromkeys(
        ("tls.crt", "tls.key", "zone"), "0o600"
    )
    assert "copied" not in _run(tmp_path, crt, key).stdout
    crt, key = _pair(tmp_path, "two")
    assert "copied" in _run(tmp_path, crt, key).stdout
    assert (vps / "tls.crt").read_bytes() == crt and (vps / "tls.key").read_bytes() == key


def test_fails_without_a_usable_certificate(tmp_path):
    crt, key = _pair(tmp_path, "one")
    assert "holds no certificate" in _run(tmp_path, crt, key, main="*.x.example.test").stderr
    _, other = _pair(tmp_path, "two")
    assert "do not belong together" in _run(tmp_path, crt, other).stderr
    assert not (tmp_path / "vps").exists()
    crt, key = _pair(tmp_path, "short", days=10)
    late = _run(tmp_path, crt, key)
    assert late.returncode == 1 and "ends within 20 days" in late.stderr
