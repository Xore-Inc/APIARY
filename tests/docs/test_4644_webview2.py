"""#4644: --documents --webview2 installs Microsoft's Evergreen Standalone WebView2 runtime
first (Windows 10 has none, and Acrobat Reader stops every PDF at "needs WebView2" without
it). The image is written only when the signature was valid and Microsoft's and the runtime
reports a version; the guest never runs an installer that fails either check."""

import importlib.util
import pathlib
import re

PACKER = pathlib.Path(__file__).resolve().parents[2] / "sandbox" / "windows" / "packer"
spec = importlib.util.spec_from_file_location(
    "prime_default_browser", PACKER / "prime-default-browser.py"
)
prime = importlib.util.module_from_spec(spec)
spec.loader.exec_module(prime)

GOOD = "WEBVIEW2 signature=Valid microsoft=True version=143.0.3650.80\n"


def test_only_a_signed_installed_runtime_passes():
    assert prime.webview2_ok("TYPES .pdf\n" + GOOD + "DONE\n")
    assert not prime.webview2_ok(GOOD.replace("version=143.0.3650.80", "version=none"))
    assert not prime.webview2_ok(GOOD.replace("signature=Valid", "signature=HashMismatch"))
    assert not prime.webview2_ok(GOOD.replace("microsoft=True", "microsoft=False"))
    assert not prime.webview2_ok("TYPES .pdf\nDONE\n")


def test_the_guest_checks_the_signature_before_it_runs_the_installer():
    job = (PACKER / "prime-documents.ps1").read_text(encoding="utf-8")
    block = job[job.index('$wv2 = "C:\\Analysis\\Inbox\\webview2-setup.exe"') :]
    assert block.index("Get-AuthenticodeSignature") < block.index("Start-Process -FilePath $wv2")
    guard = re.search(r"if \((.*?)\) \{\s*\$p = Start-Process -FilePath \$wv2", block, re.S)
    assert guard and '$sig.Status -eq "Valid"' in guard.group(1) and "$microsoft" in guard.group(1)
    assert "O=Microsoft Corporation" in block
    assert "Remove-Item -LiteralPath $wv2" in block


def test_the_host_refuses_an_installer_that_does_not_match_the_pin():
    source = (PACKER / "prime-default-browser.py").read_text(encoding="utf-8")
    assert "args.webview2_sha256.lower()" in source
    assert "--webview2 needs --documents and --webview2-sha256" in source
