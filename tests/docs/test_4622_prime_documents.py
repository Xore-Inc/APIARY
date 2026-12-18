"""#4622: prime-default-browser.py --documents stages benign documents and writes the image
only when every type opened in its app with nothing asking anything. The in-guest job may
answer first-start notices, never sign in or lift Protected View."""

import importlib.util
import pathlib
import re
import zipfile

PACKER = pathlib.Path(__file__).resolve().parents[2] / "sandbox" / "windows" / "packer"
spec = importlib.util.spec_from_file_location(
    "prime_default_browser", PACKER / "prime-default-browser.py"
)
prime = importlib.util.module_from_spec(spec)
spec.loader.exec_module(prime)

GOOD = """TYPES .docx .xlsx .pdf
VERIFY .docx chooser=0 app=WINWORD doc_window=yes other_windows=0
VERIFY .xlsx chooser=0 app=EXCEL doc_window=yes other_windows=0
VERIFY .pdf chooser=0 app=Acrobat doc_window=yes other_windows=0
CLEAN recent_left=0
DONE
"""


def test_the_documents_are_well_formed(tmp_path):
    names = prime.make_documents(tmp_path)
    assert names == ["probe.docx", "probe.pdf", "probe.rtf", "probe.xlsx"]
    for name, main in (
        ("probe.docx", "word/document.xml"),
        ("probe.xlsx", "xl/worksheets/sheet1.xml"),
    ):
        with zipfile.ZipFile(tmp_path / name) as archive:
            assert archive.testzip() is None
            assert prime.DOCUMENT_TEXT in archive.read(main).decode()
    pdf = (tmp_path / "probe.pdf").read_bytes()
    xref = int(re.search(rb"startxref\n(\d+)", pdf).group(1))
    assert pdf[xref:].startswith(b"xref")
    for number, offset in enumerate(re.findall(rb"(\d{10}) 00000 n", pdf), 1):
        assert pdf[int(offset) :].startswith(f"{number} 0 obj".encode())
    assert (tmp_path / "probe.rtf").read_text().startswith("{\\rtf1")


def test_only_a_clean_verify_writes_the_image():
    assert prime.documents_ok(GOOD)
    assert not prime.documents_ok(GOOD.replace(".pdf chooser=0", ".pdf chooser=1"))
    assert not prime.documents_ok(
        GOOD.replace(
            "xlsx chooser=0 app=EXCEL doc_window=yes", "xlsx chooser=0 app=EXCEL doc_window=no"
        )
    )
    assert not prime.documents_ok(GOOD.replace("other_windows=0\nCLEAN", "other_windows=1\nCLEAN"))
    assert not prime.documents_ok(GOOD.replace("app=WINWORD", "app=none"))
    assert not prime.documents_ok(GOOD.replace("VERIFY .xlsx", "VERIFX .xlsx"))
    assert not prime.documents_ok(GOOD.replace("recent_left=0", "recent_left=1"))
    assert not prime.documents_ok(GOOD.replace("DONE", ""))
    assert not prime.documents_ok("DONE\n")


def test_the_guest_job_never_signs_in_or_lifts_protected_view():
    job = (PACKER / "prime-documents.ps1").read_text(encoding="utf-8")
    answers = re.search(r"\$answer = @\((.*?)\)\n", job, re.S).group(1)
    labels = re.findall(r'"([^"]+)"', answers)
    assert "Accept" in labels and "No, don't send optional data" in labels
    for forbidden in ("Sign in", "Enable Editing", "Enable Content", "Enable Macros", "Enable"):
        assert forbidden not in labels


def test_the_shell_is_restarted_after_every_answered_chooser():
    """#4645: Server 2025 starts the chooser once per Explorer instance; without a
    fresh shell the next type that needs it opens nothing."""
    job = (PACKER / "prime-documents.ps1").read_text(encoding="utf-8")
    restart = re.search(r"^function RestartShell \{\n(.*?)^\}", job, re.M | re.S).group(1)
    assert "Stop-Process -Force" in restart and "Start-Process explorer.exe" in restart
    prime_pass = job[job.index("foreach ($ext in $types) {") : job.index("# Again, as a run would")]
    assert prime_pass.index("CloseApps") < prime_pass.index("if ($answered) { RestartShell }")
