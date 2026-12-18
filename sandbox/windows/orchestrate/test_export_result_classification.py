"""#4522: a Windows sandbox result says what the guest opened. A document run
is classified as the document it is, not as a Windows executable."""

import importlib.util
import json
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
SPEC = importlib.util.spec_from_file_location("windows_export_result", HERE / "export_result.py")
export_result = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(export_result)


def result_for(meta: dict) -> dict:
    with tempfile.TemporaryDirectory() as tmp:
        out = Path(tmp) / "windows-20261214T000000-0123456789ab"
        out.mkdir()
        (out / "metadata.json").write_text(json.dumps({"sha256": "a" * 64, **meta}))
        return export_result.build_result(out)


class ClassificationTest(unittest.TestCase):
    def test_a_word_document_run_is_a_document(self):
        result = result_for({"kind": "docx", "run_status": "completed"})
        self.assertEqual(result["classification"]["label"], "Word document")
        self.assertEqual(result["classification"]["category"], "document")
        self.assertEqual(result["file_type"], "OOXML")

    def test_a_pdf_run_is_a_pdf(self):
        result = result_for({"kind": "pdf", "run_status": "completed"})
        self.assertEqual(result["classification"]["code"], "pdf")
        self.assertEqual(result["file_type"], "PDF")

    def test_a_result_without_a_kind_stays_a_program_run(self):
        result = result_for({"run_status": "completed"})
        self.assertEqual(result["classification"]["label"], "Windows executable")
        self.assertEqual(result["file_type"], "PE")

    def test_every_kind_the_route_detects_has_a_classification(self):
        winsbx = (HERE / "winsbx.py").read_text()
        start = winsbx.index("EXT_BY_KIND = {")
        kinds = [
            line.split('"')[1]
            for line in winsbx[start:].split("}", 1)[0].splitlines()[1:]
            if '"' in line
        ]
        self.assertTrue(kinds)
        for kind in kinds:
            self.assertIn(kind, export_result.KINDS, kind)


if __name__ == "__main__":
    unittest.main()
