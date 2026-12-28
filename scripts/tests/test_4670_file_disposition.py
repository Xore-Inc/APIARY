"""#4670: a carved file says whether its stored bytes are the whole content,
and the sensor's policy records its decision on the file record."""

from __future__ import annotations

import importlib.util
import unittest
from pathlib import Path

CONFIGS = Path(__file__).resolve().parents[2] / "swarm/stacks/elk/configs"
SPEC = importlib.util.spec_from_file_location(
    "extracted_file_importer", CONFIGS / "extracted-file-importer.py"
)
assert SPEC and SPEC.loader
IMPORTER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(IMPORTER)


def stored(**record) -> dict:
    return IMPORTER.build_document(record, Path("Fx.bin"), "0" * 64, 1, b"x")["file"]


class FileDispositionTest(unittest.TestCase):
    def test_a_cut_off_or_gapped_extraction_is_marked_partial(self) -> None:
        self.assertIs(stored(extracted_cutoff=True)["partial"], True)
        self.assertIs(stored(missing_bytes=1)["partial"], True)

    def test_a_whole_file_is_not(self) -> None:
        self.assertNotIn("partial", stored(extracted_cutoff=False, missing_bytes=0))

    def test_every_branch_of_the_policy_records_a_decision(self) -> None:
        policy = (CONFIGS / "extract.zeek").read_text()
        for value in (
            "skipped_own_service",
            "extraction_requested",
            "extraction_refused",
            "no_file_id",
        ):
            self.assertIn(f'f$info$disposition = "{value}";', policy)


if __name__ == "__main__":
    unittest.main()
