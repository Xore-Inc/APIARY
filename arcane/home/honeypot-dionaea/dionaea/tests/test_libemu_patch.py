#!/usr/bin/env python3
"""Test dionaea/libemu_patch.py (#4013).

The patch edits two files of the libemu C source the Dockerfile builds. This
suite runs it against stand-ins carrying the exact upstream text it anchors on
(copied from libemu 0.2.0+git20120122, the package version the image pins),
and checks that

- both files are patched, once, and a second run changes nothing;
- the zero-size guard sits before the bucket count is used, so the array that
  is allocated and the modulus that is taken agree;
- an upstream layout change (the anchor gone, or present twice) fails the
  build loudly instead of silently shipping an unpatched library.

The behaviour itself (the crashing inputs no longer kill the process) is
checked where it can be: the Dockerfile's build stage compiles
tests/libemu_sigfpe_repro.c against the unpatched package (it must crash)
and against the patched library (it must not).

Usage: dionaea/tests/test_libemu_patch.py
"""

import importlib.util
import tempfile
import unittest
from pathlib import Path

MODULE_PATH = Path(__file__).resolve().parent.parent / "libemu_patch.py"
SPEC = importlib.util.spec_from_file_location("libemu_patch", MODULE_PATH)
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)

HASHTABLE_C = """struct emu_hashtable *emu_hashtable_new(uint32_t size,
											   emu_hashtable_hash_cb hash,
											   emu_hashtable_cmp_cb cmp)
{

	struct emu_hashtable *eh = (struct emu_hashtable *)malloc(sizeof(struct emu_hashtable));
	if( eh == NULL )
	{
		return NULL;
	}
	memset(eh, 0, sizeof(struct emu_hashtable));

	eh->size = size;
	eh->hash = hash;
	eh->cmp = cmp;

	eh->buckets = (struct emu_hashtable_bucket **) malloc(sizeof(struct emu_hashtable_bucket *) * size);
	memset(eh->buckets, 0, sizeof(struct emu_hashtable_bucket *) * size);

	return eh;
}
"""

IDIV_C = """#define INSTR_CALC(dbits,bits,cpu,dividend,divisor,quotient,remainder)\\
{\\
	if (divisor == 0) \\
	{ \\
		emu_strerror_set(cpu->emu,"div by zero (%i bits)\\n",bits); \\
		emu_errno_set(cpu->emu,EINVAL); \\
		return -1; \\
	} \\
	INTOF(dbits) q_result = (INTOF(dbits))dividend / (INTOF(bits))divisor; \\
	INTOF(dbits) r_result = (INTOF(dbits))dividend % (INTOF(bits))divisor; \\
}
"""


def make_tree(hashtable=HASHTABLE_C, idiv=IDIV_C):
    root = Path(tempfile.mkdtemp())
    (root / "src" / "functions").mkdir(parents=True)
    (root / "src" / "emu_hashtable.c").write_text(hashtable)
    (root / "src" / "functions" / "idiv.c").write_text(idiv)
    return root


class LibemuPatchTest(unittest.TestCase):
    def test_both_files_are_patched(self):
        root = make_tree()
        messages = MODULE.apply_patch(root)
        self.assertEqual(len(messages), 2)
        self.assertTrue(all("patched" in m and "already" not in m for m in messages), messages)
        self.assertIn(MODULE.MARKER, (root / "src" / "emu_hashtable.c").read_text())
        self.assertIn(MODULE.MARKER, (root / "src" / "functions" / "idiv.c").read_text())

    def test_the_bucket_count_is_clamped_before_it_is_used(self):
        root = make_tree()
        MODULE.apply_patch(root)
        text = (root / "src" / "emu_hashtable.c").read_text()
        clamp = text.index("if (size == 0)")
        assign = text.index("eh->size = size;")
        alloc = text.index("sizeof(struct emu_hashtable_bucket *) * size")
        self.assertLess(clamp, assign, "the modulus must see the clamped size")
        self.assertLess(assign, alloc, "and so must the allocation")

    def test_idiv_guard_precedes_the_division(self):
        root = make_tree()
        MODULE.apply_patch(root)
        text = (root / "src" / "functions" / "idiv.c").read_text()
        guard = text.index("== -1")
        division = text.index("q_result = ")
        self.assertLess(guard, division)
        self.assertIn("return -1", text[guard:division], "the guard fails the emulated instruction")

    def test_a_second_run_changes_nothing(self):
        root = make_tree()
        MODULE.apply_patch(root)
        before = [
            (root / "src" / "emu_hashtable.c").read_text(),
            (root / "src" / "functions" / "idiv.c").read_text(),
        ]
        messages = MODULE.apply_patch(root)
        after = [
            (root / "src" / "emu_hashtable.c").read_text(),
            (root / "src" / "functions" / "idiv.c").read_text(),
        ]
        self.assertEqual(before, after)
        self.assertTrue(all("already patched" in m for m in messages), messages)

    def test_a_changed_upstream_layout_fails_the_build(self):
        root = make_tree(hashtable=HASHTABLE_C.replace("eh->size = size;", "eh->size = size + 0;"))
        with self.assertRaises(SystemExit):
            MODULE.apply_patch(root)

    def test_a_duplicated_anchor_fails_the_build(self):
        root = make_tree(idiv=IDIV_C + IDIV_C)
        with self.assertRaises(SystemExit):
            MODULE.apply_patch(root)


if __name__ == "__main__":
    unittest.main()
