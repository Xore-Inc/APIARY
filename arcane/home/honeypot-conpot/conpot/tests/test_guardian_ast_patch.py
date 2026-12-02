#!/usr/bin/env python3
"""Test conpot/guardian_ast_patch.py (#333/#617, re-anchored for conpot
v1.0.0 / #4119) against a fixture matching the real indentation and
except-clause shape of guardian_ast_server.py."""
import tempfile
import unittest
from pathlib import Path

MODULE_PATH = Path(__file__).resolve().parent.parent / "guardian_ast_patch.py"

FIXTURE = (
    "class GuardianASTServer(object):\n"
    "    def handle(self, sock, addr):\n"
    "        try:\n"
    "            while True:\n"
    "                try:\n"
    "                    request = sock.recv(4096)\n"
    "                    if not request:\n"
    "                        break\n"
    "                    while not (b\"\\n\" in request or b\"00\" in request):\n"
    "                        request += sock.recv(4096)\n"
    "                    cmd = request[1:7].decode()\n"
    "                except socket.timeout:\n"
    "                    break\n"
    "                except Exception as e:\n"
    "                    logger.exception(\"Unknown Error: {}\".format(str(e)))\n"
    "                    break\n"
    "        finally:\n"
    "            sock.close()\n"
)


def _run_module(target: Path):
    src = MODULE_PATH.read_text()
    src = src.replace(
        'TARGET = Path(\n    "/usr/local/lib/python3.15/site-packages/conpot/protocols/guardian_ast/guardian_ast_server.py"\n)',
        f"TARGET = Path({str(target)!r})",
    )
    ns = {"__name__": "guardian_ast_patch_under_test"}
    exec(compile(src, str(MODULE_PATH), "exec"), ns)
    return ns


class ApplyPatchTest(unittest.TestCase):
    def test_patches_both_bugs_in_a_pristine_fixture(self):
        with tempfile.TemporaryDirectory() as d:
            target = Path(d) / "guardian_ast_server.py"
            target.write_text(FIXTURE)
            _run_module(target)
            patched = target.read_text()
            self.assertIn("honeypot-stack: guardian_ast ConnectionReset patch", patched)
            self.assertIn("honeypot-stack: guardian_ast recv(4096) EOF patch", patched)
            self.assertIn("except (ConnectionResetError, BrokenPipeError):", patched)
            self.assertIn("if not new_data:", patched)
            compile(patched, str(target), "exec")

    def test_second_run_is_a_no_op(self):
        with tempfile.TemporaryDirectory() as d:
            target = Path(d) / "guardian_ast_server.py"
            target.write_text(FIXTURE)
            _run_module(target)
            once = target.read_text()
            _run_module(target)
            self.assertEqual(target.read_text(), once)


if __name__ == "__main__":
    unittest.main()
