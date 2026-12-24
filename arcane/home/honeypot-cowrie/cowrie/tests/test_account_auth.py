#!/usr/bin/env python3
"""Test cowrie/account_auth.py and its patch: one password per account, the same
answer for everybody, generated once and kept private.

Usage: python arcane/home/honeypot-cowrie/cowrie/tests/test_account_auth.py
"""

import importlib.util
import stat
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

COWRIE = Path(__file__).resolve().parents[1]


class FakeLogger:
    def error(self, *_args, **_kwargs):
        pass


class FakeConfig:
    state_path = ""

    @classmethod
    def get(cls, _section, _option):
        return cls.state_path


def stub(name, **attributes):
    module = types.ModuleType(name)
    module.__dict__.update(attributes)
    return module


STUBS = {
    "twisted": stub("twisted"),
    "twisted.logger": stub("twisted.logger", Logger=FakeLogger),
    "cowrie": stub("cowrie"),
    "cowrie.core": stub("cowrie.core"),
    "cowrie.core.config": stub("cowrie.core.config", CowrieConfig=FakeConfig),
}


def load(name):
    spec = importlib.util.spec_from_file_location(name, COWRIE / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    with mock.patch.dict(sys.modules, STUBS):
        spec.loader.exec_module(module)
    return module


auth = load("account_auth")
patch = load("account_auth_patch")


class AccountListTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.file = Path(tmp.name) / "accounts.txt"
        FakeConfig.state_path = tmp.name
        auth.AccountList._fallback = None

    def login(self, user, password, src_ip="10.0.0.1"):
        return auth.AccountList().checklogin(user, password, src_ip)

    def test_the_answer_does_not_depend_on_the_source_or_the_history(self):
        self.file.write_text("# note\nroot:a:b\nadmin:x\n")
        for _ in range(50):
            self.assertFalse(self.login(b"root", b"wrong"))
        for src_ip in ("10.0.0.1", "10.0.0.2"):
            self.assertTrue(self.login(b"root", b"a:b", src_ip))
            self.assertTrue(self.login(b"admin", b"x", src_ip))
            self.assertFalse(self.login(b"admin", b"a:b", src_ip))
        self.assertFalse(self.login(b"nobody", b"x"))
        self.assertFalse(self.login(b"# note", b""))
        self.assertFalse(self.login(b"\xff", b"\xff"))

    def test_generated_once_private_and_editable(self):
        self.login(b"root", b"x")
        first = self.file.read_text()
        self.assertEqual(stat.S_IMODE(self.file.stat().st_mode), 0o600)
        auth.AccountList._fallback = None
        self.login(b"root", b"x")
        self.assertEqual(self.file.read_text(), first)
        self.file.write_text("root:changed\n")
        self.assertTrue(self.login(b"root", b"changed"))

    def test_at_most_one_password_per_account(self):
        for _ in range(100):
            auth.AccountList._fallback = None
            self.file.unlink(missing_ok=True)
            accounts = auth.AccountList()
            for user, (_chance, passwords) in auth.CANDIDATES.items():
                hits = [p for p in passwords if accounts.checklogin(user.encode(), p.encode())]
                self.assertLessEqual(len(hits), 1)
            self.assertIn("root", accounts.accounts)

    def test_installations_differ(self):
        self.assertGreater(len({tuple(auth.generate().items()) for _ in range(50)}), 40)

    def test_an_unwritable_state_directory_keeps_one_answer(self):
        FakeConfig.state_path = "/proc/nonexistent"
        self.assertEqual(auth.AccountList().accounts, auth.AccountList().accounts)

    def test_a_damaged_file_is_left_alone(self):
        self.file.write_bytes(b"\xff\xfe")
        self.assertIn("root", auth.AccountList().accounts)
        self.assertEqual(self.file.read_bytes(), b"\xff\xfe")


class PatchTest(unittest.TestCase):
    def test_exposes_the_class_once(self):
        with tempfile.TemporaryDirectory() as tmp:
            core = Path(tmp)
            (core / "auth.py").write_text("class AuthRandom:\n    pass\n")
            patch.apply_patch(COWRIE / "account_auth.py", core)
            self.assertIn("already", patch.apply_patch(COWRIE / "account_auth.py", core))
            self.assertEqual((core / "auth.py").read_text().count(patch.IMPORT), 1)
            self.assertTrue((core / "account_auth.py").is_file())

    def test_a_changed_upstream_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "auth.py").write_text("something else\n")
            with self.assertRaises(SystemExit):
                patch.apply_patch(COWRIE / "account_auth.py", Path(tmp))


if __name__ == "__main__":
    unittest.main()
