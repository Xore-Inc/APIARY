"""Shared by every pytest run of this repository (scripts/tests, tests/docs)."""

import os
import shutil
import subprocess
import tempfile

import pytest


@pytest.fixture(scope="session", autouse=True)
def own_gnupg_home():
    """A GnuPG home for each test process (#4995). The suites run in parallel,
    and two gpg calls that both create ~/.gnupg on a fresh runner fail with
    "can't create directory: File exists"."""
    if not shutil.which("gpg"):
        yield
        return
    # Short path: the agent's socket lives in it.
    home = tempfile.mkdtemp(prefix="gpg-", dir="/tmp")
    before = os.environ.get("GNUPGHOME")
    os.environ["GNUPGHOME"] = home
    yield
    subprocess.run(["gpgconf", "--kill", "all"], capture_output=True, check=False)
    if before is None:
        del os.environ["GNUPGHOME"]
    else:
        os.environ["GNUPGHOME"] = before
    shutil.rmtree(home, ignore_errors=True)
