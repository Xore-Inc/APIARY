"""Temporary (APIARY-4172): proves that the guard fails the job. Reverted before review."""

import os


def test_a_live_path_is_touched():
    os.path.isfile("/var/lib/honeypot-ci-red-proof")
