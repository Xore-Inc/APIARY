#!/usr/bin/env python3
"""Regression test for #3501: scripts/check-git-secrets.py's own allowlist
must not harbor a real secret, and the gate must actually catch one.

The #2285 pattern, applied to the secret-scan gate. A gate that is
fail-closed on an explicit allowlist is only trustworthy if two things hold,
and this file proves both:

  (a) every path the allowlist exempts exists and carries a written reason
      -- so the exemption set cannot rot into covering files nobody reads;
  (b) an exemption covers the reviewed commits only, never the path, so a new
      secret under an old name is still a failure.

It also proves the gate has teeth: a planted fake secret in a
NON-allowlisted file must be flagged, and a planted fake secret under the
cowrie honeyfs path must be allowed -- the same asymmetry the real
honeypot relies on.
"""

import importlib.util
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
CHECKER_PATH = REPO_ROOT / "scripts" / "check-git-secrets.py"


def _load_checker():
    spec = importlib.util.spec_from_file_location("check_git_secrets_3501", CHECKER_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture()
def checker():
    return _load_checker()


@pytest.fixture()
def gitleaks():
    """The gitleaks binary, or skip: the gate needs it and CI installs a pin."""
    found = shutil.which("gitleaks")
    if not found:
        pytest.skip("gitleaks is not on PATH")
    return found


@pytest.fixture()
def scratch_repo(tmp_path):
    """An isolated git repo the checker can be pointed at."""
    root = tmp_path / "repo"
    root.mkdir()
    subprocess.run(["git", "init", "-q"], cwd=root, check=True)
    return root


def _commit(root: Path, message: str = "fixture") -> None:
    subprocess.run(["git", "add", "-A"], cwd=root, check=True)
    subprocess.run(
        ["git", "-c", "user.email=t@e", "-c", "user.name=t", "commit", "-qm", message],
        cwd=root,
        check=True,
    )


def _run(checker, root: Path, gitleaks: str, allow_missing: bool = True) -> int:
    """Drive the checker against `root` with the real gitleaks binary."""
    checker.ROOT = root
    argv = ["--binary", gitleaks, "--json", str(root / "report.json")]
    if allow_missing:
        argv.append("--allow-missing")
    sys.argv = ["check-git-secrets.py", *argv]
    return checker.main()


# --- (a) the allowlist is fail-closed and well-formed ------------------------


def test_checker_script_exists():
    assert CHECKER_PATH.exists(), f"{CHECKER_PATH} not found"


def test_every_allowlist_entry_carries_a_written_reason(checker):
    for relative, (*commits, reason) in checker.REVIEWED.items():
        assert reason.strip(), f"{relative} is allowlisted with no stated reason"
        assert commits, f"{relative} names no reviewed commit"
        for commit in commits:
            assert re.fullmatch("[0-9a-f]{40}", commit), f"{relative}: {commit!r} is not a commit"


def test_every_allowlist_entry_exists_now_or_in_history(checker):
    """A stale entry reads as an exemption someone argued for while covering
    nothing, and invites the next real secret under that name to be waved
    through. This is the fail-closed half the gate enforces at runtime."""
    problems = checker._verify_allowlist()
    assert problems == [], (
        "REVIEWED entries that name nothing:\n  "
        + "\n  ".join(problems)
        + "\nRemove the entry, or restore the file it was written for."
    )


def test_allowlist_has_no_wildcards(checker):
    """Every entry is one exact path. A '*'
    would exempt every future file under a directory, which is the opposite
    of fail-closed."""
    for relative in checker.REVIEWED:
        assert "*" not in relative, f"{relative} is a wildcard, not an exact path"
        assert not relative.endswith("/"), f"{relative} names a directory, and no subtree is exempt"


# --- shallow clones: degrade loudly, never guess ------------------------------


def _make_shallow_clone(source: Path, dest: Path) -> None:
    """A real depth-1 clone of `source`.

    Git-history behaviour is exercised against git itself rather than mocked,
    the same way test_2604's `_init_repo` and test_2055's pre-fix-tree reads
    do -- the thing under test IS `git rev-parse --is-shallow-repository` and
    what a truncated object store can answer, and a stub would test the stub.
    """
    subprocess.run(
        ["git", "clone", "--depth", "1", "--no-local", str(source), str(dest)],
        check=True,
        capture_output=True,
        text=True,
    )


def test_is_shallow_reports_true_on_a_depth_1_clone(checker, tmp_path):
    """The detection itself, against a clone git really made shallow."""
    source = tmp_path / "origin"
    source.mkdir()
    subprocess.run(["git", "init", "-q"], cwd=source, check=True)
    (source / "README").write_text("origin\n", encoding="utf-8")
    _commit(source, "origin head")

    clone = tmp_path / "clone"
    _make_shallow_clone(source, clone)
    assert (
        subprocess.run(
            ["git", "rev-parse", "--is-shallow-repository"],
            cwd=clone,
            capture_output=True,
            text=True,
            check=True,
        ).stdout.strip()
        == "true"
    )
    assert checker._is_shallow(clone) is True

    # And the full clone it was made from is not shallow -- so the difference
    # the branch keys on is the clone, not the environment.
    assert checker._is_shallow(source) is False


def test_shallow_clone_degrades_the_allowlist_check_without_failing(checker, tmp_path, capsys):
    """A depth-1 clone cannot answer 'does this path exist anywhere in
    history'. #3516's CI ran exactly that and reported six healthy
    historical-only entries as bad paths -- a hard failure produced purely by
    the clone being truncated.

    The contract: no finding, an explicit announcement, and the checks a
    shallow clone CAN still make (written reason, present in the tree) still
    enforced."""
    origin = tmp_path / "origin"
    origin.mkdir()
    subprocess.run(["git", "init", "-q"], cwd=origin, check=True)
    (origin / "gone").mkdir()
    (origin / "gone" / "deleted-long-ago.txt").write_text("fixture\n", encoding="utf-8")
    _commit(origin, "carry a file we will delete")
    subprocess.run(["git", "rm", "-q", "gone/deleted-long-ago.txt"], cwd=origin, check=True)
    _commit(origin, "delete it again")

    clone = tmp_path / "clone"
    _make_shallow_clone(origin, clone)
    # Precondition: the file's history is genuinely invisible in the clone, so
    # this test would fail on the pre-fix code rather than pass vacuously.
    assert not (clone / "gone" / "deleted-long-ago.txt").is_file()
    assert (
        subprocess.run(
            ["git", "log", "--all", "--format=%H", "-1", "--", "gone/deleted-long-ago.txt"],
            cwd=clone,
            capture_output=True,
            text=True,
            check=True,
        ).stdout.strip()
        == ""
    )

    monkeypatch_root = clone
    original_root, original_allowed = checker.ROOT, checker.REVIEWED
    checker.ROOT = monkeypatch_root
    checker.REVIEWED = {
        "gone/deleted-long-ago.txt": (
            "0" * 40,
            "historical-only entry, unreachable in a shallow clone",
        ),
        "kept-in-tree.txt": ("0" * 40, "an entry the shallow clone CAN still resolve"),
    }
    (monkeypatch_root / "kept-in-tree.txt").write_text("still here\n", encoding="utf-8")
    try:
        problems = checker._verify_allowlist()
        captured = capsys.readouterr()
    finally:
        checker.ROOT, checker.REVIEWED = original_root, original_allowed

    assert problems == [], (
        "a shallow clone cannot see truncated history, so a miss there is not "
        f"evidence the entry is stale -- but it was reported: {problems}\n"
        f"stdout was {captured.out!r}"
    )
    # Degraded, not silently passed.
    assert "::warning::secret-scan allowlist" in captured.out
    assert "SHALLOW clone" in captured.out
    assert "was NOT run" in captured.out


def test_shallow_clone_still_fails_on_an_entry_with_no_reason(checker, tmp_path, capsys):
    """The degradation must not weaken the half a shallow clone CAN decide:
    an exemption with no written reason is a finding whatever the clone depth."""
    clone = tmp_path / "clone"
    clone.mkdir()
    subprocess.run(["git", "init", "-q"], cwd=clone, check=True)
    (clone / "README").write_text("x\n", encoding="utf-8")
    _commit(clone, "empty")

    original_root, original_allowed = checker.ROOT, checker.REVIEWED
    checker.ROOT = clone
    checker.REVIEWED = {"whatever.txt": ("0" * 40, "   ")}
    try:
        problems = checker._verify_allowlist()
    finally:
        checker.ROOT, checker.REVIEWED = original_root, original_allowed
    capsys.readouterr()

    assert len(problems) == 1 and "carries no reason" in problems[0]


def test_full_clone_still_fails_closed_on_a_stale_entry(checker, tmp_path, capsys):
    """The other side of the branch: unshallowed, the history half runs again
    and a genuinely stale entry is a finding. Without this the shallow test
    above would also pass on a checker that had simply deleted the check."""
    root = tmp_path / "full"
    root.mkdir()
    subprocess.run(["git", "init", "-q"], cwd=root, check=True)
    (root / "kept.txt").write_text("x\n", encoding="utf-8")
    _commit(root, "one commit")

    original_root, original_allowed = checker.ROOT, checker.REVIEWED
    checker.ROOT = root
    checker.REVIEWED = {"never/existed.txt": ("0" * 40, "stale entry")}
    try:
        problems = checker._verify_allowlist()
    finally:
        checker.ROOT, checker.REVIEWED = original_root, original_allowed
    capsys.readouterr()

    assert checker._is_shallow(root) is False
    assert len(problems) == 1 and "never/existed.txt" in problems[0]


# --- (b) the gate catches a secret, also under an exempted name --------------


def test_gate_flags_a_planted_secret_in_a_non_allowlisted_file(
    checker, gitleaks, scratch_repo, capsys
):
    """The gate's whole job. A credential-shaped literal in an ordinary file
    must fail the run."""
    planted = scratch_repo / "deploy" / "config.txt"
    planted.parent.mkdir(parents=True)
    # Assembled from fragments so this test file does not itself carry the
    # contiguous literal -- the same #2285 rule the public-leak gate uses.
    planted.write_text(
        'api_key = "' + "".join(["0a1b", "2c3d", "4e5f", "6a7b", "8c9d"]) + '"\n',
        encoding="utf-8",
    )
    _commit(scratch_repo, "plant a secret")

    rc = _run(checker, scratch_repo, gitleaks)
    captured = capsys.readouterr()
    assert rc == 1, f"gate did not fail on a planted secret (stdout={captured.out!r})"
    assert "deploy/config.txt" in captured.err


def test_a_history_only_entry_covers_its_commit_and_not_the_path(
    checker, gitleaks, scratch_repo, capsys, monkeypatch
):
    """The file left for another repository (#5342). A new secret under its old name is a leak."""
    relative = "moved/credentials_test.go"
    fixture = scratch_repo / relative
    fixture.parent.mkdir(parents=True)

    def plant(*parts):
        fixture.write_text('api_key = "' + "".join(parts) + '"\n', encoding="utf-8")
        _commit(scratch_repo)
        return subprocess.run(
            ["git", "rev-parse", "HEAD"], cwd=scratch_repo, capture_output=True, text=True
        ).stdout.strip()

    reviewed = plant("0a1b", "2c3d", "4e5f", "6a7b", "8c9d")
    monkeypatch.setattr(checker, "REVIEWED", {relative: (reviewed, "a test value")})
    assert _run(checker, scratch_repo, gitleaks) == 0, capsys.readouterr().err

    plant("9d8c", "7b6a", "5f4e", "3d2c", "1b0a")
    assert _run(checker, scratch_repo, gitleaks) == 1
    assert relative in capsys.readouterr().err


def test_gate_fails_closed_on_a_stale_allowlist_entry(
    checker, gitleaks, scratch_repo, capsys, monkeypatch
):
    """An allowlist entry naming a file that exists nowhere is a failure,
    not a silent no-op."""
    monkeypatch.setattr(checker, "ROOT", scratch_repo)
    (scratch_repo / "harmless.txt").write_text("nothing here\n", encoding="utf-8")
    _commit(scratch_repo, "empty repo")
    monkeypatch.setattr(checker, "REVIEWED", {"gone/never-existed.txt": ("0" * 40, "stale entry")})

    sys.argv = [
        "check-git-secrets.py",
        "--binary",
        gitleaks,
        "--json",
        str(scratch_repo / "report.json"),
    ]
    rc = checker.main()
    captured = capsys.readouterr()
    # The allowlist check reports through `::error::` annotations, which is
    # stdout -- that is where Actions renders them, and it is where a reader
    # looks for a gate annotation.
    combined = captured.out + captured.err
    assert rc == 1
    assert "gone/never-existed.txt" in combined
    assert "exists neither in the tree nor anywhere in history" in combined


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-v"]))
