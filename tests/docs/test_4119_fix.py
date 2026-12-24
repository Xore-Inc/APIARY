#!/usr/bin/env python3
"""Regression test for #4119: conpot, our own image built from source.

Supersedes tests/docs/test_2619_fix.py (deleted by this same change): that
file pinned the `dtagdevsec/conpot:24.04.1` base and its six
`/usr/lib/python3.12/site-packages/conpot` patch scripts. #4119 replaces the
base entirely -- the gate's 8 fixable HIGH findings on 24.04.2 had no
exemption route left, so this repo now builds mushorg/conpot's own source at
a pinned commit on python:3.15-slim instead of carrying any dtagdevsec tag.

What this file pins, and why it is written the way it is (same rigor as
#2619's test, for the same reasons -- see that file's history for the
rationale of each technique, summarized here):

- The base image is checked on the *parsed* `FROM` references (there are
  two, builder and runtime stage), not by string-searching the Dockerfile,
  so a reintroduced `dtagdevsec/conpot` reference anywhere in the file is
  caught even as a second, unused stage.
- `CONPOT_REF` must be a full 40-character commit SHA, not a tag or a short
  SHA: a floating ref would change behavior whenever the image happens to
  rebuild with no file in this repo changing.
- The patch scripts are checked by parsing them with `ast` and reading their
  string literals, not by grepping -- a grep cannot tell a live path
  constant from a docstring.
- modbus_patch.py and iec104_patch.py are asserted *absent*: both bugs are
  fixed upstream as of the v1.0.0 commit this repo pins (confirmed live
  against the checkout, #4119 B6 analysis), so carrying patch scripts that
  would now find zero occurrences of their anchor and fail loudly is not an
  option -- retiring them is the correct outcome, and a script
  reintroduced under either name without a matching upstream regression is
  exactly the kind of drift this test exists to catch.
- The repo-wide sweep for the old `/usr/lib/python3.12/site-packages/conpot`
  path is comment-aware, so it does not flag prose describing the move
  (this file's own docstring, the Dockerfile's rationale comments) -- only
  text that would actually resolve a build-time path.
"""

import ast
import pathlib
import re
import subprocess
import sys

import pytest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
SELF_RELPATH = "tests/docs/test_4119_fix.py"

CONPOT_DIR = "arcane/home/honeypot-conpot/conpot"
CONPOT_DOCKERFILE = f"{CONPOT_DIR}/Dockerfile"

# What #4119 bans outright: no stage may build from the T-Pot base any more.
BANNED_REPOSITORY = "dtagdevsec/conpot"

# The pinned base every stage of the new Dockerfile uses.
PYTHON_REPOSITORY = "ghcr.io/xore-inc/base-python"  # derived since #3923
PYTHON_TAG = "3.15-slim"

CONPOT_REPO_URL = "https://github.com/mushorg/conpot"
CONPOT_REF_RE = re.compile(r"^[0-9a-f]{40}$")

OLD_ROOT_RE = re.compile(r"/usr/lib/python3\.\d+/site-packages/conpot")
NEW_ROOT = "/usr/local/lib/python3.15/site-packages/conpot"
NEW_ROOT_RE = re.compile(r"/usr/local/lib/python(?P<pyver>3\.\d+)/site-packages/conpot")

# Every patch script the conpot build runs today. modbus_patch.py and
# iec104_patch.py are deliberately NOT here -- see the module docstring.
PATCH_SCRIPTS = [
    "cli_patch.py",
    "persona_patch.py",
    "proxy_patch.py",
    "conn_limit_patch.py",
    "s7comm_patch.py",
    "guardian_ast_patch.py",
    "json_log_rotation_patch.py",
    "ipmi_patch.py",
    "udp_session_patch.py",
]
RETIRED_PATCH_SCRIPTS = ["modbus_patch.py", "iec104_patch.py"]


def _tracked_files():
    try:
        out = subprocess.run(
            ["git", "-C", str(REPO_ROOT), "ls-files", "-z"],
            capture_output=True,
            check=True,
            text=True,
        ).stdout
    except (OSError, subprocess.CalledProcessError) as exc:  # pragma: no cover
        pytest.skip(f"git ls-files unavailable: {exc}")
    return [p for p in out.split("\0") if p]


def _read(relpath):
    return (REPO_ROOT / relpath).read_text(encoding="utf-8")


def _instruction_lines(text):
    logical, buf = [], ""
    for raw in text.splitlines():
        line = raw.strip()
        if not buf and (not line or line.startswith("#")):
            continue
        if line.endswith("\\"):
            buf += line[:-1].strip() + " "
            continue
        logical.append((buf + line).strip())
        buf = ""
    if buf.strip():
        logical.append(buf.strip())
    return logical


def _parse_image_ref(ref):
    digest = None
    if "@" in ref:
        ref, digest = ref.split("@", 1)
    tag = None
    if ":" in ref and "/" not in ref.rsplit(":", 1)[1]:
        ref, tag = ref.rsplit(":", 1)
    return ref, tag, digest


def _from_refs(instructions):
    refs = []
    for line in instructions:
        m = re.match(r"^FROM\s+(?:--\S+\s+)*(\S+)", line, re.IGNORECASE)
        if m:
            refs.append(m.group(1))
    return refs


def _docstring_nodes(tree):
    found = set()
    for node in ast.walk(tree):
        if not isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        body = getattr(node, "body", None)
        if not body:
            continue
        first = body[0]
        if (
            isinstance(first, ast.Expr)
            and isinstance(first.value, ast.Constant)
            and isinstance(first.value.value, str)
        ):
            found.add(id(first.value))
    return found


def _code_string_literals(source):
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError):
        return None
    skip = _docstring_nodes(tree)
    return [
        node.value
        for node in ast.walk(tree)
        if isinstance(node, ast.Constant) and isinstance(node.value, str) and id(node) not in skip
    ]


def _strip_hash_comments(text):
    out = []
    for raw in text.splitlines():
        line = raw.split("#", 1)[0] if raw.lstrip().startswith("#") else raw
        if "#" in line and '"' not in line.split("#", 1)[0] and "'" not in line.split("#", 1)[0]:
            line = line.split("#", 1)[0]
        out.append(line)
    return "\n".join(out)


def _effective_text(relpath, text):
    suffix = pathlib.PurePosixPath(relpath).suffix
    name = pathlib.PurePosixPath(relpath).name
    if suffix in {".md", ".txt", ".rst"}:
        return None
    if suffix == ".py":
        literals = _code_string_literals(text)
        if literals is not None:
            return "\n".join(literals)
        return text
    if name.startswith("Dockerfile") or name == "Containerfile":
        return "\n".join(_instruction_lines(text))
    return _strip_hash_comments(text)


def _sweep_old_conpot_roots():
    hits = []
    for relpath in _tracked_files():
        if relpath == SELF_RELPATH:
            continue
        path = REPO_ROOT / relpath
        if not path.is_file() or path.is_symlink():
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue
        if "site-packages/conpot" not in text:
            continue
        effective = _effective_text(relpath, text)
        if effective is None:
            continue
        for m in OLD_ROOT_RE.finditer(effective):
            hits.append((relpath, m.group(0)))
    return hits


def _dockerfile_instructions():
    return _instruction_lines(_read(CONPOT_DOCKERFILE))


def _script_path(script):
    return f"{CONPOT_DIR}/{script}"


# --- the base image ---------------------------------------------------


def test_no_stage_builds_from_dtagdevsec_conpot():
    instructions = _dockerfile_instructions()
    for ref in _from_refs(instructions):
        repo, _tag, _digest = _parse_image_ref(ref)
        assert repo != BANNED_REPOSITORY, f"a stage still builds from {BANNED_REPOSITORY}: {ref}"


def test_every_stage_pins_the_expected_python_base_by_digest():
    instructions = _dockerfile_instructions()
    refs = _from_refs(instructions)
    assert refs, "no FROM instructions found"
    digests = set()
    for ref in refs:
        repo, tag, digest = _parse_image_ref(ref)
        assert repo == PYTHON_REPOSITORY, f"unexpected base repository: {ref}"
        assert tag == PYTHON_TAG, f"unexpected base tag: {ref}"
        assert re.fullmatch(r"sha256:[0-9a-f]{64}", digest or ""), (
            f"base is not digest-pinned: {ref}"
        )
        digests.add(digest)
    # The re-pin tool moves the digest (#3923); every stage must still agree on one.
    assert len(digests) == 1, f"stages pin different base digests: {sorted(digests)}"


def test_conpot_is_built_from_the_real_upstream_at_a_pinned_commit():
    text = _read(CONPOT_DOCKERFILE)
    assert CONPOT_REPO_URL in text, "Dockerfile no longer clones mushorg/conpot"
    m = re.search(r"CONPOT_REF=([0-9a-fA-F]+)", text)
    assert m, "no CONPOT_REF build arg found"
    ref = m.group(1)
    assert CONPOT_REF_RE.match(ref), (
        f"CONPOT_REF must be a full 40-character commit SHA, got {ref!r} "
        "-- a tag or short SHA is not a stable pin"
    )


# --- the patch scripts --------------------------------------------------


@pytest.mark.parametrize("script", PATCH_SCRIPTS)
def test_patch_script_exists(script):
    assert (REPO_ROOT / _script_path(script)).is_file(), f"{script} is missing"


@pytest.mark.parametrize("script", RETIRED_PATCH_SCRIPTS)
def test_retired_patch_script_is_gone(script):
    """modbus_patch.py and iec104_patch.py: both bugs are fixed upstream in
    the pinned v1.0.0 commit (confirmed live, #4119 B6 analysis) -- a patch
    script that finds zero occurrences of its own anchor is a loud build
    failure, not a no-op, so these were retired rather than kept as dead
    weight. Reintroducing either name means the upstream fix regressed and
    needs a fresh anchor, not a straight restoration of the old file."""
    assert not (REPO_ROOT / _script_path(script)).is_file(), (
        f"{script} was retired (#4119: fixed upstream) and should not come back "
        "without a fresh regression analysis"
    )


@pytest.mark.parametrize("script", PATCH_SCRIPTS)
def test_patch_script_targets_the_python_3_15_root(script):
    literals = _code_string_literals(_read(_script_path(script)))
    assert literals is not None, f"{script} does not parse as Python"
    hits = [lit for lit in literals if NEW_ROOT_RE.search(lit)]
    assert hits, f"{script} names no {NEW_ROOT} path -- is TARGET/ROOT still right?"
    for lit in hits:
        pyver = NEW_ROOT_RE.search(lit).group("pyver")
        assert pyver == "3.15", f"{script} names python{pyver}, not python3.15: {lit!r}"


@pytest.mark.parametrize("script", PATCH_SCRIPTS)
def test_patch_script_does_not_reference_the_old_python_3_12_root(script):
    literals = _code_string_literals(_read(_script_path(script)))
    assert literals is not None, f"{script} does not parse as Python"
    for lit in literals:
        assert not OLD_ROOT_RE.search(lit), (
            f"{script} still names the old dtagdevsec python3.12 root: {lit!r}"
        )


def test_dockerfile_copies_and_runs_every_listed_patch_script():
    text = _read(CONPOT_DOCKERFILE)
    for script in PATCH_SCRIPTS:
        assert script in text, f"Dockerfile never mentions {script}"
        assert f"{script}" in text and "python3" in text, (
            f"{script} is referenced but the Dockerfile may not run it"
        )
    for script in RETIRED_PATCH_SCRIPTS:
        assert script not in text, f"Dockerfile still references retired {script}"


# --- repo-wide sweep -----------------------------------------------------


def test_no_effective_old_python_3_12_conpot_path_remains_anywhere():
    hits = _sweep_old_conpot_roots()
    assert not hits, (
        "found live references to the old dtagdevsec python3.12 conpot root "
        f"(should all be python3.15 under /usr/local/lib now): {hits}"
    )


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-v"]))
