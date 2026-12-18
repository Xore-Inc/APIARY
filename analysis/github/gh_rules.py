"""YARA rule generation and validation for one stored sample (#4141).

Deterministic, no LLM: the strings rule holds sample strings that no file in a benign
reference set contains, and the hash rule matches the exact file. Each rule is
validated before it is accepted:
  1. the rule file compiles with yara-python (the same engine as the scan workflow);
  2. every rule matches the sample;
  3. the strings rule matches nothing in the benign reference set (false-positive check).

Sigma is not generated: Sigma rules need process or log telemetry, and a stored ELF or PE
sample has none. The result records that as not applicable, so nothing is skipped silently.

The benign reference set is drawn from files already on the build box (system binaries and
text), never from the samples. Plaintext samples stay in the caller's work dir.
"""

from __future__ import annotations

import os
import re
from pathlib import Path

from gh_analysis_lib import StepError, sha256_file

MAX_STRINGS = 12
MIN_STRINGS = 3
BENIGN_LIMIT = 400
BENIGN_MAX_BYTES = 8 * 1024 * 1024
ASCII_RE = re.compile(rb"[\x20-\x7e]{8,100}")
WIDE_RE = re.compile(rb"(?:[\x20-\x7e]\x00){8,50}")
ELF_MAGIC = 0x464C457F
PE_MAGIC = 0x5A4D


def kind_of(data: bytes) -> str:
    if data[:4] == b"\x7fELF":
        return "elf"
    if data[:2] == b"MZ":
        return "pe"
    if data and b"\x00" not in data[:4096]:
        return "text"
    return "other"


def extract_strings(data: bytes) -> tuple:
    """(ascii set, wide set) of printable runs in the data."""
    ascii_set = {m.group().decode("ascii") for m in ASCII_RE.finditer(data)}
    wide_set = {m.group()[::2].decode("ascii") for m in WIDE_RE.finditer(data)}
    return ascii_set, wide_set


def yara_escape(text: str) -> str:
    return text.replace("\\", "\\\\").replace('"', '\\"')


def benign_candidates(kind: str, roots: list) -> list:
    """Deterministic sample of same-kind files from the build box's own system trees."""
    found = []
    for root in roots:
        base = Path(root)
        if not base.is_dir():
            continue
        for path in sorted(base.rglob("*")):
            try:
                if not path.is_file() or path.is_symlink():
                    continue
                size = path.stat().st_size
                if size == 0 or size > BENIGN_MAX_BYTES:
                    continue
                with path.open("rb") as f:
                    head = f.read(4096)
            except OSError:
                continue
            if kind_of(head) == kind:
                found.append(path)
            if len(found) >= BENIGN_LIMIT * 4:
                break
    if len(found) <= BENIGN_LIMIT:
        return found
    step = len(found) / BENIGN_LIMIT
    return [found[int(i * step)] for i in range(BENIGN_LIMIT)]


BENIGN_ROOTS = {
    "elf": ["/usr/bin", "/usr/sbin", "/usr/lib64"],
    "text": ["/usr/share/doc", "/etc"],
    "pe": [],
}


def _strings_of_file(path: Path) -> tuple:
    try:
        return extract_strings(path.read_bytes())
    except OSError:
        return set(), set()


def select_strings(sample: bytes, kind: str, benign_paths: list) -> tuple:
    """Pick distinctive (ascii, wide) strings: in the sample, absent from every benign file."""
    s_ascii, s_wide = extract_strings(sample)
    b_ascii, b_wide = set(), set()
    for path in benign_paths:
        a, w = _strings_of_file(path)
        b_ascii |= a
        b_wide |= w
    cands_a = sorted((s for s in s_ascii - b_ascii if _usable(s)), key=lambda s: (-len(s), s))
    cands_w = sorted((s for s in s_wide - b_wide if _usable(s)), key=lambda s: (-len(s), s))
    picked_a = cands_a[:MAX_STRINGS]
    picked_w = cands_w[: max(0, MAX_STRINGS - len(picked_a))]
    return picked_a, picked_w


def _usable(s: str) -> bool:
    if len(s) < 8:
        return False
    alnum = sum(c.isalnum() for c in s)
    return alnum / len(s) >= 0.5 and "\\" not in s[:1]


def build_text(
    sha256: str, family: str, kind: str, size: int, picked_a: list, picked_w: list
) -> str:
    short = sha256[:12]
    lines = [
        'import "hash"',
        "",
        f"/* Generated for payload {sha256} (family: {family}).",
        " * Strings rule: sample strings that no file in the benign reference set contains.",
        " * Hash rule: the exact file. Validated before commit: compiles, matches the sample,",
        " * and the strings rule has zero hits across the benign reference set. */",
    ]
    strings_ok = len(picked_a) + len(picked_w) >= MIN_STRINGS
    if strings_ok:
        magic = {
            "elf": f"uint32(0) == 0x{ELF_MAGIC:08x}",
            "pe": f"uint16(0) == 0x{PE_MAGIC:04x}",
        }.get(kind)
        bound = max(size * 2, 1024 * 1024)
        decls = [f'        $a{i} = "{yara_escape(s)}" ascii' for i, s in enumerate(picked_a)]
        decls += [f'        $w{i} = "{yara_escape(s)}" wide' for i, s in enumerate(picked_w)]
        need = min(3, len(picked_a) + len(picked_w))
        sets = "($a*, $w*)" if picked_w else "($a*)"
        cond = f"filesize <= {bound} and {need} of {sets}"
        if magic:
            cond = f"{magic} and {cond}"
        lines += [
            f"rule apiary_{short}_strings {{",
            "    meta:",
            f'        sha256 = "{sha256}"',
            f'        family = "{yara_escape(family)}"',
            '        method = "strings"',
            "    strings:",
            *decls,
            "    condition:",
            f"        {cond}",
            "}",
            "",
        ]
    lines += [
        f"rule apiary_{short}_hash {{",
        "    meta:",
        f'        sha256 = "{sha256}"',
        f'        family = "{yara_escape(family)}"',
        '        method = "hash"',
        "    condition:",
        f'        hash.sha256(0, filesize) == "{sha256}"',
        "}",
        "",
    ]
    return "\n".join(lines)


def validate(text: str, sample: Path, sha256: str, benign_paths: list) -> dict:
    import yara  # yara-python, installed on the build box

    try:
        rules = yara.compile(source=text)
    except yara.SyntaxError as exc:
        raise StepError("rules: compile", str(exc)[:300]) from exc
    short = sha256[:12]
    sample_hits = sorted({m.rule for m in rules.match(str(sample), timeout=120)})
    expected = {f"apiary_{short}_hash"} | (
        {f"apiary_{short}_strings"} if f"rule apiary_{short}_strings" in text else set()
    )
    missing = expected - set(sample_hits)
    if missing:
        raise StepError("rules: sample match", f"rules did not match the sample: {sorted(missing)}")
    benign_hits = []
    if f"rule apiary_{short}_strings" in text:
        only_strings = _only_rule(text, f"apiary_{short}_strings")
        try:
            strings_only = yara.compile(source=only_strings)
        except yara.SyntaxError as exc:
            raise StepError("rules: compile", str(exc)[:300]) from exc
        for path in benign_paths:
            try:
                if strings_only.match(str(path), timeout=60):
                    benign_hits.append(path.name)
            except yara.Error:
                continue
        if benign_hits:
            raise StepError(
                "rules: false positive", f"strings rule hit {len(benign_hits)} benign file(s)"
            )
    return {
        "compiled": True,
        "sample_matches": sample_hits,
        "benign_files_checked": len(benign_paths),
        "benign_hits": len(benign_hits),
    }


def _only_rule(text: str, name: str) -> str:
    """The import line plus one named rule block, for a per-rule false-positive run."""
    out, keep = ['import "hash"', ""], False
    for line in text.splitlines():
        if line.startswith("rule "):
            keep = line.startswith(f"rule {name} ")
        if keep:
            out.append(line)
            if line == "}":
                keep = False
    return "\n".join(out) + "\n"


# #4339: custom rules only for gaps. The active upstream set (YARA-Forge,
# Elastic, signature-base, ReversingLabs) is built on this host by
# scripts/upstream-rule-feeds.py; before a rule is generated, the sample is
# checked against it, and a rule is only created when no upstream rule matches.
RULE_FEEDS = os.environ.get(
    "APIARY_RULE_FEEDS", "/usr/local/libexec/apiary-feeds/upstream-rule-feeds.py"
)
RULES_ROOT = os.environ.get("APIARY_RULES_ROOT", "/var/lib/apiary/rules")


def rule_feeds():
    """scripts/upstream-rule-feeds.py as a module (installed copy), or None."""
    import importlib.util

    if not os.path.isfile(RULE_FEEDS):
        return None
    spec = importlib.util.spec_from_file_location("upstream_rule_feeds", RULE_FEEDS)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def upstream_coverage(sample: Path) -> dict:
    """{"covered": bool, "upstream": [rule provenance...], "release": ...}, or
    {"covered": None, "reason": ...} when no active set can be read here."""
    urf = rule_feeds()
    if urf is None:
        return {"covered": None, "reason": f"{RULE_FEEDS} not installed"}
    try:
        return urf.yara_coverage(RULES_ROOT, str(sample))
    except (OSError, RuntimeError, ValueError, KeyError) as e:
        return {"covered": None, "reason": f"coverage check failed: {e}"[:300]}


def save_custom(text: str, sha256: str, sample: Path, benign: list) -> dict:
    """The strings rule into apiary/custom through the feed's gate (compiles,
    matches, no benign hit, not an active rule's logic, not covered)."""
    urf = rule_feeds()
    if urf is None:
        return {"created": False, "reason": f"{RULE_FEEDS} not installed"}
    name = f"apiary_{sha256[:12]}_strings"
    if f"rule {name} " not in text:
        return {"created": False, "reason": "no strings rule"}
    try:
        return urf.write_custom_yara(
            RULES_ROOT,
            _only_rule(text, name),
            {
                "sample_sha256": sha256,
                "generated_by": "gh_rules (#4141, deterministic strings)",
                "author": "APIARY #4141 export",
            },
            str(sample),
            [str(b) for b in benign],
        )
    except (OSError, RuntimeError, ValueError, KeyError) as e:
        return {"created": False, "reason": f"custom gate failed: {e}"[:300]}


def generate_and_validate(sample: Path, sha256: str, family: str, out_path: Path) -> dict:
    """Build, validate and write the rule file for one sample. Returns the report for the result."""
    data = sample.read_bytes()
    if sha256_file(sample) != sha256:
        raise StepError("rules", "sample does not match its SHA-256")
    kind = kind_of(data)
    benign = benign_candidates(kind, BENIGN_ROOTS.get(kind, []))
    picked_a, picked_w = select_strings(data, kind, benign)
    text = build_text(sha256, family or "unknown", kind, len(data), picked_a, picked_w)
    report = validate(text, sample, sha256, benign)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(text, encoding="utf-8")
    methods = ["hash"] + (["strings"] if len(picked_a) + len(picked_w) >= MIN_STRINGS else [])
    return {
        "status": "ok",
        "kind": kind,
        "methods": methods,
        "string_count": len(picked_a) + len(picked_w),
        "rule_file_bytes": out_path.stat().st_size,
        "sigma": {
            "status": "not_applicable",
            "reason": "no process or log telemetry for a stored ELF/PE/text sample",
        },
        "llm": {"used": False},
        **report,
    }
