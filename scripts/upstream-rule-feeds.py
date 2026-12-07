#!/usr/bin/env python3
"""Upstream detection-rule feeds: YARA and Sigma (#4339).

Fresh upstream rules first, custom rules only for gaps. Every rule that reaches
the scanner or the Sigma runner comes from a recorded upstream release (version,
date, SHA-256, licence) or from `apiary/custom` with its provenance, and has
passed the same gates: it compiles (YARA, with the scanner's own yara build) or
converts (Sigma, pySigma to our Elasticsearch fields), and it produces no hit
on the benign set. A rule that fails a gate is quarantined with the reason;
the rest of its source still goes live.

YARA sources (licence kept on every rule as meta `apiary_license`):

  yara-forge       YARAHQ/yara-forge release package (default "extended"),
                   release asset verified against GitHub's SHA-256 digest.
                   Each rule already carries author, source_url and
                   license_url from its original repository.
  elastic          elastic/protections-artifacts yara/rules (Elastic License
                   2.0: internal use, no redistribution as a service).
  signature-base   Neo23x0/signature-base yara/ (Detection Rule License 1.1:
                   attribution kept). Only rules YARA-Forge does not already
                   ship, and none YARA-Forge's QA marks as broken.
  reversinglabs    reversinglabs/reversinglabs-yara-rules yara/ (MIT), same
                   rule against YARA-Forge duplicates.
  apiary-local     the scanner image's own rules (/rules/index.yar).
  apiary-custom    DIR/custom/*.yar, written by the rule-generation paths only
                   after the coverage check found no upstream rule (below).

The three repositories without releases are fetched as the codeload tarball of
the branch's current commit: the commit SHA pins the content, the tarball's
SHA-256 is recorded. Each source is compiled in its own YARA namespace, so a
name used by two sources never collides and a `global` rule only gates its
own source.

Commands (host = internet, no Elasticsearch; build runs in the scanner image
with no network, so the rules are compiled by the yara the scanner uses):

  yara-fetch    --root DIR [--sources ...]        host
  yara-build    --root DIR --benign-list FILE     scanner image, network none
  yara-activate --root DIR --release VERSION      host (atomic `current` switch)
  yara-rollback --root DIR                        host (`current` <- `previous`)
  yara-coverage --root DIR --sample FILE          host or worker: which active
                                                  rules match a sample

  sigma-fetch   --root DIR                        host
  sigma-build   --root DIR                        sigma image (pySigma), no network
  sigma-activate/sigma-rollback --root DIR
  sigma-run     --root DIR                        ES client network
  sigma-coverage --root DIR --events FILE         which active rules fire

Layout: DIR/upstream/<source>/<version>/ (+ manifest.json, current link),
DIR/yara/releases/<version>/ and DIR/sigma/releases/<version>/ (manifest,
compiled set, rules-meta.json, quarantine.jsonl), DIR/yara/current,
DIR/yara/previous, DIR/status/<source>.json (read by
upstream-knowledge-sync.py load --extra-status into apiary-knowledge-meta-v1).
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import urllib.error
import urllib.parse
import urllib.request
import zipfile

USER_AGENT = "apiary-upstream-rule-feeds/1"

ALLOWED_HOSTS = {
    "api.github.com",
    "github.com",
    "codeload.github.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
}

YARA_SOURCES = {
    "yara-forge": {
        "kind": "release",
        "repo": "YARAHQ/yara-forge",
        "upstream": "YARAHQ/yara-forge",
        "licence": {
            "name": "per rule (YARA-Forge keeps each rule's license_url); packaging GPL-3.0",
            "url": "https://github.com/YARAHQ/yara-forge",
        },
        "author": "",
        "stale_after_hours": 36,
        "schedule": "daily",
    },
    "elastic": {
        "kind": "tree",
        "repo": "elastic/protections-artifacts",
        "branch": "main",
        "subdir": "yara/rules",
        "upstream": "elastic/protections-artifacts",
        "licence": {
            "name": "Elastic License 2.0",
            "url": "https://github.com/elastic/protections-artifacts/blob/main/LICENSE.txt",
        },
        "author": "Elastic Security",
        "stale_after_hours": 204,
        "schedule": "weekly",
    },
    "signature-base": {
        "kind": "tree",
        "repo": "Neo23x0/signature-base",
        "branch": "master",
        "subdir": "yara",
        "upstream": "Neo23x0/signature-base",
        "forge_prefix": "SIGNATURE_BASE_",
        "licence": {
            "name": "Detection Rule License (DRL) 1.1",
            "url": "https://github.com/Neo23x0/signature-base/blob/master/LICENSE",
        },
        "author": "signature-base contributors",
        "stale_after_hours": 204,
        "schedule": "weekly",
    },
    "reversinglabs": {
        "kind": "tree",
        "repo": "reversinglabs/reversinglabs-yara-rules",
        "branch": "develop",
        "subdir": "yara",
        "upstream": "reversinglabs/reversinglabs-yara-rules",
        "forge_prefix": "REVERSINGLABS_",
        "licence": {
            "name": "MIT",
            "url": "https://github.com/reversinglabs/reversinglabs-yara-rules/blob/develop/LICENSE",
        },
        "author": "ReversingLabs",
        "stale_after_hours": 204,
        "schedule": "weekly",
    },
}
# Namespace order is precedence for duplicate logic: the first source that
# ships a rule keeps it.
YARA_ORDER = [
    "apiary-local",
    "apiary-custom",
    "yara-forge",
    "elastic",
    "signature-base",
    "reversinglabs",
]
LOCAL_LICENCE = {
    "name": "APIARY (project licence)",
    "url": "https://github.com/Xore-Inc/APIARY/blob/main/LICENSE",
}
FORGE_PACKAGE = os.environ.get("YARA_FORGE_PACKAGE", "extended")

SIGMA_REPO = "SigmaHQ/sigma"
SIGMA_PACKAGES = ("sigma_core+.zip", "sigma_emerging_threats_addon.zip")
SIGMA_LICENCE = {
    "name": "Detection Rule License (DRL) 1.1",
    "url": "https://github.com/SigmaHQ/Detection-Rule-License",
}

SAFE_COMPONENT = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]{0,127}")
SHA256_HEX = re.compile(r"^[0-9a-f]{64}$")


def now() -> str:
    return dt.datetime.now(dt.UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


# --------------------------------------------------------------------------
# paths and downloads (same rules as upstream-knowledge-sync.py)
# --------------------------------------------------------------------------


def confined(root: str, path: str) -> str:
    base = os.path.realpath(root)
    real = os.path.realpath(path)
    if real != base and not real.startswith(base + os.sep):
        raise ValueError(f"{path} resolves outside {root}")
    return real


def confined_open(root: str, path: str, mode: str = "r"):
    """The only place this script opens a file under --root."""
    real = confined(root, path)
    if "b" in mode:
        return open(real, mode)  # noqa: SIM115
    return open(real, mode, encoding="utf-8")  # noqa: SIM115


def safe_name(name: str) -> str:
    if not SAFE_COMPONENT.fullmatch(name or "") or ".." in name:
        raise ValueError(f"refusing upstream name {name!r} as a path component")
    return name


def checked_url(url: str) -> str:
    parts = urllib.parse.urlsplit(url)
    if parts.scheme != "https" or parts.hostname not in ALLOWED_HOSTS:
        raise ValueError(
            f"refusing to fetch {parts.scheme}://{parts.hostname}: not an allowed upstream"
        )
    return url


class _AllowlistRedirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        checked_url(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


_OPENER = urllib.request.build_opener(_AllowlistRedirects)


def http_get(url: str, timeout: int = 600, headers: dict | None = None) -> bytes:
    hdrs = {"User-Agent": USER_AGENT, **(headers or {})}
    token = os.environ.get("GITHUB_TOKEN", "")
    if token and urllib.parse.urlsplit(url).hostname == "api.github.com":
        hdrs["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(checked_url(url), headers=hdrs)
    with _OPENER.open(req, timeout=timeout) as resp:
        return resp.read()


def gh_json(path: str):
    return json.loads(
        http_get("https://api.github.com" + path, headers={"Accept": "application/vnd.github+json"})
    )


def asset_digest(asset: dict) -> str | None:
    d = asset.get("digest") or ""
    return d[7:] if d.startswith("sha256:") and SHA256_HEX.match(d[7:]) else None


def write_file(root: str, path: str, data: bytes) -> dict:
    os.makedirs(confined(root, os.path.dirname(path)), exist_ok=True)
    with confined_open(root, path, "wb") as f:
        f.write(data)
    return {"name": os.path.basename(path), "sha256": sha256_bytes(data), "bytes": len(data)}


def read_json(root: str, path: str):
    with confined_open(root, path) as f:
        return json.load(f)


def write_json(root: str, path: str, obj) -> None:
    os.makedirs(confined(root, os.path.dirname(path)), exist_ok=True)
    with confined_open(root, path + ".tmp", "w") as f:
        json.dump(obj, f, indent=1, sort_keys=True)
    os.replace(confined(root, path + ".tmp"), confined(root, path))


def switch_link(root: str, link: str, target: str) -> None:
    tmp = link + ".tmp"
    confined(root, os.path.dirname(link))
    if os.path.lexists(tmp):
        os.unlink(tmp)
    os.symlink(target, tmp)
    os.replace(tmp, link)


def current_version(root: str, source: str) -> str | None:
    link = os.path.join(root, "upstream", source, "current")
    return os.readlink(link) if os.path.islink(link) else None


def current_dir(root: str, source: str) -> str | None:
    link = os.path.join(root, "upstream", source, "current")
    return confined(root, link) if os.path.exists(link) else None


def write_status(
    root: str,
    source: str,
    status: str,
    version: str | None = None,
    error: str = "",
    extra: dict | None = None,
    stale_after_hours: int = 204,
    schedule: str = "",
) -> dict:
    """DIR/status/<source>.json, the same shape upstream-knowledge-sync.py
    writes; `synced_at` only moves on success."""
    path = os.path.join(root, "status", f"{safe_name(source)}.json")
    prev = {}
    if os.path.exists(path):
        try:
            prev = read_json(root, path)
        except (OSError, ValueError):
            prev = {}
    row = {
        **prev,
        "source": source,
        "status": status,
        "last_attempt_at": now(),
        "stale_after_hours": stale_after_hours,
        "schedule": schedule,
    }
    if status in ("ok", "unchanged"):
        row["synced_at"] = row["last_attempt_at"]
        row["last_error"] = ""
        if version:
            row["version"] = version
    else:
        row["last_error"] = error[:500]
    row.update(extra or {})
    write_json(root, path, row)
    return row


def safe_extract_rules(
    root: str, archive: bytes, dest: str, subdir: str, exts=(".yar", ".yara")
) -> list[str]:
    """Regular files under `subdir` with a rule extension, from a codeload
    tarball, written below `dest` with sanitised names. Links, devices and any
    member whose path leaves the archive are skipped."""
    out = []
    with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as tf:
        for m in tf.getmembers():
            if not m.isfile():
                continue
            parts = m.name.split("/")[1:]  # drop the "<repo>-<sha>/" top directory
            if any(p in ("", ".", "..") for p in parts):
                continue
            rel = "/".join(parts)
            if rel.lower() in ("license", "license.txt", "license.md"):
                f = tf.extractfile(m)
                write_file(root, os.path.join(dest, "LICENSE"), f.read() if f else b"")
                continue
            if not rel.startswith(subdir.rstrip("/") + "/") or not rel.lower().endswith(exts):
                continue
            flat = "__".join(
                safe_name(re.sub(r"[^A-Za-z0-9._+-]", "_", p))
                for p in parts[len(subdir.split("/")) :]
            )
            f = tf.extractfile(m)
            if f is None:
                continue
            write_file(root, os.path.join(dest, "rules", flat), f.read())
            out.append(rel)
    return sorted(out)


# --------------------------------------------------------------------------
# YARA source splitting (pure functions, unit-tested)
# --------------------------------------------------------------------------

RULE_HEAD = re.compile(
    r"(?m)^[ \t]*((?:(?:private|global)[ \t]+)*)rule[ \t]+([A-Za-z_][A-Za-z0-9_]*)\b"
)
IMPORT_RE = re.compile(r'(?m)^[ \t]*import[ \t]+"([A-Za-z0-9_]+)"[ \t]*$')
INCLUDE_RE = re.compile(r'(?m)^[ \t]*include[ \t]+"([^"]+)"[ \t]*$')


def _skip_ws_comments(text: str, i: int) -> int:
    n = len(text)
    while i < n:
        if text[i] in " \t\r\n":
            i += 1
        elif text.startswith("//", i):
            j = text.find("\n", i)
            i = n if j < 0 else j + 1
        elif text.startswith("/*", i):
            j = text.find("*/", i + 2)
            i = n if j < 0 else j + 2
        else:
            break
    return i


def rule_end(text: str, start: int) -> int:
    """Index just after the closing brace of the rule whose body starts at the
    first `{` at or after `start`. Skips text strings, regex literals,
    comments and hex strings (whose braces nest)."""
    i = text.find("{", start)
    if i < 0:
        raise ValueError("rule without a body")
    depth, n = 0, len(text)
    prev_sig = ""  # last significant token character, to tell a regex from a division
    while i < n:
        c = text[i]
        if text.startswith("//", i):
            j = text.find("\n", i)
            i = n if j < 0 else j + 1
            continue
        if text.startswith("/*", i):
            j = text.find("*/", i + 2)
            i = n if j < 0 else j + 2
            continue
        if c == '"':
            i += 1
            while i < n and text[i] != '"':
                i += 2 if text[i] == "\\" else 1
            i += 1
            prev_sig = '"'
            continue
        if c == "/" and (
            prev_sig in ("=", "(", ",") or text[max(0, i - 8) : i].rstrip().endswith("matches")
        ):
            i += 1
            while i < n and text[i] != "/":
                if text[i] == "\n":
                    break
                i += 2 if text[i] == "\\" else 1
            i += 1
            prev_sig = "/"
            continue
        if c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                return i + 1
        if not c.isspace():
            prev_sig = c
        i += 1
    raise ValueError("unterminated rule")


RULE_AT = re.compile(r"((?:(?:private|global)[ \t]+)*)rule[ \t]+([A-Za-z_][A-Za-z0-9_]*)\b")


def split_rules(text: str) -> tuple[list[str], list[dict]]:
    """(imports, rules) of one YARA source text. Each rule: name, modifiers,
    text (header to closing brace), line (1-based), meta (key -> first value).
    Comments between rules are skipped, so a commented-out rule is not a rule."""
    imports = IMPORT_RE.findall(text)
    rules = []
    pos, n = 0, len(text)
    while True:
        i = _skip_ws_comments(text, pos)
        if i >= n:
            break
        m = RULE_AT.match(text, i)
        if not m:
            j = text.find("\n", i)  # an import/include line or anything else
            pos = n if j < 0 else j + 1
            continue
        end = rule_end(text, m.end())
        body = text[m.start() : end]
        rules.append(
            {
                "name": m.group(2),
                "modifiers": m.group(1).split(),
                "text": body,
                "line": text.count("\n", 0, m.start()) + 1,
                "meta": parse_meta(body),
            }
        )
        pos = end
    return imports, rules


META_LINE = re.compile(
    r'(?m)^[ \t]*([A-Za-z_][A-Za-z0-9_]*)[ \t]*=[ \t]*("(?:[^"\\]|\\.)*"|-?\d+|true|false)'
)


def parse_meta(body: str) -> dict:
    m = re.search(r"\bmeta[ \t]*:", body)
    if not m:
        return {}
    stop = re.search(r"\b(strings|condition)[ \t]*:", body[m.end() :])
    section = body[m.end() : m.end() + stop.start()] if stop else body[m.end() :]
    out = {}
    for k, v in META_LINE.findall(section):
        if k not in out:
            out[k] = v[1:-1].replace('\\"', '"') if v.startswith('"') else v
    return out


def logic_hash(rule_text: str) -> str:
    """SHA-256 of strings + condition with whitespace collapsed: two rules
    with the same logic under different names or meta are the same rule."""
    m = re.search(r"\b(strings|condition)[ \t]*:", rule_text)
    logic = rule_text[m.start() :] if m else rule_text
    logic = re.sub(r"//[^\n]*", "", logic)
    return sha256_bytes(re.sub(r"\s+", " ", logic).strip().encode())


def yara_str(value: str) -> str:
    return '"' + str(value).replace("\\", "\\\\").replace('"', '\\"').replace("\n", " ")[:300] + '"'


def with_meta(rule_text: str, extra: dict) -> str:
    """The rule with `extra` meta lines added (existing keys are not touched)."""
    meta = parse_meta(rule_text)
    lines = "".join(
        f"\n\t\t{k} = {yara_str(v)}"
        for k, v in extra.items()
        if k not in meta and v not in (None, "")
    )
    if not lines:
        return rule_text
    m = re.search(r"\bmeta[ \t]*:", rule_text)
    if m:
        return rule_text[: m.end()] + lines + rule_text[m.end() :]
    brace = rule_end_brace_open(rule_text)
    return rule_text[: brace + 1] + "\n\tmeta:" + lines + rule_text[brace + 1 :]


def rule_end_brace_open(rule_text: str) -> int:
    """Index of the `{` that opens the rule body (after the name and tags)."""
    m = RULE_HEAD.search(rule_text)
    return rule_text.index("{", m.end() if m else 0)


def flatten_includes(path: str, seen: set | None = None) -> str:
    """One text from a YARA file and the files it includes (relative paths),
    for the image's own index.yar. Only files below the first file's directory."""
    seen = seen if seen is not None else set()
    base = os.path.dirname(os.path.realpath(path))
    real = os.path.realpath(path)
    if real in seen:
        return ""
    seen.add(real)
    with open(
        real, encoding="utf-8", errors="replace"
    ) as f:  # the scanner image's baked rules, not --root
        text = f.read()

    def repl(m):
        inc = os.path.realpath(os.path.join(base, m.group(1)))
        if not inc.startswith(base + os.sep) or not os.path.isfile(inc):
            return f"// include {m.group(1)} skipped"
        return flatten_includes(inc, seen)

    return INCLUDE_RE.sub(repl, text)


def forge_index(forge_text: str, issues_text: str = "") -> dict:
    """What YARA-Forge already ships, to skip direct-source duplicates:
    upper-cased rule names, and rule names its QA marks level 4 (broken)."""
    names = {m.group(2).upper() for m in RULE_HEAD.finditer(forge_text)}
    broken = set()
    current = None
    for line in issues_text.splitlines():
        m = re.match(r"^- rule: (\S+)", line)
        if m:
            current = m.group(1).upper()
        elif current and re.match(r"^\s+level: 4\b", line):
            broken.add(current)
    return {"names": names, "broken": broken}


def forge_covers(forge: dict, prefix: str, name: str) -> str | None:
    """The YARA-Forge rule (or QA verdict) that already stands for a direct
    source's rule. YARA-Forge names are <SOURCE>_<original>, re-cased."""
    key = (prefix + name).upper()
    if key in forge.get("broken", set()):
        return f"YARA-Forge QA level 4 ({prefix + name})"
    if key in forge.get("names", set()):
        return f"shipped by yara-forge as {prefix + name}"
    return None


# --------------------------------------------------------------------------
# yara-fetch (host)
# --------------------------------------------------------------------------


def fetch_forge(root: str, force: bool = False) -> str:
    cfg = YARA_SOURCES["yara-forge"]
    rel = gh_json(f"/repos/{cfg['repo']}/releases/latest")
    version = safe_name(rel["tag_name"])
    if not force and current_version(root, "yara-forge") == version:
        return version + " (unchanged)"
    assets = {a["name"]: a for a in rel.get("assets") or []}
    want = [f"yara-forge-rules-{FORGE_PACKAGE}.zip", "yara-forge-rule-issues.yml"]
    sdir = os.path.join(root, "upstream", "yara-forge")
    vdir = os.path.join(sdir, version)
    files = []
    for name in want:
        a = assets.get(name)
        if not a:
            raise ValueError(f"yara-forge {version}: no asset {name}")
        data = http_get(a["browser_download_url"])
        digest = asset_digest(a)
        if not digest or sha256_bytes(data) != digest:
            raise ValueError(f"yara-forge {version}: {name} does not match its release digest")
        if name.endswith(".zip"):
            with zipfile.ZipFile(io.BytesIO(data)) as zf:
                yars = [n for n in zf.namelist() if n.endswith(".yar") and ".." not in n]
                if not yars:
                    raise ValueError(f"yara-forge {version}: {name} holds no .yar")
                for n in yars:
                    write_file(
                        root,
                        os.path.join(vdir, "rules", safe_name(os.path.basename(n))),
                        zf.read(n),
                    )
        else:
            write_file(root, os.path.join(vdir, name), data)
        files.append(
            {
                "name": name,
                "sha256": digest,
                "bytes": len(data),
                "url": a["browser_download_url"],
                "verified": "release-digest",
            }
        )
    write_json(
        root,
        os.path.join(vdir, "manifest.json"),
        {
            "source": "yara-forge",
            "kind": "yara",
            "upstream": cfg["upstream"],
            "version": version,
            "upstream_release": version,
            "upstream_published_at": rel.get("published_at", ""),
            "package": FORGE_PACKAGE,
            "retrieved_at": now(),
            "files": files,
            "licence": cfg["licence"],
        },
    )
    switch_link(root, os.path.join(sdir, "current"), version)
    return version


def fetch_tree(root: str, source: str, force: bool = False) -> str:
    cfg = YARA_SOURCES[source]
    commit = gh_json(f"/repos/{cfg['repo']}/commits/{cfg['branch']}")
    sha = commit["sha"]
    if not re.fullmatch(r"[0-9a-f]{40}", sha):
        raise ValueError(f"{source}: unexpected commit id")
    version = sha[:12]
    if not force and current_version(root, source) == version:
        return version + " (unchanged)"
    url = f"https://codeload.github.com/{cfg['repo']}/tar.gz/{sha}"
    data = http_get(url, timeout=900)
    sdir = os.path.join(root, "upstream", source)
    vdir = os.path.join(sdir, version)
    rules = safe_extract_rules(root, data, vdir, cfg["subdir"])
    if not rules:
        raise ValueError(f"{source} {version}: no rule files under {cfg['subdir']}/")
    write_json(
        root,
        os.path.join(vdir, "manifest.json"),
        {
            "source": source,
            "kind": "yara",
            "upstream": cfg["upstream"],
            "version": version,
            "commit": sha,
            "upstream_release": f"{cfg['branch']}@{sha[:12]}",
            "upstream_published_at": ((commit.get("commit") or {}).get("committer") or {}).get(
                "date", ""
            ),
            "retrieved_at": now(),
            "urls": [url],
            "files": [
                {
                    "name": os.path.basename(url) + ".tar.gz",
                    "sha256": sha256_bytes(data),
                    "bytes": len(data),
                    "kept": False,
                    "verified": "commit-pinned",
                }
            ],
            "rule_files": len(rules),
            "licence": cfg["licence"],
        },
    )
    switch_link(root, os.path.join(sdir, "current"), version)
    return version


# --------------------------------------------------------------------------
# yara-build (scanner image, network none)
# --------------------------------------------------------------------------


def yara_version(yara_bin: str = "yara") -> str:
    try:
        return subprocess.run(
            [yara_bin, "--version"], capture_output=True, text=True, timeout=10
        ).stdout.strip()
    except OSError:
        return ""


ERR_LINE = re.compile(r"\((\d+)\)\s*:\s*(?:error|warning)?:?\s*(.*)")


def compile_errors(yarac: str, path: str) -> list[tuple[int, str]]:
    """(line, message) of each yarac error for one namespace file; [] when it compiles."""
    with_tmp = path + ".yarc.tmp"
    r = subprocess.run([yarac, "-w", path, with_tmp], capture_output=True, text=True, timeout=900)
    try:
        os.unlink(with_tmp)
    except OSError:
        pass
    if r.returncode == 0:
        return []
    out = []
    for line in (r.stderr or r.stdout).splitlines():
        m = ERR_LINE.search(line)
        if m:
            out.append((int(m.group(1)), m.group(2).strip()))
    return out or [(0, (r.stderr or r.stdout or f"yarac exit {r.returncode}").strip()[:300])]


def render_source(imports: list[str], rules: list[dict]) -> tuple[str, list[tuple[int, int, str]]]:
    """(text, [(first_line, last_line, rule_name)]) of one namespace file."""
    out = [f'import "{m}"' for m in sorted(set(imports))]
    spans = []
    line = len(out) + 1
    for r in rules:
        out.append("")
        line += 1
        first = line
        out.append(r["text"])
        line += r["text"].count("\n") + 1
        spans.append((first, line - 1, r["name"]))
    return "\n".join(out) + "\n", spans


def rule_at(spans, line: int) -> str | None:
    for first, last, name in spans:
        if first <= line <= last:
            return name
    return None


def build_yara(
    root: str,
    benign_list: str | None,
    local_index: str,
    yarac: str = "yarac",
    yara_bin: str = "yara",
    expect: list[str] | None = None,
    sample_roots: list[str] | None = None,
    threads: int = 4,
) -> dict:
    """Stage one release: collect, dedupe, annotate, compile (quarantining
    what does not), false-positive test (quarantining what fires), compile
    the final set, check the expectations and the custom rules' retirement.
    Writes DIR/yara/releases/<version>/ and returns its manifest. Never
    switches `current` (yara-activate does, on the host)."""
    started = now()
    stage = os.path.join(root, "yara", "staging")
    if os.path.exists(stage):
        shutil.rmtree(confined(root, stage))
    os.makedirs(confined(root, stage))
    quarantine, skipped, sources, meta_index = [], [], {}, {}
    seen_logic: dict[str, str] = {}
    forge = {"names": set(), "broken": set()}
    fdir = current_dir(root, "yara-forge")
    if fdir:
        texts = []
        for n in sorted(os.listdir(os.path.join(fdir, "rules"))):
            with confined_open(root, os.path.join(fdir, "rules", n)) as f:
                texts.append(f.read())
        issues = ""
        ipath = os.path.join(fdir, "yara-forge-rule-issues.yml")
        if os.path.exists(ipath):
            with confined_open(root, ipath) as f:
                issues = f.read()
        forge = forge_index("\n".join(texts), issues)

    def collect(source: str) -> tuple[list[str], list[tuple[str, dict]], dict]:
        """(imports, [(file, rule)], manifest) of one source."""
        if source == "apiary-local":
            if not os.path.isfile(local_index):
                return [], [], {}
            imports, rules = split_rules(flatten_includes(local_index))
            return (
                imports,
                [("index.yar", r) for r in rules],
                {"version": "image", "licence": LOCAL_LICENCE, "upstream": "scanner image /rules"},
            )
        if source == "apiary-custom":
            cdir = os.path.join(root, "custom")
            items, imports = [], []
            for n in sorted(os.listdir(cdir)) if os.path.isdir(cdir) else []:
                if n.endswith(".yar"):
                    with confined_open(root, os.path.join(cdir, n)) as f:
                        imp, rules = split_rules(f.read())
                    imports += imp
                    items += [(n, r) for r in rules]
            return (
                imports,
                items,
                {"version": "custom", "licence": LOCAL_LICENCE, "upstream": "apiary/custom"},
            )
        vdir = current_dir(root, source)
        if not vdir:
            return [], [], {}
        man = read_json(root, os.path.join(vdir, "manifest.json"))
        items, imports = [], []
        rdir = os.path.join(vdir, "rules")
        for n in sorted(os.listdir(rdir)):
            with confined_open(root, os.path.join(rdir, n)) as f:
                text = f.read()
            try:
                imp, rules = split_rules(text)
            except ValueError as e:
                quarantine.append(
                    {"source": source, "file": n, "rule": "", "reason": f"unparseable file: {e}"}
                )
                continue
            imports += imp
            items += [(n, r) for r in rules]
        return imports, items, man

    ns_files = {}
    for source in YARA_ORDER:
        imports, items, man = collect(source)
        if not items:
            continue
        cfg = YARA_SOURCES.get(source, {})
        licence = (man.get("licence") or {}).get("name", "")
        kept, names = [], set()
        for fname, r in items:
            reason = None
            if r["name"] in names:
                reason = f"duplicate rule name in {source}"
            elif cfg.get("forge_prefix") and fdir:
                reason = forge_covers(forge, cfg["forge_prefix"], r["name"])
            lh = logic_hash(r["text"])
            if not reason and lh in seen_logic and source not in ("apiary-local",):
                reason = f"same logic as {seen_logic[lh]}"
            if reason:
                skipped.append(
                    {"source": source, "file": fname, "rule": r["name"], "reason": reason}
                )
                continue
            seen_logic.setdefault(lh, f"{source}:{r['name']}")
            names.add(r["name"])
            extra = {
                "apiary_source": source
                if not source.startswith("apiary")
                else source.replace("apiary-", "apiary/"),
                "apiary_upstream": man.get("upstream", ""),
                "apiary_version": man.get("version", ""),
                "apiary_license": r["meta"].get("license") or licence,
                "author": r["meta"].get("author") or cfg.get("author", ""),
            }
            r = {**r, "text": with_meta(r["text"], extra), "file": fname}
            kept.append(r)
            meta_index[f"{source}:{r['name']}"] = {
                "rule": r["name"],
                "namespace": source,
                "source": extra["apiary_source"],
                "upstream": extra["apiary_upstream"],
                "version": extra["apiary_version"],
                "license": extra["apiary_license"],
                "license_url": r["meta"].get("license_url")
                or (man.get("licence") or {}).get("url", ""),
                "author": extra["author"],
                "description": r["meta"].get("description", "")[:300],
                "reference": r["meta"].get("reference", "")[:300]
                or r["meta"].get("source_url", "")[:300],
                "file": fname,
                "logic_hash": lh,
                **(
                    {"sample_sha256": r["meta"]["sample_sha256"]}
                    if r["meta"].get("sample_sha256")
                    else {}
                ),
            }
        sources[source] = {
            "version": man.get("version", ""),
            "upstream": man.get("upstream", ""),
            "licence": man.get("licence", {}),
            "upstream_release": man.get("upstream_release", ""),
            "collected": len(items),
            "kept": len(kept),
        }
        ns_files[source] = (sorted(set(imports)), kept)

    # Compile each namespace on its own, quarantining the rule each error
    # points at (or dropping an import that does not exist in this build).
    for source, (imports, kept) in ns_files.items():
        path = os.path.join(stage, f"{source}.yar")
        for _ in range(5000):
            text, spans = render_source(imports, kept)
            with confined_open(root, path, "w") as f:
                f.write(text)
            errors = compile_errors(yarac, confined(root, path))
            if not errors:
                break
            line, msg = errors[0]
            name = rule_at(spans, line)
            if name is None:
                bad_import = re.search(r'"([A-Za-z0-9_]+)"', msg)
                if line and line <= len(imports) and imports:
                    dropped = imports.pop(line - 1)
                    quarantine.append(
                        {
                            "source": source,
                            "rule": "",
                            "reason": f"import {dropped!r} unavailable: {msg}",
                        }
                    )
                    continue
                if bad_import and bad_import.group(1) in imports:
                    imports.remove(bad_import.group(1))
                    continue
                raise RuntimeError(f"{source}: compile error outside any rule: line {line}: {msg}")
            rule = next(r for r in kept if r["name"] == name)
            kept.remove(rule)
            meta_index.pop(f"{source}:{name}", None)
            quarantine.append(
                {
                    "source": source,
                    "file": rule.get("file", ""),
                    "rule": name,
                    "reason": f"does not compile: {msg}"[:400],
                    "text": rule["text"][:20000],
                }
            )
        else:
            raise RuntimeError(f"{source}: too many compile errors")
        ns_files[source] = (imports, kept)

    def compile_all(out: str, only=None) -> None:
        args = [yarac, "-w"]
        for source in ns_files:
            if only and source not in only:
                continue
            args.append(f"{source}:{confined(root, os.path.join(stage, source + '.yar'))}")
        args.append(confined(root, out))
        r = subprocess.run(args, capture_output=True, text=True, timeout=1800)
        if r.returncode != 0:
            raise RuntimeError(f"combined compile failed: {(r.stderr or r.stdout).strip()[:400]}")

    def rewrite(source: str) -> None:
        imports, kept = ns_files[source]
        text, _ = render_source(imports, kept)
        with confined_open(root, os.path.join(stage, f"{source}.yar"), "w") as f:
            f.write(text)

    compiled = os.path.join(stage, "rules.yarc")
    compile_all(compiled)

    # False-positive test: any upstream or custom rule that fires on a benign
    # file is quarantined. The image's own rules are classifiers ("is a PE")
    # and are reported, not removed.
    benign_checked, local_benign = 0, {}
    if benign_list:
        with open(benign_list, encoding="utf-8") as f:  # operator-provided list, outside --root
            benign = [line.strip() for line in f if line.strip() and os.path.isfile(line.strip())]
        benign_checked = len(benign)
        for _ in range(5):
            lst = os.path.join(stage, "benign.txt")
            with confined_open(root, lst, "w") as f:
                f.write("\n".join(benign) + "\n")
            r = subprocess.run(
                [
                    yara_bin,
                    "-C",
                    "-e",
                    "-w",
                    "-p",
                    str(threads),
                    "-a",
                    "60",
                    "--scan-list",
                    confined(root, compiled),
                    confined(root, lst),
                ],
                capture_output=True,
                text=True,
                timeout=7200,
            )
            hits: dict[str, str] = {}
            for line in r.stdout.splitlines():
                parts = line.split(" ", 1)
                if len(parts) == 2 and ":" in parts[0]:
                    hits.setdefault(parts[0], parts[1])
            fp = {k: v for k, v in hits.items() if not k.startswith("apiary-local:")}
            local_benign = {k: v for k, v in hits.items() if k.startswith("apiary-local:")}
            if not fp:
                break
            for key, path in fp.items():
                source, name = key.split(":", 1)
                imports, kept = ns_files[source]
                rule = next((x for x in kept if x["name"] == name), None)
                if rule is None:
                    continue
                kept.remove(rule)
                meta_index.pop(key, None)
                quarantine.append(
                    {
                        "source": source,
                        "file": rule.get("file", ""),
                        "rule": name,
                        "reason": f"false positive on benign file {path}",
                        "text": rule["text"][:20000],
                    }
                )
            for source in {k.split(":", 1)[0] for k in fp}:
                rewrite(source)
            # A private rule another rule needs may have gone: recompile, and
            # quarantine any dependant the same way as a compile error.
            for source in {k.split(":", 1)[0] for k in fp}:
                imports, kept = ns_files[source]
                for _ in range(1000):
                    text, spans = render_source(imports, kept)
                    with confined_open(root, os.path.join(stage, f"{source}.yar"), "w") as f:
                        f.write(text)
                    errors = compile_errors(
                        yarac, confined(root, os.path.join(stage, f"{source}.yar"))
                    )
                    if not errors:
                        break
                    name = rule_at(spans, errors[0][0])
                    rule = next((x for x in kept if x["name"] == name), None)
                    if rule is None:
                        raise RuntimeError(f"{source}: {errors[0][1]}")
                    kept.remove(rule)
                    meta_index.pop(f"{source}:{name}", None)
                    quarantine.append(
                        {
                            "source": source,
                            "rule": name,
                            "reason": f"depends on a quarantined rule: {errors[0][1]}"[:400],
                        }
                    )
            compile_all(compiled)
        else:
            raise RuntimeError("false-positive test did not converge")

    # Expectations (acceptance samples), and custom rules upstream now covers.
    def scan_one(path: str, compiled_path: str) -> list[str]:
        r = subprocess.run(
            [yara_bin, "-C", "-e", "-w", "-a", "60", confined(root, compiled_path), path],
            capture_output=True,
            text=True,
            timeout=600,
        )
        return sorted({line.split(" ", 1)[0] for line in r.stdout.splitlines() if line.strip()})

    expectations = []
    for item in expect or []:
        sha, _, path = item.partition(":")
        if os.path.isfile(path):
            matches = scan_one(path, compiled)
            upstream = [m for m in matches if not m.startswith(("apiary-local:", "apiary-custom:"))]
            expectations.append(
                {
                    "sha256": sha,
                    "matched": bool(upstream),
                    "upstream_matches": upstream[:50],
                    "all_matches": len(matches),
                }
            )
        else:
            expectations.append({"sha256": sha, "matched": False, "error": "sample not found"})

    retire = []
    custom = ns_files.get("apiary-custom", ([], []))[1]
    if custom:
        upstream_only = os.path.join(stage, "upstream-only.yarc")
        compile_all(upstream_only, only=[s for s in ns_files if not s.startswith("apiary-")])
        roots = sample_roots or []
        for r in custom:
            sha = r["meta"].get("sample_sha256", "")
            path = next(
                (
                    os.path.join(d, sha)
                    for d in roots
                    if sha and os.path.isfile(os.path.join(d, sha))
                ),
                None,
            )
            if not path:
                continue
            cover = scan_one(path, upstream_only)
            if cover:
                retire.append({"rule": r["name"], "sample_sha256": sha, "covered_by": cover[:20]})
                meta_index.get(f"apiary-custom:{r['name']}", {})["retire"] = True

    # Release directory: version = UTC time + the corpus hash.
    digest = hashlib.sha256()
    for source in ns_files:
        with confined_open(root, os.path.join(stage, f"{source}.yar"), "rb") as f:
            digest.update(source.encode() + b"\0" + f.read())
    version = dt.datetime.now(dt.UTC).strftime("%Y%m%dT%H%MZ") + "-" + digest.hexdigest()[:10]
    rdir = os.path.join(root, "yara", "releases", version)
    os.makedirs(confined(root, os.path.join(rdir, "rules")))
    for source in ns_files:
        shutil.copyfile(
            confined(root, os.path.join(stage, f"{source}.yar")),
            confined(root, os.path.join(rdir, "rules", f"{source}.yar")),
        )
    shutil.copyfile(confined(root, compiled), confined(root, os.path.join(rdir, "rules.yarc")))
    with confined_open(root, os.path.join(rdir, "quarantine.jsonl"), "w") as f:
        for q in quarantine:
            f.write(json.dumps(q, sort_keys=True) + "\n")
    with confined_open(root, os.path.join(rdir, "skipped.jsonl"), "w") as f:
        for q in skipped:
            f.write(json.dumps(q, sort_keys=True) + "\n")
    write_json(root, os.path.join(rdir, "rules-meta.json"), meta_index)
    counts = {s: len(k) for s, (_, k) in ns_files.items()}
    manifest = {
        "kind": "yara",
        "version": version,
        "built_at": now(),
        "started_at": started,
        "yara_version": yara_version(yara_bin),
        "namespaces": list(ns_files),
        "sources": sources,
        "active": counts,
        "active_total": sum(counts.values()),
        "quarantined": len([q for q in quarantine if q.get("rule")]),
        "skipped": len(skipped),
        "quarantined_by_source": {
            s: sum(1 for q in quarantine if q["source"] == s and q.get("rule")) for s in ns_files
        },
        "benign_checked": benign_checked,
        "local_benign_hits": len(local_benign),
        "expectations": expectations,
        "custom_retire": retire,
        "compiled_sha256": sha256_file(confined(root, compiled)),
    }
    write_json(root, os.path.join(rdir, "manifest.json"), manifest)
    shutil.rmtree(confined(root, stage))
    return manifest


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:  # a path already confined by the caller
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


BENIGN_DIRS = (
    "/usr/bin",
    "/usr/sbin",
    "/usr/lib64",
    "/opt/CAPEv2/analyzer/windows/bin",
    "/usr/lib64/nvidia/wine",
)
# Dual-use tools in the CAPE analyzer kit are exactly what attackers drop;
# a hack-tool rule that fires on them is a true positive, not a false one.
BENIGN_EXCLUDE = re.compile(r"(?i)^(psexec|pplinject|procdump|mimikatz)")


def benign_list(dirs=BENIGN_DIRS, per_dir: int = 1000, max_bytes: int = 32 << 20) -> list[str]:
    """The benign set (same definition as the #4245 rules benchmark): ELF and
    PE files over 4 KiB from the homeserver's own system trees, at most
    `per_dir` per directory in sorted order, so it is reproducible."""
    out = []
    for d in dirs:
        taken = 0
        for dirpath, dirnames, filenames in os.walk(d):
            dirnames.sort()
            for name in sorted(filenames):
                if taken >= per_dir:
                    break
                path = os.path.join(dirpath, name)
                if BENIGN_EXCLUDE.match(name):
                    continue
                try:
                    if os.path.islink(path) or not os.path.isfile(path):
                        continue
                    size = os.path.getsize(path)
                    if size <= 4096 or size > max_bytes:
                        continue
                    with open(path, "rb") as fh:  # system binaries, read for their magic only
                        head = fh.read(4)
                except OSError:
                    continue
                if head == b"\x7fELF" or head[:2] == b"MZ":
                    out.append(path)
                    taken += 1
            if taken >= per_dir:
                break
    return out


# --------------------------------------------------------------------------
# activation, rollback, coverage
# --------------------------------------------------------------------------


def activate(root: str, kind: str, release: str, keep: int = 5) -> dict:
    rdir = os.path.join(root, kind, "releases", safe_name(release))
    man = read_json(root, os.path.join(rdir, "manifest.json"))
    must = "rules.yarc" if kind == "yara" else "queries.json"
    if not os.path.isfile(confined(root, os.path.join(rdir, must))):
        raise RuntimeError(f"{kind} release {release} has no {must}")
    base = os.path.join(root, kind)
    cur = os.path.join(base, "current")
    if os.path.islink(cur) and os.readlink(cur) != f"releases/{release}":
        switch_link(root, os.path.join(base, "previous"), os.readlink(cur))
    switch_link(root, cur, f"releases/{release}")
    # Keep the newest `keep` releases plus whatever current/previous point at.
    pinned = {
        os.readlink(os.path.join(base, n)).split("/")[-1]
        for n in ("current", "previous")
        if os.path.islink(os.path.join(base, n))
    }
    rels = sorted(os.listdir(os.path.join(base, "releases")))
    for old in rels[:-keep]:
        if old not in pinned:
            shutil.rmtree(confined(root, os.path.join(base, "releases", old)))
    return man


def rollback(root: str, kind: str) -> str:
    base = os.path.join(root, kind)
    prev = os.path.join(base, "previous")
    if not os.path.islink(prev):
        raise RuntimeError(f"no previous {kind} release to roll back to")
    target = os.readlink(prev)
    cur = os.path.join(base, "current")
    old = os.readlink(cur) if os.path.islink(cur) else None
    switch_link(root, cur, target)
    if old:
        switch_link(root, prev, old)
    return target


def active_release(root: str, kind: str) -> tuple[str, dict]:
    cur = os.path.join(root, kind, "current")
    if not os.path.exists(cur):
        raise RuntimeError(f"no active {kind} release under {root}")
    rdir = confined(root, cur)
    return rdir, read_json(root, os.path.join(rdir, "manifest.json"))


def yara_coverage(root: str, sample: str, yara_bin: str = "yara") -> dict:
    """Which active rules match `sample`, split into upstream and custom, with
    each rule's provenance. Uses the namespace source files, so a worker whose
    yara build differs from the scanner's can still run it."""
    rdir, man = active_release(root, "yara")
    meta = read_json(root, os.path.join(rdir, "rules-meta.json"))
    args = [yara_bin, "-e", "-w", "-a", "60"]
    for ns in man["namespaces"]:
        args.append(f"{ns}:{confined(root, os.path.join(rdir, 'rules', ns + '.yar'))}")
    args.append(sample)
    r = subprocess.run(args, capture_output=True, text=True, timeout=900)
    if r.returncode not in (0, 1):
        raise RuntimeError(f"yara failed: {(r.stderr or '').strip()[:300]}")
    keys = sorted({line.split(" ", 1)[0] for line in r.stdout.splitlines() if line.strip()})
    upstream = [
        meta.get(k, {"rule": k})
        for k in keys
        if not k.startswith(("apiary-local:", "apiary-custom:"))
    ]
    custom = [meta.get(k, {"rule": k}) for k in keys if k.startswith("apiary-custom:")]
    return {
        "release": man["version"],
        "covered": bool(upstream),
        "upstream": upstream,
        "custom": custom,
        "local": [k for k in keys if k.startswith("apiary-local:")],
    }


def write_custom_yara(
    root: str,
    rule_text: str,
    provenance: dict,
    sample: str,
    benign: list[str],
    yara_bin: str = "yara",
) -> dict:
    """The gate for a generated rule (#4141/#4245 paths): no upstream rule may
    already match the sample; the rule must compile, match its sample, fire on
    no benign file and not repeat an active rule's logic. Only then is it
    written to DIR/custom/ with its provenance as meta. Returns the verdict."""
    import tempfile

    cov = yara_coverage(root, sample, yara_bin)
    if cov["covered"]:
        return {
            "created": False,
            "reason": "covered by upstream",
            "covered_by": cov["upstream"][:10],
            "release": cov["release"],
        }
    imports, rules = split_rules(rule_text)
    if len(rules) != 1:
        return {"created": False, "reason": f"expected one rule, got {len(rules)}"}
    rule = rules[0]
    lh = logic_hash(rule["text"])
    rdir, _ = active_release(root, "yara")
    meta = read_json(root, os.path.join(rdir, "rules-meta.json"))
    dup = next((k for k, v in meta.items() if v.get("logic_hash") == lh), None)
    if dup:
        return {"created": False, "reason": f"same logic as active rule {dup}"}
    name = re.sub(r"[^A-Za-z0-9_]", "_", rule["name"])
    sha = provenance.get("sample_sha256") or sha256_file(sample)
    text = with_meta(
        rule["text"],
        {
            "apiary_source": "apiary/custom",
            "sample_sha256": sha,
            "generated_by": provenance.get("generated_by", ""),
            "generated_at": provenance.get("generated_at") or now(),
            "prompt_version": provenance.get("prompt_version", ""),
            "apiary_license": LOCAL_LICENCE["name"],
            "author": provenance.get("author", "APIARY rule generation"),
            "coverage_release": cov["release"],
        },
    )
    body = "".join(f'import "{m}"\n' for m in sorted(set(imports))) + text + "\n"
    with tempfile.TemporaryDirectory() as td:
        rp = os.path.join(td, "rule.yar")
        with open(rp, "w", encoding="utf-8") as f:  # a fresh temp dir
            f.write(body)
        c = subprocess.run(
            [yara_bin, "-w", rp, sample], capture_output=True, text=True, timeout=120
        )
        if c.returncode not in (0, 1):
            return {
                "created": False,
                "reason": f"does not compile: {(c.stderr or '').strip()[:300]}",
            }
        if rule["name"] not in c.stdout:
            return {"created": False, "reason": "does not match its sample"}
        if benign:
            lst = os.path.join(td, "benign.txt")
            with open(lst, "w", encoding="utf-8") as f:
                f.write("\n".join(benign) + "\n")
            fp = subprocess.run(
                [yara_bin, "-w", "--scan-list", rp, lst],
                capture_output=True,
                text=True,
                timeout=1800,
            )
            hits = [line for line in fp.stdout.splitlines() if line.strip()]
            if hits:
                return {
                    "created": False,
                    "reason": f"{len(hits)} false positive(s) in the benign set",
                    "example": hits[0][:200],
                }
    out = os.path.join(root, "custom", f"{safe_name(name)}.yar")
    os.makedirs(confined(root, os.path.dirname(out)), exist_ok=True)
    with confined_open(root, out, "w") as f:
        f.write(body)
    return {
        "created": True,
        "path": out,
        "rule": rule["name"],
        "sample_sha256": sha,
        "release": cov["release"],
        "benign_checked": len(benign),
    }


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = p.add_subparsers(dest="cmd", required=True)
    yf = sub.add_parser("yara-fetch")
    yf.add_argument("--root", required=True)
    yf.add_argument("--sources", default=",".join(YARA_SOURCES))
    yf.add_argument("--force", action="store_true")
    yb = sub.add_parser("yara-build")
    yb.add_argument("--root", required=True)
    yb.add_argument("--benign-list", default=None)
    yb.add_argument("--local-index", default="/rules/index.yar")
    yb.add_argument(
        "--expect",
        action="append",
        default=[],
        help="sha256:path of a sample upstream rules must match",
    )
    yb.add_argument(
        "--sample-root",
        action="append",
        default=[],
        help="directory of hash-named samples (custom-rule retirement)",
    )
    yb.add_argument("--threads", type=int, default=4)
    ya = sub.add_parser("yara-activate")
    ya.add_argument("--root", required=True)
    ya.add_argument("--release", required=True)
    yr = sub.add_parser("yara-rollback")
    yr.add_argument("--root", required=True)
    yc = sub.add_parser("yara-coverage")
    yc.add_argument("--root", required=True)
    yc.add_argument("--sample", required=True)
    yc.add_argument("--yara", default="yara")
    bl = sub.add_parser("benign-list", help="print the benign set, one path per line")
    bl.add_argument("--dirs", default=":".join(BENIGN_DIRS))
    ys = sub.add_parser(
        "yara-status", help="write DIR/status/yara-active.json from the active release"
    )
    ys.add_argument("--root", required=True)
    import sigma_feeds  # noqa: E402 -- the Sigma half lives next to this file

    sigma_feeds.add_commands(sub)
    a = p.parse_args(argv)
    try:
        if a.cmd == "yara-fetch":
            done, failed = {}, False
            for source in [s.strip() for s in a.sources.split(",") if s.strip()]:
                cfg = YARA_SOURCES[source]
                try:
                    version = (
                        fetch_forge(a.root, a.force)
                        if source == "yara-forge"
                        else fetch_tree(a.root, source, a.force)
                    )
                except (
                    urllib.error.URLError,
                    ValueError,
                    RuntimeError,
                    OSError,
                    zipfile.BadZipFile,
                    tarfile.TarError,
                    KeyError,
                ) as e:
                    write_status(
                        a.root,
                        source,
                        "failed",
                        error=str(e),
                        stale_after_hours=cfg["stale_after_hours"],
                        schedule=cfg["schedule"],
                        extra={
                            "kind": "yara-source",
                            "upstream": cfg["upstream"],
                            "licence": cfg["licence"],
                        },
                    )
                    print(f"upstream-rule-feeds: {source} failed: {e}", file=sys.stderr)
                    done[source], failed = "failed", True
                    continue
                unchanged = version.endswith(" (unchanged)")
                v = version.replace(" (unchanged)", "")
                man = read_json(
                    a.root, os.path.join(a.root, "upstream", source, v, "manifest.json")
                )
                write_status(
                    a.root,
                    source,
                    "unchanged" if unchanged else "ok",
                    v,
                    stale_after_hours=cfg["stale_after_hours"],
                    schedule=cfg["schedule"],
                    extra={
                        "kind": "yara-source",
                        "upstream": cfg["upstream"],
                        "licence": cfg["licence"],
                        "upstream_release": man.get("upstream_release", ""),
                        "upstream_published_at": man.get("upstream_published_at", ""),
                        "retrieved_at": man.get("retrieved_at", ""),
                    },
                )
                done[source] = version
            print(json.dumps({"fetched": done}))
            return 2 if failed else 0
        if a.cmd == "yara-build":
            man = build_yara(
                a.root,
                a.benign_list,
                a.local_index,
                expect=a.expect,
                sample_roots=a.sample_root,
                threads=a.threads,
            )
            print(
                json.dumps(
                    {
                        k: man[k]
                        for k in (
                            "version",
                            "active",
                            "active_total",
                            "quarantined",
                            "skipped",
                            "benign_checked",
                            "expectations",
                            "custom_retire",
                        )
                    }
                )
            )
            return 0
        if a.cmd == "yara-activate":
            man = activate(a.root, "yara", a.release)
            print(json.dumps(yara_status(a.root)))
            return 0
        if a.cmd == "yara-rollback":
            print(json.dumps({"current": rollback(a.root, "yara"), **yara_status(a.root)}))
            return 0
        if a.cmd == "yara-coverage":
            print(json.dumps(yara_coverage(a.root, a.sample, a.yara)))
            return 0
        if a.cmd == "benign-list":
            print("\n".join(benign_list(tuple(d for d in a.dirs.split(":") if d))))
            return 0
        if a.cmd == "yara-status":
            print(json.dumps(yara_status(a.root)))
            return 0
        return sigma_feeds.run(a)
    except (
        urllib.error.URLError,
        ValueError,
        RuntimeError,
        OSError,
        zipfile.BadZipFile,
        tarfile.TarError,
        KeyError,
    ) as e:
        print(f"upstream-rule-feeds: {a.cmd} failed: {e}", file=sys.stderr)
        if a.cmd in ("yara-build", "yara-activate") and hasattr(a, "root"):
            write_status(
                a.root,
                "yara-active",
                "failed",
                error=f"{a.cmd}: {e}",
                stale_after_hours=36,
                schedule="daily build",
                extra={"kind": "yara-active"},
            )
        return 2


def yara_status(root: str) -> dict:
    """The active release as a freshness row (source `yara-active`)."""
    _, man = active_release(root, "yara")
    return write_status(
        root,
        "yara-active",
        "ok",
        man["version"],
        stale_after_hours=36,
        schedule="daily build",
        extra={
            "kind": "yara-active",
            "upstream": "YARA active set (scanner)",
            "upstream_release": man["version"],
            "retrieved_at": man["built_at"],
            "counts": {
                "active": man["active_total"],
                "quarantined": man["quarantined"],
                "skipped": man["skipped"],
                "benign_checked": man["benign_checked"],
                **{f"active_{k}": v for k, v in man["active"].items()},
            },
            "yara_version": man.get("yara_version", ""),
            "licence": {"name": "per rule (meta apiary_license)", "url": ""},
        },
    )


if __name__ == "__main__":
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    sys.exit(main())
