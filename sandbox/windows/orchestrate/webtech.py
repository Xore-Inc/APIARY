"""Technologies a captured web page uses, from a Wappalyzer-format fingerprint set (#4338 addendum 2).

The fingerprints are data, not code: HTTP Archive's maintained Wappalyzer
technology definitions (github.com/HTTPArchive/wappalyzer, GPL-3.0), fetched
commit-pinned onto the sandbox host by sandbox/install-webtech.sh together
with their LICENSE. They are never copied into this repository; this matcher
is our own and only reads them.

Matched against what the run captured (never by fetching anything):
response headers, cookies, the page's HTML and meta tags, script URLs, the
page URL, and the rendered DOM's script/link lists. `implies` is followed,
`excludes` and `requires` are honoured. JavaScript-variable (`js`) and CSS
selector (`dom`) fingerprints need a live page and are not evaluated.

ReDoS: the definitions' regexes run on bounded inputs (HTML cut to 512 KiB,
each script URL to 2 KiB) and the caller runs this in a subprocess with a
time limit.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

HTML_LIMIT = 512 * 1024
VALUE_LIMIT = 2048
MAX_PATTERNS_PER_FIELD = 64


def parse_pattern(raw: str):
    """'regex\\;version:\\1\\;confidence:50' -> (compiled or None, version template, confidence)."""
    parts = str(raw).split("\\;")
    regex, version, confidence = parts[0], "", 100
    for part in parts[1:]:
        key, _, value = part.partition(":")
        if key == "version":
            version = value
        elif key == "confidence":
            try:
                confidence = max(0, min(100, int(value)))
            except ValueError:
                pass
    try:
        compiled = re.compile(regex, re.I) if regex else None
    except (re.error, RecursionError, OverflowError):
        return None
    return compiled, version, confidence


def _list(value) -> list:
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


class Fingerprints:
    def __init__(self, root: Path):
        self.root = Path(root)
        self.techs: dict[str, dict] = {}
        self.categories: dict[str, str] = {}
        self.meta: dict = {}
        tdir = self.root / "technologies"
        for path in sorted(tdir.glob("*.json")) if tdir.is_dir() else []:
            if path.is_symlink():
                continue
            try:
                data = json.loads(path.read_text(encoding="utf-8")[:20_000_000])
            except (OSError, ValueError):
                continue
            if isinstance(data, dict):
                for name, tech in data.items():
                    if isinstance(tech, dict):
                        self.techs[str(name)] = tech
        try:
            cats = json.loads((self.root / "categories.json").read_text(encoding="utf-8"))
            self.categories = {
                str(k): str(v.get("name", k)) for k, v in cats.items() if isinstance(v, dict)
            }
        except (OSError, ValueError, AttributeError):
            pass
        try:
            self.meta = json.loads((self.root / "source.json").read_text(encoding="utf-8"))
        except (OSError, ValueError):
            self.meta = {}
        self._compiled: dict = {}

    def __len__(self) -> int:
        return len(self.techs)

    def _patterns(self, name: str, field: str):
        key = (name, field)
        if key not in self._compiled:
            raw = self.techs[name].get(field)
            out: object
            if isinstance(raw, dict):
                out = {
                    str(k).lower(): [
                        p
                        for p in (parse_pattern(v) for v in _list(val)[:MAX_PATTERNS_PER_FIELD])
                        if p
                    ]
                    for k, val in raw.items()
                }
            else:
                out = [
                    p for p in (parse_pattern(v) for v in _list(raw)[:MAX_PATTERNS_PER_FIELD]) if p
                ]
            self._compiled[key] = out
        return self._compiled[key]

    def detect(self, page: dict) -> list[dict]:
        """page: {url, headers: [[k, v]], cookies: {name: value}, html, meta: {name: content},
        script_src: [urls]}. Returns [{name, confidence, version, categories, evidence}]."""
        url = str(page.get("url", ""))[:VALUE_LIMIT]
        html = str(page.get("html", ""))[:HTML_LIMIT]
        headers: dict[str, str] = {}
        for k, v in page.get("headers") or []:
            headers.setdefault(str(k).lower(), "")
            headers[str(k).lower()] = (
                (headers[str(k).lower()] + "\n" + str(v))[:VALUE_LIMIT]
                if headers[str(k).lower()]
                else str(v)[:VALUE_LIMIT]
            )
        cookies = {
            str(k).lower(): str(v)[:VALUE_LIMIT] for k, v in (page.get("cookies") or {}).items()
        }
        meta = {str(k).lower(): str(v)[:VALUE_LIMIT] for k, v in (page.get("meta") or {}).items()}
        scripts = [str(s)[:VALUE_LIMIT] for s in (page.get("script_src") or [])[:500]]
        found: dict[str, dict] = {}

        def hit(name, pattern, value, evidence):
            regex, version_tpl, confidence = pattern
            m = regex.search(value) if regex else (True if value is not None else None)
            if not m:
                return
            version = ""
            if version_tpl and m is not True:
                version = version_tpl
                for i, group in enumerate(m.groups(), start=1):
                    version = version.replace(f"\\{i}", group or "")
                version = re.sub(r"\\\d", "", version)
                if "?" in version and ":" in version:  # ternary form \1?a:b
                    cond, _, rest = version.partition("?")
                    yes, _, no = rest.partition(":")
                    version = yes if cond else no
            entry = found.setdefault(
                name, {"name": name, "confidence": 0, "version": "", "evidence": []}
            )
            entry["confidence"] = min(100, entry["confidence"] + confidence)
            if version and not entry["version"]:
                entry["version"] = version[:64]
            if len(entry["evidence"]) < 4:
                entry["evidence"].append(evidence[:200])

        for name in self.techs:
            tech = self.techs[name]
            try:
                if "url" in tech:
                    for p in self._patterns(name, "url"):
                        hit(name, p, url, "url")
                if "headers" in tech and headers:
                    for key, pats in self._patterns(name, "headers").items():
                        if key in headers:
                            for p in pats:
                                hit(name, p, headers[key], f"header {key}")
                if "cookies" in tech and cookies:
                    for key, pats in self._patterns(name, "cookies").items():
                        if key in cookies:
                            for p in pats:
                                hit(name, p, cookies[key], f"cookie {key}")
                if "meta" in tech and meta:
                    for key, pats in self._patterns(name, "meta").items():
                        if key in meta:
                            for p in pats:
                                hit(name, p, meta[key], f"meta {key}")
                if "scriptSrc" in tech and scripts:
                    for p in self._patterns(name, "scriptSrc"):
                        for src in scripts:
                            if p[0] is not None and p[0].search(src):
                                hit(name, p, src, f"script {src}")
                                break
                if "html" in tech and html:
                    for p in self._patterns(name, "html"):
                        hit(name, p, html, "html")
            except (re.error, RecursionError):
                continue
        # implies / excludes / requires
        changed = True
        rounds = 0
        while changed and rounds < 8:
            changed = False
            rounds += 1
            for name in list(found):
                for implied in _list(self.techs.get(name, {}).get("implies")):
                    target, _, conf = str(implied).partition("\\;confidence:")
                    if target in self.techs and target not in found:
                        found[target] = {
                            "name": target,
                            "confidence": int(conf) if conf.isdigit() else 100,
                            "version": "",
                            "evidence": [f"implied by {name}"],
                        }
                        changed = True
        for name in list(found):
            for excluded in _list(self.techs.get(name, {}).get("excludes")):
                found.pop(str(excluded), None)
        for name in list(found):
            needs = _list(self.techs.get(name, {}).get("requires"))
            if needs and not any(str(n) in found for n in needs):
                found.pop(name, None)
        out = []
        for name, entry in found.items():
            cats = [
                self.categories.get(str(c), str(c))
                for c in _list(self.techs.get(name, {}).get("cats"))
            ]
            out.append(
                {
                    **entry,
                    "categories": cats[:4],
                    "website": str(self.techs.get(name, {}).get("website", ""))[:200],
                }
            )
        out.sort(key=lambda e: (-e["confidence"], e["name"]))
        return out[:80]


HTML_META = re.compile(r"<meta\s[^>]{0,2048}>", re.I)
ATTR = re.compile(r"""([a-zA-Z:-]+)\s*=\s*(?:"([^"]{0,2048})"|'([^']{0,2048})'|([^\s>]{1,2048}))""")
SCRIPT_SRC = re.compile(r"""<script\b[^>]{0,2048}?\bsrc\s*=\s*["']?([^"'\s>]{1,2048})""", re.I)


def meta_tags(html: str) -> dict:
    out = {}
    for tag in HTML_META.findall(html[:HTML_LIMIT]):
        attrs = {
            m.group(1).lower(): m.group(2) or m.group(3) or m.group(4) or ""
            for m in ATTR.finditer(tag)
        }
        key = attrs.get("name") or attrs.get("property") or attrs.get("http-equiv")
        if key and "content" in attrs:
            out[key.lower()] = attrs["content"]
    return out


def script_sources(html: str) -> list[str]:
    return SCRIPT_SRC.findall(html[:HTML_LIMIT])[:500]
