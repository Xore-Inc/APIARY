#!/usr/bin/env python3
"""List pages that may be out of date.

A page links to the files it describes. If one of them changed after the page
did, somebody should read the page again. Needs the full git history.
"""

from __future__ import annotations

import re
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DOCS = ROOT / "docs"
SECTIONS = ("start", "use", "operate", "understand", "reference", "contribute")


def changed(path: Path) -> tuple[int, str]:
    out = subprocess.run(
        ["git", "log", "-1", "--format=%ct %cs", "--", str(path.relative_to(ROOT))],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=True,
    ).stdout.split()
    return (int(out[0]), out[1]) if out else (0, "")


def main() -> None:
    rows = []
    pages = [page for name in SECTIONS for page in sorted((DOCS / name).rglob("*.md"))]
    for page in pages:
        text = page.read_text(encoding="utf-8")
        if "generated: true" in text.split("\n---", 1)[0]:
            continue
        written, _ = changed(page)
        newer = []
        for link in sorted(set(re.findall(r"\]\((\.\.?/[^)#\s]+)", text))):
            target = (page.parent / link).resolve()
            if not target.is_relative_to(ROOT) or not target.exists() or target.suffix == ".md":
                continue
            stamp, day = changed(target)
            if stamp > written:
                newer.append(f"`{target.relative_to(ROOT)}` ({day})")
        if newer:
            rows.append(f"- [ ] `{page.relative_to(ROOT)}`: {', '.join(newer)}")
    print(f"### Pages to read again: {len(rows)} of {len(pages)}\n")
    print("Each page links to a file that changed after the page did.\n")
    print("\n".join(rows) or "None.")


if __name__ == "__main__":
    main()
