#!/usr/bin/env python3
"""Hints on plain wording for the pages of the site. Never fails a build.

Long sentences, stiff words, and pages that are longer than their type allows.
The rules are in docs/contribute/writing-docs.md.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

DOCS = Path(__file__).resolve().parents[2] / "docs"
SECTIONS = ("start", "use", "operate", "understand", "contribute")
MAX_SENTENCE = 25
MAX_WORDS = 1200
STIFF = {
    "utilize": "use",
    "leverage": "use",
    "in order to": "to",
    "facilitate": "help",
    "prior to": "before",
    "subsequently": "then",
    "ensure that": "make sure",
    "commence": "start",
    "terminate": "end",
    "functionality": "function",
    "aforementioned": "this",
    "via": "through, over",
    "e.g.": "for example",
    "i.e.": "that is",
    "simply": "(leave it out)",
    "please note": "(leave it out)",
}


def prose(text: str) -> str:
    text = re.sub(r"\A---\n.*?\n---\n", "", text, flags=re.S)
    text = re.sub(r"```.*?```", "", text, flags=re.S)
    lines = [line for line in text.splitlines() if not re.match(r"\s*(\||#|!\[)", line)]
    text = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", "\n".join(lines))
    return re.sub(r"`[^`]*`", "code", text)


def main() -> int:
    hints = []
    for section in SECTIONS:
        for page in sorted((DOCS / section).rglob("*.md")):
            name = page.relative_to(DOCS)
            text = prose(page.read_text(encoding="utf-8"))
            for sentence in re.split(r"(?<=[.!?:])\s+|\n\s*(?:[-*]|\d+\.)\s+|\n\n", text):
                words = re.findall(r"[\w'’-]+", sentence)
                if len(words) > MAX_SENTENCE:
                    hints.append(f"{name}: {len(words)} words: {' '.join(words[:8])} ...")
            for word, better in STIFF.items():
                if re.search(rf"(?<!\w){re.escape(word)}(?!\w)", text, re.I):
                    hints.append(f'{name}: "{word}": better {better}')
            if section == "understand" and len(text.split()) > MAX_WORDS:
                hints.append(f"{name}: {len(text.split())} words, the limit is {MAX_WORDS}")
    print(f"### Wording: {len(hints)} hints\n")
    for hint in hints:
        print(f"- {hint}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
