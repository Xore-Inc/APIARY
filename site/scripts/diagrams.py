#!/usr/bin/env python3
"""Draw the diagrams in docs/assets/diagrams, or check that they are current.

One source per diagram: <name>.json, an archify architecture description. Each
component has its place twice: `pos`/`size` for the wide picture and
`narrow`/`narrow_size` for the one on a phone. A component without `narrow` is
left out there, with its connections. Connections and boundaries can have a
shorter `narrow_label`. The script writes <name>.svg and <name>-narrow.svg. Each picture carries both colour schemes and a checksum of
its source.

    scripts/diagrams.py --archify ~/path/to/archify [name ...]   draw
    scripts/diagrams.py --check                                  compare checksums (CI)

archify (https://github.com/tt-a1i/archify) isn't installed in CI, so CI only
checks that nobody changed a source, or this file, without drawing again.
"""

from __future__ import annotations

import argparse
import hashlib
import html
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

FOLDER = Path(__file__).resolve().parents[2] / "docs" / "assets" / "diagrams"

LIGHT = {
    "bg": "#f6f7f9", "text": "#111827", "muted": "#4b5563", "arrow": "#5b6677",
    "main": "#047857", "alert": "#be123c", "data": "#6d28d9", "region": "#92400e",
    "f-external": "#e5e9ef", "s-external": "#5b6677", "f-cloud": "#fdf0cd", "s-cloud": "#b45309",
    "f-backend": "#d5f3e6", "s-backend": "#047857", "f-frontend": "#d3f1f7", "s-frontend": "#0e7490",
    "f-database": "#e8e2fc", "s-database": "#6d28d9", "f-security": "#fde1e6", "s-security": "#be123c",
    "f-messagebus": "#fde5d3", "s-messagebus": "#c2410c",
}  # fmt: skip
DARK = {
    "bg": "#12161f", "text": "#f3f4f6", "muted": "#b6bfcc", "arrow": "#98a4b5",
    "main": "#34d399", "alert": "#fb7185", "data": "#b7a4fb", "region": "#fbbf24",
    "f-external": "#232a36", "s-external": "#98a4b5", "f-cloud": "#3a2c12", "s-cloud": "#fbbf24",
    "f-backend": "#0f3a2d", "s-backend": "#34d399", "f-frontend": "#0d3540", "s-frontend": "#22d3ee",
    "f-database": "#2c2352", "s-database": "#b7a4fb", "f-security": "#43182a", "s-security": "#fb7185",
    "f-messagebus": "#43260f", "s-messagebus": "#fb923c",
}  # fmt: skip
KINDS = ("external", "cloud", "backend", "frontend", "database", "security", "messagebus")


def style() -> str:
    def rules(palette: dict[str, str]) -> str:
        css = [
            f".bg,.c-mask{{fill:{palette['bg']}}}",
            f".t-primary{{fill:{palette['text']}}}",
            f".t-muted{{fill:{palette['muted']}}}",
            f".c-region{{stroke:{palette['region']}}}",
            f".t-cloud{{fill:{palette['region']}}}",
        ]
        for name, colour in (
            ("default", "arrow"),
            ("emphasis", "main"),
            ("security", "alert"),
            ("dashed", "data"),
        ):
            value = palette[colour]
            css.append(
                f".a-{name}{{stroke:{value}}}.m-{name}{{fill:{value}}}.t-edge-{name}{{fill:{value}}}"
            )
        for kind in KINDS:
            css.append(f".c-{kind}{{fill:{palette['f-' + kind]};stroke:{palette['s-' + kind]}}}")
        return "".join(css)

    return (
        "text{font-family:system-ui,-apple-system,'Segoe UI',Roboto,'Noto Sans',Arial,sans-serif}"
        ".c-region{fill:none;stroke-dasharray:8 4}"
        ".a-default,.a-emphasis,.a-security,.a-dashed{fill:none}"
        ".a-security{stroke-dasharray:5 4}.a-dashed{stroke-dasharray:4 4}"
        + rules(LIGHT)
        + "@media(prefers-color-scheme:dark){"
        + rules(DARK)
        + "}"
    )


def checksum(source: Path) -> str:
    digest = hashlib.sha256(source.read_bytes())
    digest.update(Path(__file__).read_bytes())
    return digest.hexdigest()[:16]


def variant(data: dict, narrow: bool) -> dict:
    data["meta"]["legend"] = {"mode": "hidden"}
    data["meta"]["output"] = "diagram.html"
    if narrow:
        data["components"] = [part for part in data["components"] if "narrow" in part]
        kept = {part["id"] for part in data["components"]}
        data["connections"] = [c for c in data["connections"] if {c["from"], c["to"]} <= kept]
        for region in data["boundaries"]:
            region["wraps"] = [name for name in region["wraps"] if name in kept]
            region["pad"] = 8
        data["boundaries"] = [region for region in data["boundaries"] if region["wraps"]]
    for part in data["components"]:
        place, size = part.pop("narrow", None), part.pop("narrow_size", None)
        if narrow:
            part["pos"], part["size"] = place, size or part["size"]
    for item in data["connections"] + data["boundaries"]:
        label = item.pop("narrow_label", None)
        if narrow and label is not None:
            item["label"] = label
    return data


def draw(archify: Path, data: dict) -> str:
    with tempfile.TemporaryDirectory() as tmp:
        source, page = Path(tmp, "d.json"), Path(tmp, "diagram.html")
        source.write_text(json.dumps(data), encoding="utf-8")
        run = subprocess.run(
            ["node", str(archify / "bin/archify.mjs"), "render", "architecture"]
            + [str(source), str(page), "--quality", "showcase"],
            cwd=tmp,
            capture_output=True,
            text=True,
            check=False,
        )
        if run.returncode:
            sys.exit(run.stdout + run.stderr)
        text = page.read_text(encoding="utf-8")
    start = text.index("<svg viewBox")
    return text[start : text.index("</svg>", start)]


def slim(svg: str, title: str, description: str, stamp: str) -> str:
    """Keep archify's geometry; drop its viewer attributes, fonts and small type."""
    width, height = (float(n) for n in re.search(r'viewBox="0 0 (\S+) (\S+)"', svg).groups())
    body = svg[svg.index("<defs>") :]
    body = re.sub(r"<!--.*?-->", "", body, flags=re.S)
    body = re.sub(r'<pattern id="grid".*?</pattern>', "", body, flags=re.S)
    body = re.sub(r'<rect [^>]*fill="url\(#grid\)"\s*/>', "", body)
    body = re.sub(r"<g [^>]*data-semantic-sigil.*?</g>", "", body, flags=re.S)
    body = re.sub(r"<path [^>]*crossover-underlay[^>]*/>", "", body)
    body = re.sub(r"<rect [^>]*structural-frame-label-mask[^>]*/>", "", body)
    body = re.sub(r"<title>.*?</title>", "", body, flags=re.S)
    body = re.sub(r' (?:data-[\w-]+|aria-[\w-]+|role|tabindex|style)="[^"]*"', "", body)
    body = re.sub(r' id="node-[^"]*"', "", body)
    # Larger type than archify draws: a proportional face needs less room.
    sizes = {"7": "10", "8": "11", "9": "12", "10": "13", "11": "15", "12": "16"}
    body = re.sub(r'font-size="(\d+)"', lambda m: f'font-size="{sizes.get(m[1], m[1])}"', body)
    # The masks behind edge labels grow with the type.
    body = re.sub(
        r'<rect x="([\d.]+)" y="([\d.]+)" width="([\d.]+)" height="14" rx="3" class="c-mask"/>',
        lambda m: (
            f'<rect x="{float(m[1]) - 1:g}" y="{float(m[2]) - 2:g}" '
            f'width="{float(m[3]) + 2:g}" height="18" rx="3" class="c-mask"/>'
        ),
        body,
    )
    body = re.sub(r">\s+<", "><", body).strip()
    # Cut the empty margin that archify leaves on the right and at the bottom.
    rects = [
        [float(n) for n in found]
        for found in re.findall(
            r'<rect x="([\d.]+)" y="([\d.]+)" width="([\d.]+)" height="([\d.]+)"', body
        )
    ]
    points = [
        [float(n) for n in pair.split()]
        for path in re.findall(r' d="([^"]+)"', body)
        for pair in re.findall(r"[\d.]+ [\d.]+", path)
    ]
    width = min(width, max([x + w for x, _, w, _ in rects] + [x for x, _ in points]) + 12)
    height = min(height, max([y + h for _, y, _, h in rects] + [y for _, y in points]) + 12)
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width:g} {height:g}" '
        f'width="{width:g}" height="{height:g}" role="img" aria-labelledby="t d">'
        f"<!-- source {stamp} -->"
        f'<title id="t">{html.escape(title)}</title><desc id="d">{html.escape(description)}</desc>'
        f'<style>{style()}</style><rect class="bg" width="100%" height="100%" rx="8"/>'
        f"{body}</svg>\n"
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    parser.add_argument("names", nargs="*")
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--archify", type=Path, default=Path.home() / ".agents/skills/archify")
    args = parser.parse_args()
    stale = []
    for source in sorted(FOLDER.glob("*.json")):
        if args.names and source.stem not in args.names:
            continue
        stamp = checksum(source)
        for suffix, narrow in (("", False), ("-narrow", True)):
            target = source.with_name(f"{source.stem}{suffix}.svg")
            if args.check:
                if not target.exists() or f"<!-- source {stamp} -->" not in target.read_text():
                    stale.append(target.name)
                continue
            data = json.loads(source.read_text(encoding="utf-8"))
            description = data["meta"].pop("description")
            svg = draw(args.archify, variant(data, narrow))
            target.write_text(slim(svg, data["meta"]["title"], description, stamp))
            print(target.name)
    if stale:
        print("Draw these again with site/scripts/diagrams.py: " + ", ".join(stale))
    return bool(stale)


if __name__ == "__main__":
    sys.exit(main())
