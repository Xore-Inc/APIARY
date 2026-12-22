#!/usr/bin/env python3
"""Compare the static tools' evidence with a committed baseline (#4740).

An analyzer upgrade can lose evidence while the service stays healthy (#2072:
an architecture field vanished). This runs inside the statictools image,
without a network, on the generated files in fixtures.py, and fails when

- evidence is lost or changed, before or after server.py's summary,
- a result changes its kind (evidence, empty, unsupported, absent, failed),
- the summary disagrees with the engine output it was made from, or
- an engine became much slower.

    docker run --rm --network none --read-only --tmpfs /tmp -e HOME=/tmp \\
      -v "$PWD/analysis/ghidra/statictools/regression:/regression:ro,z" \\
      --entrypoint python3 IMAGE /regression/evidence_check.py

After an intended change (new rules, a new engine version) review the report,
then replace the baseline by running it with `--new-baseline "REASON"`, which
prints the new baseline.json.
"""

import argparse
import hashlib
import importlib.metadata
import json
import statistics
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
BASELINE = HERE / "baseline.json"
WARM_RUNS = 3
# Shared CI machines are noisy: only a slowdown that is large both ways counts.
SLOWER_FACTOR = 3.0
SLOWER_SECONDS = 2.0
MAX_REPORTED = 60
STRING_KINDS = ("static_strings", "stack_strings", "tight_strings", "decoded_strings")


# --- typed evidence -------------------------------------------------------


def capa_evidence(doc: dict) -> dict:
    """What capa found, before the summary: per rule its mapping and where it
    matched. Left out as volatile: timestamps, paths, versions, hashes."""
    rules = {}
    for name, entry in (doc.get("rules") or {}).items():
        meta = entry.get("meta") or {}
        rules[name] = {
            "namespace": meta.get("namespace"),
            "helper": bool(meta.get("lib") or meta.get("is_subscope_rule")),
            "attack": sorted(a.get("id") or "" for a in meta.get("attack") or []),
            "mbc": sorted(m.get("id") or "" for m in meta.get("mbc") or []),
            "matched_at": sorted(json.dumps(m[0], sort_keys=True) for m in entry["matches"]),
        }
    analysis = (doc.get("meta") or {}).get("analysis") or {}
    return {"rules": rules, **{k: analysis.get(k) for k in ("arch", "os", "format")}}


def floss_evidence(doc: dict) -> dict:
    strings = doc.get("strings") or {}
    return {kind: sorted(e["string"] for e in strings.get(kind) or []) for kind in STRING_KINDS}


def capa_mismatches(raw: dict, summary: dict) -> list[str]:
    """Where server.py's capa summary does not say what capa found."""
    out = []
    rules = {n: r for n, r in raw["rules"].items() if not r["helper"]}
    if not summary["capabilities_truncated"]:
        shown = {c["name"]: c["matches"] for c in summary["capabilities"]}
        for name, rule in rules.items():
            if shown.get(name) != len(rule["matched_at"]):
                out.append(f"capability {name!r}: {len(rule['matched_at'])} -> {shown.get(name)}")
    for kind in ("attack", "mbc"):
        found = {i for r in rules.values() for i in r[kind]}
        if lost := found - {x.get("id") for x in summary[kind]}:
            out.append(f"{kind} mapping lost: {sorted(lost)}")
    return out


def floss_mismatches(raw: dict, summary: dict) -> list[str]:
    out = []
    for kind in STRING_KINDS:
        found, shown, total = len(raw[kind]), len(summary[kind]), summary[f"{kind}_total"]
        if total != found:
            out.append(f"{kind}_total: engine found {found}, summary says {total}")
        if shown < found and not summary["truncated"]:
            out.append(f"{kind}: {shown} of {found} shown without a truncation marker")
    return out


def state(summary: dict | None) -> str:
    """evidence, empty, unsupported or absent: never folded into each other."""
    if summary is None:
        return "absent"
    if "unsupported" in summary:
        return "unsupported"
    return (
        "evidence"
        if any(summary.get(k) for k in ("capabilities", "format"))
        or any(summary.get(f"{k}_total") for k in STRING_KINDS)
        or summary.get("ssdeep")
        or summary.get("tlsh")
        or summary.get("children")
        or summary.get("source")
        else "empty"
    )


# --- collecting, inside the image -----------------------------------------


def unpacked(server):
    """What embedded.py finds without the bytes themselves (#4631)."""

    def scan(data: bytes) -> dict:
        found = server.embedded_mod.embedded(data, include_data=False)
        return {k: found[k] for k in ("unpacking", "children", "skipped") if k in found}

    return scan


def engines(server) -> dict:
    return {
        "lief": (server.lief_parse, None, None, None),
        "fuzzy": (server.fuzzy_hash, None, None, None),
        "capa": (server.capa_scan, "_capa_summarise", capa_evidence, capa_mismatches),
        "floss": (server.floss_scan, "_floss_summarise", floss_evidence, floss_mismatches),
        "embedded": (unpacked(server), None, None, None),
        "dotnet": (server.dotnet.decompile, None, None, None),
    }


def collect(server, fixtures: dict, only: dict | None = None) -> dict:
    """`only` adds files that a single engine sees: {engine: {name: bytes}}."""
    results, timing = {}, {}
    for engine, (scan, summarise_name, typed, mismatches) in engines(server).items():
        seen: list = []
        if summarise_name:
            summarise = getattr(server, summarise_name)

            def spy(doc, seen=seen, summarise=summarise):
                seen.append(doc)
                return summarise(doc)

            setattr(server, summarise_name, spy)
        durations = []
        inputs = {**fixtures, **(only or {}).get(engine, {})}
        for fixture, data in inputs.items():
            seen.clear()
            record: dict = {}
            started = time.monotonic()
            try:
                summary = scan(data)
                record = {"state": state(summary), "summary": summary}
            except Exception as error:  # noqa: BLE001 -- a failure is a result here
                record = {"state": "failed", "summary": f"{type(error).__name__}: {error}"[:500]}
            durations.append(time.monotonic() - started)
            if seen:
                record["engine"] = typed(seen[-1])
                record["mismatches"] = mismatches(record["engine"], summary)
            results[f"{engine} {fixture}"] = record
        warm = []
        for _ in range(WARM_RUNS):
            started = time.monotonic()
            for data in fixtures.values():
                try:
                    scan(data)
                except Exception:  # noqa: BLE001, S110 -- recorded above
                    pass
            warm.append(time.monotonic() - started)
        timing[engine] = {
            "cold": round(sum(durations), 3),
            "warm": [round(w, 3) for w in sorted(warm)],
        }
        if summarise_name:
            setattr(server, summarise_name, summarise)
    return {"pins": pins(server), "timing": timing, "results": results}


def pins(server) -> dict:
    """Everything that can change the evidence: every installed package, also
    the ones nobody pinned, the rules, the signatures and our own code."""
    return {
        "python": sys.version.split()[0],
        "capa-rules": server.tree_digest(Path(server.CAPA_RULES_DIR)),
        "capa-sigs": server.tree_digest(Path(server.CAPA_SIGS_DIR)),
        "upx": server.embedded_mod.upx_version(),
        "ilspycmd": server.dotnet.version(),
        "server.py": hashlib.sha256(Path(server.__file__).read_bytes()).hexdigest(),
        **{
            f"package {d.metadata['Name'].lower()}": d.version
            for d in importlib.metadata.distributions()
        },
    }


# --- comparing ------------------------------------------------------------

# Lists whose order carries no meaning. The rest is compared as it stands.
UNORDERED = {"attack", "mbc", "capabilities", "libraries", *STRING_KINDS}


def flatten(value, path: str = "") -> dict:
    """{path: leaf}, so that a difference names the field it is in."""
    if isinstance(value, dict):
        if not value:
            return {path: "{}"}
        return {
            k: v for key, item in value.items() for k, v in flatten(item, f"{path}/{key}").items()
        }
    if isinstance(value, list):
        out = {f"{path}#": len(value)}
        unordered = path.rsplit("/", 1)[-1] in UNORDERED
        texts = [json.dumps(item, sort_keys=True) for item in value]
        for i, text in enumerate(sorted(texts) if unordered else texts):
            # An unordered item is its own key: one missing item is one
            # difference, not a shift of everything after it.
            out[f"{path}[{text}]" if unordered else f"{path}[{i}]"] = text
        return out
    return {path: value}


def compare(baseline: dict, candidate: dict) -> dict:
    """{"problems": [...], "pins": [...]}: problems fail the check."""
    problems = []
    before, after = baseline["results"], candidate["results"]
    for key in sorted(set(before) | set(after)):
        if key not in after:
            problems.append(f"LOST {key}: no longer checked")
            continue
        new = after[key]
        problems += [f"SUMMARY {key}: {m}" for m in new.get("mismatches") or []]
        if key not in before:
            problems.append(f"NEW {key}: not in the baseline")
            continue
        old = before[key]
        if old["state"] != new["state"]:
            problems.append(
                f"STATE {key}: {old['state']} -> {new['state']} ({new['summary']})"[:400]
            )
            continue
        for part in ("engine", "summary"):
            a, b = flatten(old.get(part)), flatten(new.get(part))
            for field in sorted(set(a) | set(b)):
                if field not in b:
                    problems.append(f"LOST {key}: {part}{field} (was {a[field]!r})"[:400])
                elif field not in a:
                    problems.append(f"ADDED {key}: {part}{field} = {b[field]!r}"[:400])
                elif a[field] != b[field]:
                    problems.append(
                        f"CHANGED {key}: {part}{field}: {a[field]!r} -> {b[field]!r}"[:400]
                    )
    for engine, old in baseline["timing"].items():
        new = candidate["timing"].get(engine)
        if new is None:
            continue
        a, b = statistics.median(old["warm"]), statistics.median(new["warm"])
        if b > a * SLOWER_FACTOR and b - a > SLOWER_SECONDS:
            problems.append(f"SLOWER {engine}: warm median {a:.1f} s -> {b:.1f} s")
    old_pins, new_pins = baseline["pins"], candidate["pins"]
    changed = [
        f"{name}: {old_pins.get(name, '-')} -> {new_pins.get(name, '-')}"
        for name in sorted(set(old_pins) | set(new_pins))
        if old_pins.get(name) != new_pins.get(name)
    ]
    return {"problems": problems, "pins": changed}


def report(baseline: dict, candidate: dict, difference: dict) -> str:
    problems = difference["problems"]
    lines = ["## Static tools evidence", "", f"Baseline: {baseline['reason']}", ""]
    if problems:
        # Lost evidence first, so that the cut below never hides it.
        rank = ("LOST", "STATE", "SUMMARY", "SLOWER", "CHANGED", "NEW", "ADDED")
        problems = sorted(problems, key=lambda p: rank.index(p.split(" ", 1)[0]))
        lines += [f"**{len(problems)} difference(s)**", ""]
        lines += [f"- `{p.replace('`', chr(39))}`" for p in problems[:MAX_REPORTED]]
        if len(problems) > MAX_REPORTED:
            lines.append(f"- ... and {len(problems) - MAX_REPORTED} more")
    else:
        lines.append(f"No difference in {len(candidate['results'])} results.")
    lines += ["", "| engine | cold s | warm s (min / median / max) | baseline warm median |"]
    lines.append("|---|---|---|---|")
    for engine, t in candidate["timing"].items():
        old = baseline["timing"].get(engine)
        lines.append(
            f"| {engine} | {t['cold']} | {t['warm'][0]} / {statistics.median(t['warm'])} / "
            f"{t['warm'][-1]} | {statistics.median(old['warm']) if old else '-'} |"
        )
    lines += ["", f"Changed inputs: {len(difference['pins'])}", ""]
    lines += [f"- `{p}`" for p in difference["pins"][:MAX_REPORTED]]
    return "\n".join(lines) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    parser.add_argument("--new-baseline", metavar="REASON", help="print a new baseline.json")
    args = parser.parse_args()
    if args.new_baseline is not None and not args.new_baseline.strip():
        parser.error("a new baseline needs a reason")
    sys.path[:0] = [str(HERE), "/app"]
    import server
    from fixtures import DOTNET, FIXTURES, PACKED, SIGNED

    candidate = collect(
        server, FIXTURES, {"lief": SIGNED, "embedded": PACKED, "dotnet": {"dotnet": DOTNET}}
    )
    if args.new_baseline is not None:
        broken = [
            f"{key}: {r['state']} {r.get('mismatches') or ''}"
            for key, r in candidate["results"].items()
            if r["state"] == "failed" or r.get("mismatches")
        ]
        if broken:
            print("not a usable baseline:", *broken, sep="\n  ", file=sys.stderr)
            return 1
        json.dump({"reason": args.new_baseline, **candidate}, sys.stdout, indent=1, sort_keys=True)
        print()
        return 0
    baseline = json.loads(BASELINE.read_text(encoding="utf-8"))
    difference = compare(baseline, candidate)
    print(report(baseline, candidate, difference))
    return 1 if difference["problems"] else 0


if __name__ == "__main__":
    sys.exit(main())
