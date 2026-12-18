#!/usr/bin/env python3
"""make_baseline.py - the per-image baseline of benign background processes (#4400).

    sudo python3 -I make_baseline.py --image win11 --out baseline/win11.json RUN_DIR [RUN_DIR ...]

Reads benign runs' end-of-run Sysmon exports (RUN_DIR/sysmon-events.jsonl, from
/var/lib/honeypot-windows-sandbox/runs) and writes every process that started
during those runs and was neither the sample's tree nor the sandbox's tooling
(guest_telemetry.Scope decides both, as it does for every run): the image and
the command line, normalized (guest_telemetry.norm_baseline: case, the user's
profile name, GUIDs, hex ids and numbers taken out). A Windows image (under
C:\\Windows) seen with more distinct command lines than --any-after gets "*"
(any command line); other images keep their exact command lines.

The runs must be benign (the dashboard's own sign-in page, a benign test
installer, a no-op): whatever they started outside the sample's tree is what
the guest image starts on its own. A process in a run's sample tree is the
sample's whatever the baseline says (Scope checks the tree first), so the
baseline only decides how the rest is labelled and filtered.

Stdlib only; the live modules (sandbox/live) beside this tree or installed.
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import UTC, datetime
from pathlib import Path

HERE = Path(__file__).resolve().parent
for candidate in (HERE.parent.parent / "live", Path("/usr/local/libexec/honeypot-sandbox/live")):
    if (candidate / "guest_telemetry.py").is_file():
        sys.path.insert(0, str(candidate))
        break
import guest_telemetry as gt  # noqa: E402

sys.path.insert(0, str(HERE))
import winsbx  # noqa: E402


def run_facts(run_dir: Path) -> tuple[str, bool, str]:
    """(the sample's name in the guest, URL run?, guest image) from the run's extra.json."""
    extra = json.loads((run_dir / "extra.json").read_text()[:16_000_000])
    applied = ((extra.get("run_options") or {}).get("applied") or {}).get("applied") or {}
    url_run = (extra.get("target") or {}).get("kind") == "url"
    return str(applied.get("run_name") or ""), url_run, str(extra.get("guest_image") or "")


def collect(run_dirs: list[Path], image: str) -> tuple[dict, list[str]]:
    seen: dict = {}
    used = []
    for run_dir in run_dirs:
        name, url_run, guest = run_facts(run_dir)
        if guest != image:
            print(f"skip {run_dir.name}: guest image {guest or '?'}, not {image}", file=sys.stderr)
            continue
        if not name:
            print(f"skip {run_dir.name}: no run name in extra.json", file=sys.stderr)
            continue
        events = winsbx.read_sysmon(run_dir / "sysmon-events.jsonl")
        scope = gt.Scope(name, url_run)
        feed = gt.export_feed(events, scope)
        if not scope.found:
            print(
                f"skip {run_dir.name}: the sample's process never showed up, so its tree is unknown",
                file=sys.stderr,
            )
            continue
        used.append(run_dir.name)
        for ev in feed:
            if ev.get("k") != "proc" or ev.get("origin") != "system":
                continue
            img = gt.norm_baseline(ev.get("exe", ""))
            if not img:
                continue
            cmds = seen.setdefault(img, {})
            cmd = gt.norm_baseline(ev.get("cmd", ""))
            cmds[cmd] = cmds.get(cmd, 0) + 1
        print(
            f"{run_dir.name}: {len(events)} events, {sum(1 for e in feed if e.get('k') == 'proc')} processes",
            file=sys.stderr,
        )
    return seen, used


def main(argv=None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--image", required=True, choices=sorted(winsbx.IMAGES))
    parser.add_argument("--out", required=True)
    parser.add_argument(
        "--any-after",
        type=int,
        default=6,
        help="distinct command lines after which an image matches any",
    )
    parser.add_argument(
        "--max-cmds", type=int, default=60, help="exact command lines kept per third-party image"
    )
    parser.add_argument("runs", nargs="+")
    args = parser.parse_args(argv)
    seen, used = collect([Path(r) for r in args.runs], args.image)
    if not used:
        print("no usable run", file=sys.stderr)
        return 1
    processes = []
    for img in sorted(seen):
        cmds = seen[img]
        # "*" only for Windows' own images (svchost, taskhostw, ...): a third-party
        # image (a browser, an updater) keeps its exact command lines, so the
        # baseline never swallows a sample that starts one some other way.
        if len(cmds) > args.any_after and img.startswith("c:\\windows\\"):
            processes.append({"image": img, "cmd": "*", "seen": sum(cmds.values())})
        else:
            top = sorted(cmds.items(), key=lambda kv: (-kv[1], kv[0]))[: args.max_cmds]
            processes.extend({"image": img, "cmd": cmd, "seen": n} for cmd, n in sorted(top))
    out = {
        "image": args.image,
        "version": 1,
        "generated_at": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "generated_from": used,
        "note": "Benign background processes of this guest image (#4400); make_baseline.py.",
        "processes": processes,
    }
    Path(args.out).write_text(json.dumps(out, indent=1) + "\n", encoding="utf-8")
    print(f"{args.out}: {len(processes)} entries from {len(used)} runs")
    return 0


if __name__ == "__main__":
    sys.exit(main())
