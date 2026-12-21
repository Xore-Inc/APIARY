"""python -m llmbench {url,build,run,fit,report} -- see docs/llm-benchmark.md."""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
from pathlib import Path

from . import fit as fitmod
from . import report as reportmod
from .lease import Lease
from .ollama import Client
from .runner import model_info, run_single_turn_suite

ROOT = Path(os.environ.get("LLM_BENCH_ROOT", "/var/lib/llm-bench"))
SUITES = ("event", "ghidra", "revdeck", "rules")


# The llm-bench stack's relay (swarm/stacks/llm-bench, #3587): a swarm
# overlay address is not reachable from the host, so the harness talks to the
# benchmark Ollama through 127.0.0.1:11436.
STACK_URL = "http://127.0.0.1:11436"


def default_url() -> str:
    return os.environ.get("LLMBENCH_OLLAMA") or STACK_URL


def bench_url(container: str) -> str:
    """URL of a benchmark Ollama container on a local bridge network (the
    one-off side instance, docs/llm-benchmark.md)."""
    ip = subprocess.run(
        [
            "docker",
            "inspect",
            container,
            "-f",
            "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}",
        ],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()
    return f"http://{ip}:11434"


def suite_module(name: str):
    if name == "event":
        from .suites import event as mod
    elif name == "ghidra":
        from .suites import ghidra as mod
    elif name == "revdeck":
        from .suites import revdeck as mod
    elif name == "rules":
        from .suites import rules as mod
    else:
        raise SystemExit(f"unknown suite {name!r}")
    return mod


def make_lease(args, run_id: str):
    if args.no_lease:
        print(
            "[lease] DISABLED (--no-lease): only for a host with no live GPU consumers",
            file=sys.stderr,
        )
        return None
    return Lease(
        args.es_host,
        run_id,
        live_base=args.live_ollama,
        window_s=args.window,
        gap_s=args.gap,
        needed_mib=args.needed_mib,
    )


def common(p):
    p.add_argument(
        "--ollama",
        default="",
        help=f"benchmark Ollama URL (default: $LLMBENCH_OLLAMA, else the llm-bench stack relay {STACK_URL})",
    )
    p.add_argument(
        "--container",
        default="",
        help="instead, inspect this container on a local bridge for its URL (llm-bench-ollama-next: the one-off side instance, see docs/llm-benchmark.md)",
    )
    p.add_argument(
        "--es-host", default=os.environ.get("GPU_QUEUE_ES_HOST", "https://elasticsearch:9200")
    )
    p.add_argument(
        "--live-ollama",
        default=os.environ.get("LLMBENCH_LIVE_OLLAMA", "http://127.0.0.1:11434"),
        help="live Ollama whose resident models are unloaded (keep_alive 0) while a lease is held",
    )
    p.add_argument("--window", type=int, default=1800, help="longest lease window, seconds")
    p.add_argument(
        "--gap",
        type=int,
        default=600,
        help="pause between windows so llm-worker catches up, seconds",
    )
    p.add_argument("--needed-mib", type=int, default=18000)
    p.add_argument("--no-lease", action="store_true")
    p.add_argument("--out", type=Path, default=None)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="llmbench")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("url")

    b = sub.add_parser("build", help="build a suite file from real data (homeserver only)")
    b.add_argument("suite", choices=SUITES)
    b.add_argument(
        "--es-host", default=os.environ.get("GPU_QUEUE_ES_HOST", "https://elasticsearch:9200")
    )
    b.add_argument("--out", type=Path, required=True)
    b.add_argument("--labels", type=Path, default=None, help="reviewed label overrides")
    b.add_argument("--max-cases", type=int, default=48)
    b.add_argument(
        "--source", action="append", default=[], help="suite-specific input path (repeatable)"
    )

    r = sub.add_parser("run", help="run one suite against models")
    r.add_argument("suite", choices=SUITES)
    r.add_argument("--suite-file", type=Path, required=True)
    r.add_argument(
        "--models", required=True, help="comma-separated Ollama tags on the benchmark Ollama"
    )
    r.add_argument("--limit", type=int, default=None)
    r.add_argument("--num-ctx", type=int, default=None)
    common(r)

    f = sub.add_parser("fit", help="phase 2 hardware fit")
    f.add_argument("--models", required=True)
    f.add_argument("--contexts", default="8192,16384,32768,49152,65536")
    f.add_argument("--shallow", action="store_true", help="skip the deep-context probe")
    f.add_argument(
        "--deep-at",
        default="",
        help="comma-separated contexts that get the deep probe (default: all)",
    )
    f.add_argument(
        "--kv-type",
        default=os.environ.get("LLM_BENCH_KV_CACHE_TYPE", "q8_0"),
        help="label: the KV cache type the benchmark Ollama runs with",
    )
    f.add_argument(
        "--stop-on-offload",
        action="store_true",
        help="stop a model's sweep at the first offloaded context",
    )
    common(f)

    rp = sub.add_parser("report", help="markdown tables from run/fit outputs")
    rp.add_argument("paths", nargs="+", type=Path)

    args = ap.parse_args(argv)
    if args.cmd == "url":
        print(default_url())
        return 0
    if args.cmd == "report":
        print(reportmod.render(args.paths))
        return 0
    if args.cmd == "build":
        from .es import ES

        mod = suite_module(args.suite)
        mod.build(
            ES(args.es_host),
            args.out,
            max_cases=args.max_cases,
            overrides_path=args.labels,
            **({"sources": args.source} if args.source else {}),
        )
        return 0

    run_id = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
    client = Client(args.ollama or (bench_url(args.container) if args.container else default_url()))
    out = args.out or (ROOT / "runs" / run_id)
    out.mkdir(parents=True, exist_ok=True)
    models = [m.strip() for m in args.models.split(",") if m.strip()]
    lease = make_lease(args, run_id)
    meta = {
        "run_id": run_id,
        "cmd": args.cmd,
        "ollama_version": client.version(),
        "models": {m: model_info(client, m) for m in models},
    }
    (out / f"meta-{args.cmd}-{run_id}.json").write_text(json.dumps(meta, indent=1))

    try:
        return _dispatch(args, client, lease, out, models)
    finally:
        if lease is not None and lease.held:
            lease.release()


def _dispatch(args, client, lease, out, models) -> int:
    if args.cmd == "fit":
        ctxs = [int(c) for c in args.contexts.split(",")]
        for m in models:
            fitmod.fit_model(
                client,
                lease,
                m,
                ctxs,
                out / "fit",
                deep=not args.shallow,
                deep_at={int(c) for c in args.deep_at.split(",") if c} or None,
                kv_type=args.kv_type,
                stop_on_offload=args.stop_on_offload,
            )
        return 0

    mod = suite_module(args.suite)
    suite = json.loads(args.suite_file.read_text())
    ctx = mod.load_context(suite) if hasattr(mod, "load_context") else mod.load_contracts()
    num_ctx = args.num_ctx or getattr(mod, "PRODUCTION_OPTIONS", {}).get("num_ctx", 8192)
    runner = getattr(mod, "run_model", None) or run_single_turn_suite
    for m in models:
        try:
            runner(mod, suite, client, lease, m, out / args.suite, ctx, num_ctx, limit=args.limit)
        except Exception as exc:  # noqa: BLE001 - one broken model must not end the run
            print(f"[run] {m}: failed: {type(exc).__name__}: {exc}", file=sys.stderr)
            (out / args.suite).mkdir(parents=True, exist_ok=True)
            (out / args.suite / f"{m.replace('/', '_').replace(':', '_')}.error.txt").write_text(
                f"{type(exc).__name__}: {exc}\n"
            )
            if lease is not None and lease.held:
                lease.release(f"error: {type(exc).__name__}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
