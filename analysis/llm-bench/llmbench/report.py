"""Markdown tables from run summaries (*.summary.json) and fit rows (*.fit.json)."""

from __future__ import annotations

import json
from pathlib import Path

from .fit import kv_per_1k


def _fmt(v, nd=1):
    if v is None:
        return "–"
    if isinstance(v, bool):
        return "yes" if v else "no"
    if isinstance(v, float):
        return f"{v:.{nd}f}"
    return str(v)


def short(model: str) -> str:
    return model.replace("hf.co/", "").split("/")[-1][:48]


def render(paths: list[Path]) -> str:
    summaries, fits = [], []
    for p in paths:
        files = [p] if p.is_file() else sorted(p.rglob("*.json"))
        for f in files:
            if f.name.endswith(".summary.json"):
                summaries.append(json.loads(f.read_text()))
            elif f.name.endswith(".fit.json"):
                fits.append(json.loads(f.read_text()))
    out: list[str] = []
    by_suite: dict[str, list[dict]] = {}
    for s in summaries:
        by_suite.setdefault(s["suite"], []).append(s)
    for suite, rows in sorted(by_suite.items()):
        rows.sort(key=lambda s: -(s.get("quality") or 0))
        out.append(
            f"### Suite `{suite}` ({rows[0].get('suite_version')}, {rows[0].get('cases')} cases)\n"
        )
        extra = [
            k
            for k in (
                "intent_acc",
                "severity_acc",
                "ioc_f1",
                "mitre_recall",
                "fact_recall",
                "risk_acc",
                "family_acc",
                "tool_valid_rate",
                "step_follow_rate",
                "verdict_score",
                "compile_rate",
                "match_rate",
                "fp_free_rate",
            )
            if k in rows[0]
        ]
        head = [
            "model",
            "quality",
            "schema",
            *extra,
            "TTFT p50 s",
            "e2e p50 s",
            "e2e p95 s",
            "gen tok/s",
            "ctx max",
            "peak VRAM MiB",
            "GPU",
        ]
        out.append("| " + " | ".join(head) + " |")
        out.append("|" + "---|" * len(head))
        for s in rows:
            gpu = "full" if s.get("fully_on_gpu") else f"{_fmt(s.get('gpu_fraction'), 2)} offload"
            vals = [
                short(s["model"]),
                _fmt(s.get("quality")),
                _fmt(s.get("schema_valid"), 2),
                *[_fmt(s.get(k), 2) for k in extra],
                _fmt(s.get("ttft_p50_s"), 2),
                _fmt(s.get("e2e_p50_s"), 2),
                _fmt(s.get("e2e_p95_s"), 2),
                _fmt(s.get("gen_tps_mean")),
                _fmt(s.get("context_max_tokens")),
                _fmt(s.get("peak_vram_mib")),
                gpu,
            ]
            out.append("| " + " | ".join(vals) + " |")
        out.append("")
    if fits:
        # max fully-on-GPU context per model and KV type
        best: dict[tuple[str, str], dict] = {}
        for rows in fits:
            for r in rows:
                key = (r["model"], r.get("kv_type", "q8_0"))
                b = best.setdefault(
                    key,
                    {
                        "max_ctx": 0,
                        "est": (r.get("kv_estimate") or {}).get("kv_bytes_per_token_f16"),
                        "weights": None,
                        "tps64": None,
                    },
                )
                # Ollama clamps num_ctx to the model's native context: report what it really ran
                real = min(r["num_ctx"], r.get("context_length") or r["num_ctx"])
                if real < r["num_ctx"]:
                    b["native_cap"] = real
                if r.get("fully_on_gpu") and real > b["max_ctx"]:
                    b["max_ctx"] = real
                if r["num_ctx"] == 65536:
                    b["tps64"] = (r.get("deep") or {}).get("gen_tps") or (r.get("short") or {}).get(
                        "gen_tps"
                    )
        models = sorted({m for m, _ in best})
        kvs = [k for k in ("f16", "q8_0", "q4_0") if any(kv == k for _, kv in best)]
        out.append("### Max context fully on the GPU, per KV cache type\n")
        head = [
            "model",
            "KV bytes/token (f16, computed)",
            *[f"max ctx {k}" for k in kvs],
            *[f"tok/s @64k {k}" for k in kvs],
        ]
        out.append("| " + " | ".join(head) + " |")
        out.append("|" + "---|" * len(head))
        for m in models:
            est = next((best[(m, k)]["est"] for k in kvs if (m, k) in best), None)

            def cell(k):
                b = best.get((m, k)) or {}  # noqa: B023 - cell() is called within this iteration
                v = _fmt(b.get("max_ctx"))
                return (
                    f"{v} (native cap)"
                    if b.get("native_cap") and b.get("max_ctx") == b.get("native_cap")
                    else v
                )

            out.append(
                "| "
                + " | ".join(
                    [
                        short(m),
                        _fmt(est),
                        *[cell(k) for k in kvs],
                        *[_fmt((best.get((m, k)) or {}).get("tps64")) for k in kvs],
                    ]
                )
                + " |"
            )
        out.append("")
        out.append("### Hardware fit (RTX 4000 Ada, 20 GB)\n")
        head = [
            "model",
            "KV",
            "num_ctx",
            "GPU",
            "model VRAM MiB",
            "KV MiB/1k tok",
            "gen tok/s short",
            "gen tok/s deep",
            "prefill tok/s deep",
            "TTFT deep s",
        ]
        out.append("| " + " | ".join(head) + " |")
        out.append("|" + "---|" * len(head))
        for rows in fits:
            kv = kv_per_1k(rows)
            for r in rows:
                gpu = "full" if r.get("fully_on_gpu") else f"{_fmt(r.get('gpu_fraction'), 2)}"
                deep = r.get("deep") or {}
                out.append(
                    "| "
                    + " | ".join(
                        [
                            short(r["model"]),
                            r.get("kv_type", "q8_0"),
                            str(r["num_ctx"]),
                            gpu,
                            _fmt(r.get("model_vram_mib")),
                            _fmt(kv),
                            _fmt((r.get("short") or {}).get("gen_tps")),
                            _fmt(deep.get("gen_tps")),
                            _fmt(deep.get("prefill_tps")),
                            _fmt(deep.get("ttft_s"), 1),
                        ]
                    )
                    + " |"
                )
        out.append("")
    return "\n".join(out)
