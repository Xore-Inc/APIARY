"""Phase 2 hardware fit: VRAM, KV cache and throughput per model and context.

For every (model, num_ctx) the model is loaded fresh on the benchmark Ollama
and we record where its weights landed (Ollama's /api/ps size vs size_vram),
what the card shows used, and decode speed both near the start of the
context and deep into it (a prompt filling ~75 % of num_ctx), which is what
a long Rev·Deck run looks like by its last turn. A context that only fits
with CPU offload is still measured, so the slowdown is a number, not a guess.
"""

from __future__ import annotations

import json
import time
from pathlib import Path

from . import gpu
from .ollama import Client
from .runner import Session, slug

# Plain filler for depth probes. Throughput does not depend on what the
# tokens say, and a fixed text keeps runs comparable across models.
_FILLER = (
    "The function at this address reads a configuration record, checks its length field, "
    "copies the payload into a stack buffer and dispatches on the command byte. "
)

SHORT_PROMPT = (
    "List five things a reverse engineer checks first in an unknown ELF binary, one line each."
)


def probe(sess: Session, prompt: str, num_predict: int) -> dict:
    res = sess.chat(
        messages=[{"role": "user", "content": prompt}],
        options={"temperature": 0, "seed": 1, "num_ctx": sess.num_ctx, "num_predict": num_predict},
        think=False,
    )
    return res.metrics()


def filler_tokens(n_tokens: int) -> str:
    # ~4 characters per token for English prose
    reps = max(1, (n_tokens * 4) // len(_FILLER))
    return _FILLER * reps + "\nSummarise the above in one sentence."


def kv_estimate(info: dict) -> dict:
    """KV bytes per token at f16 from the model's own metadata (Ollama
    /api/show model_info): layers that keep KV x (key + value length) x KV
    heads x 2 bytes. Hybrid models (linear attention / SSM / short conv) keep
    KV only in their attention layers; sliding-window layers are counted as
    full here (an upper bound) and flagged."""
    arch = info.get("general.architecture", "")
    g = lambda k, d=None: info.get(f"{arch}.{k}", d)  # noqa: E731
    blocks = int(g("block_count") or 0)
    kv_heads = g("attention.head_count_kv")
    if isinstance(kv_heads, list):  # per-layer list: 0 for layers without attention
        kv_layers = sum(1 for h in kv_heads if h)
        kv_heads = max(kv_heads) if kv_heads else 0
    else:
        kv_layers = blocks
    interval = g("full_attention_interval")
    if interval:
        kv_layers = blocks // int(interval)
    klen = int(g("attention.key_length") or 0)
    vlen = int(g("attention.value_length") or klen)
    if not klen and g("embedding_length") and g("attention.head_count"):
        klen = vlen = int(g("embedding_length")) // int(g("attention.head_count"))
    per_tok = kv_layers * (klen + vlen) * int(kv_heads or 0) * 2
    return {
        "arch": arch,
        "blocks": blocks,
        "kv_layers": kv_layers,
        "kv_heads": kv_heads,
        "head_dim": klen,
        "sliding_window": g("attention.sliding_window"),
        "kv_bytes_per_token_f16": per_tok or None,
    }


def fit_model(
    client: Client,
    lease,
    model: str,
    contexts: list[int],
    out_dir: Path,
    *,
    deep: bool = True,
    deep_at: set[int] | None = None,
    kv_type: str = "q8_0",
    stop_on_offload: bool = False,
    log=print,
) -> list[dict]:
    out_dir.mkdir(parents=True, exist_ok=True)
    try:
        estimate = kv_estimate(client.show(model).get("model_info") or {})
    except Exception:  # noqa: BLE001
        estimate = {}
    rows = []
    for ctx in contexts:
        started = time.time()
        with Session(client, lease, model, ctx, log) as sess:
            used = gpu.nvidia_used_total_mib()
            row = {
                "model": model,
                "num_ctx": ctx,
                **sess.placement,
                "load_s": round(sess.load_s[-1], 2),
                "vram_used_after_load_mib": used[0] if used else None,
                "baseline_vram_mib": sess.baseline_mib,
            }
            row["kv_type"] = kv_type
            row["kv_estimate"] = estimate
            probe(
                sess, "Say OK.", 4
            )  # warm-up: the first request after a load pays one-off setup costs
            row["short"] = probe(sess, SHORT_PROMPT, 256)
            if deep and (deep_at is None or ctx in deep_at):
                row["deep"] = probe(sess, filler_tokens(int(ctx * 0.75)), 128)
            row.update(
                {k: v for k, v in sess.resources().items() if k in ("peak_vram_mib", "yields")}
            )
        if (
            row.get("vram_used_after_load_mib") is not None
            and row.get("baseline_vram_mib") is not None
        ):
            row["model_vram_mib"] = row["vram_used_after_load_mib"] - row["baseline_vram_mib"]
        row["wall_s"] = round(time.time() - started, 1)
        rows.append(row)
        if stop_on_offload and not row.get("fully_on_gpu"):
            log(
                f"[fit] {model} ctx {ctx}: no longer fully on the GPU ({row.get('gpu_fraction')}), stopping the sweep"
            )
            break
        log(
            f"[fit] {model} ctx {ctx}: gpu {row.get('gpu_fraction')} vram {row.get('model_vram_mib')} MiB "
            f"short {row['short'].get('gen_tps')} tok/s deep {(row.get('deep') or {}).get('gen_tps')} tok/s "
            f"(prefill {(row.get('deep') or {}).get('prefill_tps')})"
        )
    (out_dir / f"{slug(model)}.{kv_type}.fit.json").write_text(json.dumps(rows, indent=1))
    return rows


def kv_per_1k(rows: list[dict]) -> float | None:
    """MiB of VRAM per 1k tokens of context, from the smallest and largest
    fully-on-GPU points (weights cancel out)."""
    on = sorted(
        (r for r in rows if r.get("fully_on_gpu") and r.get("model_vram_mib")),
        key=lambda r: r["num_ctx"],
    )
    if len(on) < 2 or on[-1]["num_ctx"] == on[0]["num_ctx"]:
        return None
    return round(
        (on[-1]["model_vram_mib"] - on[0]["model_vram_mib"])
        / ((on[-1]["num_ctx"] - on[0]["num_ctx"]) / 1000),
        1,
    )
