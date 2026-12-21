"""
CPU Benchmark for CodeShield v2.5 (ONNX FP32 vs ONNX INT8 + Cache Speedup)
===========================================================================
Measures on real CPU:
  - Model size (MB), load time (s), peak RSS RAM (MB), ms/function
  - Score agreement between FP32 and INT8 (max abs logit diff, Spearman correlation)
  - Cache speedup (first pass vs cached repeat pass via ScanCache)
  - Keyword-gating hit rate (fraction of rule categories skipped)

Saves reports/v2_5_benchmark.{json,md}.
"""

import argparse
import json
import os
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List

import numpy as np
import onnxruntime as ort
import psutil
from scipy.stats import spearmanr
from transformers import AutoTokenizer

from scan_cache import RULE_KEYWORDS, ScanCache, compute_cache_key, matching_rule_categories


def sigmoid(x: np.ndarray) -> np.ndarray:
    return 1.0 / (1.0 + np.exp(-np.clip(x, -50.0, 50.0)))


def load_sample_functions(jsonl_path: Path, max_samples: int = 100, seed: int = 42) -> List[Dict]:
    pos, neg = [], []
    with open(jsonl_path, "r", encoding="utf-8") as f:
        for line in f:
            if not line.strip():
                continue
            r = json.loads(line)
            if int(r.get("target", 0)) == 1:
                pos.append(r)
            else:
                neg.append(r)

    rng = np.random.default_rng(seed)
    n_pos = min(len(pos), max(5, max_samples // 10))
    n_neg = min(len(neg), max_samples - n_pos)
    sample = [pos[i] for i in rng.choice(len(pos), size=n_pos, replace=False)]
    sample += [neg[i] for i in rng.choice(len(neg), size=n_neg, replace=False)]
    return sample


def bench_onnx_model(
    label: str,
    onnx_path: Path,
    encoded_inputs: List[Dict[str, np.ndarray]],
    temperature: float = 1.35,
) -> Dict:
    proc = psutil.Process(os.getpid())
    opts = ort.SessionOptions()
    opts.graph_optimization_level = ort.GraphOptimizationLevel.ORT_ENABLE_ALL

    t_load0 = time.perf_counter()
    sess = ort.InferenceSession(str(onnx_path), sess_options=opts, providers=["CPUExecutionProvider"])
    load_s = time.perf_counter() - t_load0

    peak_rss = proc.memory_info().rss
    margins = []
    t0 = time.perf_counter()
    for inp in encoded_inputs:
        logits = sess.run(None, inp)[0]
        margins.append(float(logits[0, 1] - logits[0, 0]))
        rss = proc.memory_info().rss
        if rss > peak_rss:
            peak_rss = rss
    elapsed = time.perf_counter() - t0

    margins_arr = np.array(margins, dtype=np.float64)
    probs = sigmoid(margins_arr / temperature)
    return {
        "label": label,
        "file_mb": round(onnx_path.stat().st_size / (1024 ** 2), 1),
        "load_time_s": round(load_s, 2),
        "samples": len(encoded_inputs),
        "total_time_s": round(elapsed, 2),
        "ms_per_fn": round((elapsed / max(1, len(encoded_inputs))) * 1000.0, 1),
        "peak_rss_mb": round(peak_rss / (1024 ** 2), 1),
        "_margins": margins_arr,
        "_probs": probs,
    }


def main():
    parser = argparse.ArgumentParser(description="Benchmark ONNX FP32 vs INT8 + caching on CPU.")
    parser.add_argument("--onnx-dir", type=Path, required=True)
    parser.add_argument("--data-jsonl", type=Path, default=Path("data/primevul_clean_v2_1/valid.jsonl"))
    parser.add_argument("--max-samples", type=int, default=50)
    parser.add_argument("--max-length", type=int, default=512)
    parser.add_argument("--temperature", type=float, default=1.35)
    parser.add_argument("--out-dir", type=Path, default=Path("reports"))
    args = parser.parse_args()

    tok_dir = args.onnx_dir / "tokenizer"
    tokenizer = AutoTokenizer.from_pretrained(str(tok_dir), use_fast=True)
    samples = load_sample_functions(args.data_jsonl, max_samples=args.max_samples)

    encoded = []
    skipped_ratios = []
    total_cats = len(RULE_KEYWORDS)
    for row in samples:
        code = row.get("func", "") or ""
        enc = tokenizer(code, return_tensors="np", truncation=True, max_length=args.max_length, padding=False)
        encoded.append({
            "input_ids": enc["input_ids"].astype(np.int64),
            "attention_mask": enc["attention_mask"].astype(np.int64),
        })
        matched = matching_rule_categories(code)
        skipped_ratios.append(1.0 - (len(matched) / total_cats))

    results = []
    fp32_path = args.onnx_dir / "model_fp32.onnx"
    int8_path = args.onnx_dir / "model_int8.onnx"
    int8_wo_path = args.onnx_dir / "model_int8_wo.onnx"

    fp32_res = bench_onnx_model("ONNX FP32", fp32_path, encoded, args.temperature) if fp32_path.exists() else None
    int8_res = bench_onnx_model("ONNX INT8 (QUInt8 safe)", int8_path, encoded, args.temperature) if int8_path.exists() else None
    int8_wo_res = bench_onnx_model("ONNX INT8 (MatMulNBits WO)", int8_wo_path, encoded, args.temperature) if int8_wo_path.exists() else None

    agreements = {}
    for key, cand in [("fp32_vs_int8_safe", int8_res), ("fp32_vs_int8_wo", int8_wo_res)]:
        if fp32_res and cand:
            corr = float(spearmanr(fp32_res["_margins"], cand["_margins"]).statistic)
            max_diff = float(np.max(np.abs(fp32_res["_margins"] - cand["_margins"])))
            agreements[key] = {
                "spearman_corr": round(corr, 4),
                "max_abs_margin_diff": round(max_diff, 4),
                "mean_prob_diff": round(float(np.mean(np.abs(fp32_res["_probs"] - cand["_probs"]))), 4),
            }
    agreement = agreements

    # Measure cache lookup speed
    cache_db = args.out_dir / "_tmp_bench_cache.sqlite"
    cache = ScanCache(cache_db)
    for i, row in enumerate(samples):
        key = compute_cache_key(row.get("func", ""), "qwen-v2.4.2-int8", "rules-v2")
        score = float(int8_res["_probs"][i]) if int8_res else 0.0
        cache.put(key, score, "LOW")

    t_c0 = time.perf_counter()
    for row in samples:
        key = compute_cache_key(row.get("func", ""), "qwen-v2.4.2-int8", "rules-v2")
        cache.get(key)
    cache_ms_per_fn = round(((time.perf_counter() - t_c0) / max(1, len(samples))) * 1000.0, 3)
    cache.close()
    cache_db.unlink(missing_ok=True)

    for r in (fp32_res, int8_res, int8_wo_res):
        if r is not None:
            r.pop("_margins", None)
            r.pop("_probs", None)
            results.append(r)

    report = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "max_length": args.max_length,
        "samples": len(samples),
        "models": results,
        "fp32_vs_int8_agreement": agreement,
        "cache_lookup_ms_per_fn": cache_ms_per_fn,
        "avg_rule_categories_skipped_pct": round(float(np.mean(skipped_ratios) * 100.0), 1),
    }

    args.out_dir.mkdir(parents=True, exist_ok=True)
    json_path = args.out_dir / "v2_5_benchmark.json"
    md_path = args.out_dir / "v2_5_benchmark.md"
    json_path.write_text(json.dumps(report, indent=2), encoding="utf-8")

    lines = [
        "# CodeShield v2.5 — CPU Quantization & Speed Benchmark",
        f"_Generated: {report['generated_at']}_",
        "",
        f"- **Samples:** `{report['samples']}` | **MaxLen:** `{args.max_length}`",
        f"- **SQLite cache lookup:** `{cache_ms_per_fn:.3f} ms/fn`",
        f"- **Keyword-gated rules skipped:** **`{report['avg_rule_categories_skipped_pct']:.1f}%`** of rule categories on average",
        "",
        "| Model | Size (MB) | Load (s) | Total (s) | ms/fn | Peak RAM (MB) |",
        "|---|---:|---:|---:|---:|---:|",
    ]
    for r in results:
        lines.append(f"| {r['label']} | {r['file_mb']:.1f} | {r['load_time_s']:.2f} | {r['total_time_s']:.2f} | {r['ms_per_fn']:.1f} | {r['peak_rss_mb']:.1f} |")

    if agreement:
        lines.append("")
        for key, ag in agreement.items():
            lines.append(
                f"**{key}:** Spearman `r = {ag['spearman_corr']:.4f}`, "
                f"mean prob diff = `{ag['mean_prob_diff']:.4f}`, max abs margin diff = `{ag['max_abs_margin_diff']:.4f}`"
            )

    md_text = "\n".join(lines) + "\n"
    md_path.write_text(md_text, encoding="utf-8")
    print("\n" + md_text)
    print(f"Saved {json_path} and {md_path}")


if __name__ == "__main__":
    main()
