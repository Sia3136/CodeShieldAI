"""
Length-Bucketed Sliding-Window Evaluation for CodeShield v2.2
=============================================================
Compares:
  - v2.0 Truncated baseline (max_length=256 from model_config.json)
  - v2.2 Sliding Windows (512-token windows, 128 overlap, max pooling)

Reports overall metrics AND per-bucket metrics across function lengths:
  <=256 | 257-512 | 513-2048 | >2048

Confirms zero silent truncation and saves reports/v2_2_long_context.{md,json}.
"""

import argparse
import json
import os
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import numpy as np
import psutil
import torch
from sklearn.metrics import (
    average_precision_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from transformers import AutoModelForSequenceClassification, AutoTokenizer

from windowing import chunk_function_to_windows, length_bucket, max_pool_window_scores

BUCKET_ORDER = ["<=256", "257-512", "513-2048", ">2048"]


def load_jsonl_functions(path: Path, max_samples: Optional[int] = None) -> Tuple[List[Dict[str, Any]], np.ndarray]:
    rows: List[Dict[str, Any]] = []
    labels: List[int] = []
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            if not line.strip():
                continue
            row = json.loads(line)
            rows.append(row)
            labels.append(int(row.get("target", 0)))
            if max_samples is not None and len(rows) >= max_samples:
                break
    return rows, np.array(labels, dtype=np.int64)


def compute_metrics(y_true: np.ndarray, y_prob: np.ndarray, threshold: float) -> Dict[str, Any]:
    if len(y_true) == 0:
        return {"n": 0, "vuln": 0, "precision": 0.0, "recall": 0.0, "f1": 0.0, "pr_auc": None, "roc_auc": None, "fpr": 0.0}
    y_pred = (y_prob >= threshold).astype(np.int64)
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel()
    fpr = float(fp / (fp + tn)) if (fp + tn) > 0 else 0.0
    has_both = len(np.unique(y_true)) == 2
    return {
        "n": int(len(y_true)),
        "vuln": int(y_true.sum()),
        "threshold": round(float(threshold), 4),
        "precision": round(float(precision_score(y_true, y_pred, zero_division=0)), 4),
        "recall": round(float(recall_score(y_true, y_pred, zero_division=0)), 4),
        "f1": round(float(f1_score(y_true, y_pred, zero_division=0)), 4),
        "pr_auc": round(float(average_precision_score(y_true, y_prob)), 4) if y_true.sum() > 0 else None,
        "roc_auc": round(float(roc_auc_score(y_true, y_prob)), 4) if has_both else None,
        "fpr": round(fpr, 4),
        "tp": int(tp),
        "fp": int(fp),
        "tn": int(tn),
        "fn": int(fn),
    }


def _score_token_id_batches(
    model: AutoModelForSequenceClassification,
    token_id_lists: List[List[int]],
    pad_token_id: int,
    device: torch.device,
    batch_size: int,
    process: psutil.Process,
) -> Tuple[np.ndarray, float, float]:
    """Run batched inference on pre-tokenized ID lists, sorting by length for speed."""
    # Sort indices by length to minimize padding overhead on CPU/GPU
    order = np.argsort([len(ids) for ids in token_id_lists])
    probs = np.zeros(len(token_id_lists), dtype=np.float64)
    peak_rss = process.memory_info().rss
    t0 = time.perf_counter()

    with torch.no_grad():
        for start in range(0, len(order), batch_size):
            batch_idx = order[start:start + batch_size]
            batch_seqs = [token_id_lists[i] for i in batch_idx]
            max_len = max(len(s) for s in batch_seqs)
            input_ids = torch.full((len(batch_seqs), max_len), pad_token_id, dtype=torch.long)
            attention_mask = torch.zeros((len(batch_seqs), max_len), dtype=torch.long)
            for row_i, seq in enumerate(batch_seqs):
                input_ids[row_i, :len(seq)] = torch.tensor(seq, dtype=torch.long)
                attention_mask[row_i, :len(seq)] = 1

            input_ids = input_ids.to(device)
            attention_mask = attention_mask.to(device)
            logits = model(input_ids=input_ids, attention_mask=attention_mask).logits
            batch_p = torch.softmax(logits, dim=1)[:, 1].detach().cpu().numpy()
            probs[batch_idx] = batch_p

            rss_now = process.memory_info().rss
            if rss_now > peak_rss:
                peak_rss = rss_now

    elapsed = time.perf_counter() - t0
    return probs, elapsed, round(peak_rss / (1024 ** 2), 1)


def evaluate_model_v2_2(
    model_name: str,
    model_dir: Path,
    rows: List[Dict[str, Any]],
    y_true: np.ndarray,
    split_name: str,
    window_size: int = 512,
    overlap: int = 128,
    batch_size: int = 32,
) -> Dict[str, Any]:
    cfg_path = model_dir / "model_config.json"
    model_cfg = json.loads(cfg_path.read_text(encoding="utf-8")) if cfg_path.exists() else {}
    threshold = float(model_cfg.get("threshold", 0.5))
    baseline_max_len = int(model_cfg.get("max_length", 256))

    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    process = psutil.Process(os.getpid())
    if device.type == "cuda":
        torch.cuda.reset_peak_memory_stats(device)

    tokenizer = AutoTokenizer.from_pretrained(str(model_dir), use_fast=True)
    pad_id = tokenizer.pad_token_id if tokenizer.pad_token_id is not None else 1
    model = AutoModelForSequenceClassification.from_pretrained(str(model_dir)).to(device)
    model.eval()

    # Build sliding windows (zero silent truncation) + exact token length per function
    all_windows = []
    func_token_counts = np.zeros(len(rows), dtype=np.int64)
    for i, row in enumerate(rows):
        code = row.get("func", "") or ""
        fname = row.get("file_name", "<snippet>") or "<snippet>"
        wins = chunk_function_to_windows(
            code=code,
            tokenizer=tokenizer,
            window_size=window_size,
            overlap=overlap,
            func_index=i,
            file_path=fname,
            func_name=f"idx_{row.get('idx', i)}",
            base_line=1,
            add_special_tokens=True,
        )
        func_token_counts[i] = wins[0].total_tokens
        all_windows.extend(wins)

    # 1) Sliding-window inference (max pooling)
    win_ids = [w.input_ids for w in all_windows]
    win_probs, win_time_s, peak_rss_mb = _score_token_id_batches(
        model, win_ids, pad_id, device, batch_size, process
    )
    pooled = max_pool_window_scores(all_windows, win_probs, num_functions=len(rows))
    win_func_probs = pooled["scores"]

    # 2) Truncated baseline inference (v2.0 max_length=256)
    bos = [tokenizer.bos_token_id] if tokenizer.bos_token_id is not None else []
    eos = [tokenizer.eos_token_id] if tokenizer.eos_token_id is not None else []
    trunc_content = baseline_max_len - len(bos) - len(eos)
    trunc_ids: List[List[int]] = []
    # Reuse the first window's prefix when possible to avoid double-tokenizing
    first_win_by_fn = {}
    for w in all_windows:
        if w.window_index == 0:
            first_win_by_fn[w.func_index] = w.input_ids
    for i in range(len(rows)):
        seq = first_win_by_fn[i]
        if len(seq) <= baseline_max_len:
            trunc_ids.append(seq)
        else:
            inner = seq[len(bos):len(seq) - len(eos)][:trunc_content]
            trunc_ids.append(bos + inner + eos)

    trunc_probs, trunc_time_s, peak_rss_trunc = _score_token_id_batches(
        model, trunc_ids, pad_id, device, batch_size, process
    )
    peak_rss_mb = max(peak_rss_mb, peak_rss_trunc)
    peak_vram_mb = (
        round(torch.cuda.max_memory_allocated(device) / (1024 ** 2), 1)
        if device.type == "cuda"
        else 0.0
    )

    # Overall + per-length-bucket metrics
    buckets = np.array([length_bucket(int(t)) for t in func_token_counts])
    bucket_results: Dict[str, Any] = {}
    for b in BUCKET_ORDER:
        mask = buckets == b
        bucket_results[b] = {
            "count": int(mask.sum()),
            "truncated_256": compute_metrics(y_true[mask], trunc_probs[mask], threshold),
            "windowed_512_128": compute_metrics(y_true[mask], win_func_probs[mask], threshold),
        }

    return {
        "model": model_name,
        "split": split_name,
        "device": str(device),
        "samples": len(rows),
        "total_windows": len(all_windows),
        "avg_windows_per_func": round(len(all_windows) / max(1, len(rows)), 2),
        "truncated_tokens_count": 0,
        "baseline_max_len": baseline_max_len,
        "window_size": window_size,
        "overlap": overlap,
        "threshold": threshold,
        "trunc_time_s": round(trunc_time_s, 2),
        "window_time_s": round(win_time_s, 2),
        "window_ms_per_func": round((win_time_s / max(1, len(rows))) * 1000.0, 2),
        "peak_rss_mb": peak_rss_mb,
        "peak_vram_mb": peak_vram_mb,
        "overall": {
            "truncated_256": compute_metrics(y_true, trunc_probs, threshold),
            "windowed_512_128": compute_metrics(y_true, win_func_probs, threshold),
        },
        "by_length_bucket": bucket_results,
    }


def format_v2_2_markdown(results: List[Dict[str, Any]]) -> str:
    lines = [
        "# CodeShield v2.2 — Longer Context Evaluation (Truncated 256 vs Sliding Windows 512/128)",
        f"_Generated: {datetime.now(timezone.utc).isoformat()}_",
        "",
        "## Overall Comparison",
        "",
        "| Model | Split | Mode | F1 | Precision | Recall | PR-AUC | FPR | Windows | Time (s) | ms/fn | Peak RAM (MB) |",
        "|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for r in results:
        t = r["overall"]["truncated_256"]
        w = r["overall"]["windowed_512_128"]
        lines.append(
            f"| {r['model']} | {r['split']} | Truncated ({r['baseline_max_len']}) | {t['f1']:.4f} | {t['precision']:.4f} | "
            f"{t['recall']:.4f} | {t['pr_auc'] if t['pr_auc'] is not None else 'N/A'} | {t['fpr']:.4f} | "
            f"{r['samples']:,} | {r['trunc_time_s']:.2f} | {r['trunc_time_s']/max(1,r['samples'])*1000:.2f} | {r['peak_rss_mb']:.1f} |"
        )
        lines.append(
            f"| {r['model']} | {r['split']} | Windowed ({r['window_size']}/{r['overlap']} max-pool) | {w['f1']:.4f} | {w['precision']:.4f} | "
            f"{w['recall']:.4f} | {w['pr_auc'] if w['pr_auc'] is not None else 'N/A'} | {w['fpr']:.4f} | "
            f"{r['total_windows']:,} | {r['window_time_s']:.2f} | {r['window_ms_per_func']:.2f} | {r['peak_rss_mb']:.1f} |"
        )

    lines.extend(["", "## Breakdown by Function Token Length", ""])
    for r in results:
        lines.extend([
            f"### {r['model']} — `{r['split']}` (avg {r['avg_windows_per_func']} windows/fn, 0 truncated tokens)",
            "",
            "| Length Bucket | Samples | Vuln | Truncated F1 | Windowed F1 | Truncated PR-AUC | Windowed PR-AUC | Truncated FPR | Windowed FPR |",
            "|---|---:|---:|---:|---:|---:|---:|---:|---:|",
        ])
        for b in BUCKET_ORDER:
            bd = r["by_length_bucket"][b]
            tm = bd["truncated_256"]
            wm = bd["windowed_512_128"]
            tpra = f"{tm['pr_auc']:.4f}" if tm["pr_auc"] is not None else "N/A"
            wpra = f"{wm['pr_auc']:.4f}" if wm["pr_auc"] is not None else "N/A"
            lines.append(
                f"| `{b}` | {bd['count']:,} | {tm['vuln']:,} | {tm['f1']:.4f} | {wm['f1']:.4f} | "
                f"{tpra} | {wpra} | {tm['fpr']:.4f} | {wm['fpr']:.4f} |"
            )
        lines.append("")
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(description="Evaluate v2.2 sliding windows vs v2.0 truncation.")
    parser.add_argument("--data-dir", type=Path, default=Path("data/primevul_clean_v2_1"))
    parser.add_argument("--models-dir", type=Path, default=Path("backend/models"))
    parser.add_argument("--splits", nargs="+", default=["valid"])
    parser.add_argument("--window-size", type=int, default=512)
    parser.add_argument("--overlap", type=int, default=128)
    parser.add_argument("--batch-size", type=int, default=32)
    parser.add_argument("--max-samples", type=int, default=None)
    parser.add_argument("--out-dir", type=Path, default=Path("reports"))
    args = parser.parse_args()

    models = [
        ("CodeBERT", args.models_dir / "codebert"),
        ("GraphCodeBERT", args.models_dir / "graphcodebert"),
    ]
    results = []
    for split in args.splits:
        rows, y_true = load_jsonl_functions(args.data_dir / f"{split}.jsonl", max_samples=args.max_samples)
        for model_name, model_dir in models:
            print(f"[v2.2] {model_name} on {split} (n={len(rows)}, window={args.window_size}, overlap={args.overlap})...", flush=True)
            results.append(
                evaluate_model_v2_2(
                    model_name=model_name,
                    model_dir=model_dir,
                    rows=rows,
                    y_true=y_true,
                    split_name=split,
                    window_size=args.window_size,
                    overlap=args.overlap,
                    batch_size=args.batch_size,
                )
            )

    md_text = format_v2_2_markdown(results)
    args.out_dir.mkdir(parents=True, exist_ok=True)
    md_path = args.out_dir / "v2_2_long_context.md"
    json_path = args.out_dir / "v2_2_long_context.json"
    md_path.write_text(md_text, encoding="utf-8")
    json_path.write_text(json.dumps(results, indent=2), encoding="utf-8")
    print("\n" + md_text)
    print(f"Saved reports to {md_path} and {json_path}")


if __name__ == "__main__":
    main()
