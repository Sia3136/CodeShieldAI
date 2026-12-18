"""
PrimeVul Baseline Evaluator for CodeShield v2.0
=================================================
Evaluates CodeBERT and GraphCodeBERT on PrimeVul official splits
(primevul_valid.jsonl, primevul_test.jsonl).

Records:
  - Precision, Recall, F1, PR-AUC, ROC-AUC, False-Positive Rate (FPR)
  - Confusion matrix counts (TP, FP, TN, FN)
  - Total scan time and ms/function
  - Peak RSS RAM (MB) and peak CUDA VRAM (MB, if GPU)
"""

import argparse
import json
import os
import time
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


def load_primevul_split(path: Path, max_samples: Optional[int] = None) -> Tuple[List[str], np.ndarray]:
    funcs: List[str] = []
    labels: List[int] = []
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            if not line.strip():
                continue
            row = json.loads(line)
            funcs.append(row.get("func", "") or "")
            labels.append(int(row.get("target", 0)))
            if max_samples is not None and len(funcs) >= max_samples:
                break
    return funcs, np.array(labels, dtype=np.int64)


def compute_metrics(y_true: np.ndarray, y_prob: np.ndarray, threshold: float) -> Dict[str, Any]:
    y_pred = (y_prob >= threshold).astype(np.int64)
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel()
    fpr = float(fp / (fp + tn)) if (fp + tn) > 0 else 0.0
    return {
        "threshold": round(float(threshold), 4),
        "precision": round(float(precision_score(y_true, y_pred, zero_division=0)), 4),
        "recall": round(float(recall_score(y_true, y_pred, zero_division=0)), 4),
        "f1": round(float(f1_score(y_true, y_pred, zero_division=0)), 4),
        "pr_auc": round(float(average_precision_score(y_true, y_prob)), 4),
        "roc_auc": round(float(roc_auc_score(y_true, y_prob)), 4),
        "fpr": round(fpr, 4),
        "tp": int(tp),
        "fp": int(fp),
        "tn": int(tn),
        "fn": int(fn),
    }


def evaluate_model_on_split(
    model_name: str,
    model_dir: Path,
    funcs: List[str],
    y_true: np.ndarray,
    split_name: str,
    batch_size: int = 32,
    max_length_override: Optional[int] = None,
) -> Dict[str, Any]:
    cfg_path = model_dir / "model_config.json"
    model_cfg = json.loads(cfg_path.read_text(encoding="utf-8")) if cfg_path.exists() else {}
    max_length = max_length_override or int(model_cfg.get("max_length", 512))
    threshold = float(model_cfg.get("threshold", 0.5))

    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    process = psutil.Process(os.getpid())
    peak_rss_bytes = process.memory_info().rss

    if device.type == "cuda":
        torch.cuda.reset_peak_memory_stats(device)

    tokenizer = AutoTokenizer.from_pretrained(str(model_dir))
    model = AutoModelForSequenceClassification.from_pretrained(str(model_dir))
    model.to(device)
    model.eval()

    probs: List[float] = []
    t0 = time.perf_counter()

    with torch.no_grad():
        for i in range(0, len(funcs), batch_size):
            batch_texts = funcs[i : i + batch_size]
            enc = tokenizer(
                batch_texts,
                return_tensors="pt",
                truncation=True,
                max_length=max_length,
                padding=True,
            ).to(device)
            logits = model(**enc).logits
            batch_probs = torch.softmax(logits, dim=1)[:, 1].detach().cpu().numpy()
            probs.extend(batch_probs.tolist())

            rss_now = process.memory_info().rss
            if rss_now > peak_rss_bytes:
                peak_rss_bytes = rss_now

    elapsed_s = time.perf_counter() - t0
    peak_vram_mb = (
        round(torch.cuda.max_memory_allocated(device) / (1024 ** 2), 1)
        if device.type == "cuda"
        else 0.0
    )

    y_prob = np.array(probs, dtype=np.float64)
    metrics_cfg = compute_metrics(y_true, y_prob, threshold=threshold)
    metrics_050 = compute_metrics(y_true, y_prob, threshold=0.50)

    return {
        "model": model_name,
        "split": split_name,
        "samples": len(funcs),
        "vulnerable_count": int(y_true.sum()),
        "device": str(device),
        "max_length": max_length,
        "scan_time_s": round(elapsed_s, 2),
        "ms_per_sample": round((elapsed_s / len(funcs)) * 1000.0, 2) if funcs else 0.0,
        "peak_rss_mb": round(peak_rss_bytes / (1024 ** 2), 1),
        "peak_vram_mb": peak_vram_mb,
        "at_model_threshold": metrics_cfg,
        "at_0_50_threshold": metrics_050,
    }


def format_eval_markdown(results: List[Dict[str, Any]]) -> str:
    lines = [
        "## PrimeVul Baseline Evaluation",
        "",
        "| Model | Split | Samples | MaxLen | Thresh | Precision | Recall | F1 | PR-AUC | FPR | Time (s) | ms/fn | Peak RAM (MB) |",
        "|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for r in results:
        m = r["at_model_threshold"]
        lines.append(
            f"| {r['model']} | {r['split']} | {r['samples']:,} | {r['max_length']} | "
            f"{m['threshold']:.2f} | {m['precision']:.4f} | {m['recall']:.4f} | "
            f"{m['f1']:.4f} | {m['pr_auc']:.4f} | {m['fpr']:.4f} | "
            f"{r['scan_time_s']:.2f} | {r['ms_per_sample']:.2f} | {r['peak_rss_mb']:.1f} |"
        )
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(description="Evaluate CodeBERT and GraphCodeBERT on PrimeVul.")
    parser.add_argument("--primevul-dir", type=Path, default=Path("data/primevul"))
    parser.add_argument("--models-dir", type=Path, default=Path("backend/models"))
    parser.add_argument("--splits", nargs="+", default=["valid", "test"])
    parser.add_argument("--batch-size", type=int, default=32)
    parser.add_argument("--max-samples", type=int, default=None, help="Optional cap per split for quick smoke tests.")
    parser.add_argument("--out-json", type=Path, default=None)
    args = parser.parse_args()

    models = [
        ("CodeBERT", args.models_dir / "codebert"),
        ("GraphCodeBERT", args.models_dir / "graphcodebert"),
    ]

    results: List[Dict[str, Any]] = []
    for split in args.splits:
        split_path = args.primevul_dir / f"primevul_{split}.jsonl"
        funcs, y_true = load_primevul_split(split_path, max_samples=args.max_samples)
        for model_name, model_path in models:
            print(f"[EVAL] {model_name} on PrimeVul {split} (n={len(funcs)})...", flush=True)
            res = evaluate_model_on_split(
                model_name=model_name,
                model_dir=model_path,
                funcs=funcs,
                y_true=y_true,
                split_name=split,
                batch_size=args.batch_size,
            )
            results.append(res)

    print("\n" + format_eval_markdown(results))

    if args.out_json:
        args.out_json.parent.mkdir(parents=True, exist_ok=True)
        with open(args.out_json, "w", encoding="utf-8") as f:
            json.dump(results, f, indent=2)


if __name__ == "__main__":
    main()
