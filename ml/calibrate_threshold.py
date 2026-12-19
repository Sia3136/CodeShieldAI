"""
Temperature Scaling & Threshold Tuning for CodeShield v2.4
==========================================================
Evaluates a saved Qwen2.5-Coder-1.5B LoRA adapter on the validation split
(zero retraining!), collects raw logits, max-pools to function level, fits
a single scalar temperature T to minimize NLL, and sweeps thresholds to report:
  - Optimal F1 operating point
  - Operating points at FPR <= 5%, <= 2%, and <= 1%
  - Calibration quality (ECE) before vs after temperature scaling

Saves reports/v2_4_calibration_v2_3.{json,md}.
"""

import argparse
import json
import time
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Tuple

import numpy as np
import torch
from datasets import load_from_disk
from peft import PeftModel
from scipy.optimize import minimize_scalar
from sklearn.metrics import (
    average_precision_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from torch.utils.data import DataLoader
from transformers import AutoModelForSequenceClassification, AutoTokenizer


def make_collate_fn(pad_token_id: int):
    def collate_fn(batch: List[Dict[str, Any]]) -> Dict[str, torch.Tensor]:
        max_len = max(len(x["input_ids"]) for x in batch)
        input_ids = torch.full((len(batch), max_len), pad_token_id, dtype=torch.long)
        attention_mask = torch.zeros((len(batch), max_len), dtype=torch.long)
        labels = torch.tensor([int(x["label"]) for x in batch], dtype=torch.long)
        func_indices = torch.tensor([int(x["func_index"]) for x in batch], dtype=torch.long)
        for i, item in enumerate(batch):
            seq = item["input_ids"]
            input_ids[i, :len(seq)] = torch.tensor(seq, dtype=torch.long)
            attention_mask[i, :len(seq)] = 1
        return {
            "input_ids": input_ids,
            "attention_mask": attention_mask,
            "labels": labels,
            "func_index": func_indices,
        }
    return collate_fn


def sigmoid(x: np.ndarray) -> np.ndarray:
    return 1.0 / (1.0 + np.exp(-np.clip(x, -50.0, 50.0)))


def expected_calibration_error(y_true: np.ndarray, y_prob: np.ndarray, n_bins: int = 15) -> float:
    bins = np.linspace(0.0, 1.0, n_bins + 1)
    ece = 0.0
    n = len(y_true)
    for i in range(n_bins):
        lo, hi = bins[i], bins[i + 1]
        mask = (y_prob >= lo) & (y_prob < hi if i < n_bins - 1 else y_prob <= hi)
        if mask.sum() == 0:
            continue
        acc = y_true[mask].mean()
        conf = y_prob[mask].mean()
        ece += (mask.sum() / n) * abs(acc - conf)
    return float(ece)


def fit_temperature(logit_margins: np.ndarray, y_true: np.ndarray) -> float:
    """Fit T > 0 minimizing binary NLL on logit margin (logit_1 - logit_0)."""
    def nll(t: float) -> float:
        p = np.clip(sigmoid(logit_margins / t), 1e-7, 1.0 - 1e-7)
        return float(-np.mean(y_true * np.log(p) + (1 - y_true) * np.log(1 - p)))

    res = minimize_scalar(nll, bounds=(0.1, 10.0), method="bounded")
    return float(res.x)


def metrics_at_threshold(y_true: np.ndarray, y_prob: np.ndarray, threshold: float) -> Dict[str, Any]:
    y_pred = (y_prob >= threshold).astype(np.int64)
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel()
    fpr = float(fp / (fp + tn)) if (fp + tn) > 0 else 0.0
    return {
        "threshold": round(float(threshold), 4),
        "precision": round(float(precision_score(y_true, y_pred, zero_division=0)), 4),
        "recall": round(float(recall_score(y_true, y_pred, zero_division=0)), 4),
        "f1": round(float(f1_score(y_true, y_pred, zero_division=0)), 4),
        "fpr": round(fpr, 4),
        "tp": int(tp),
        "fp": int(fp),
        "tn": int(tn),
        "fn": int(fn),
    }


def max_pool_logit_margins(
    func_indices: List[int],
    labels: List[int],
    margins: List[float],
) -> Tuple[np.ndarray, np.ndarray]:
    """Max-pool logit margins (logit_1 - logit_0) per function."""
    fn_margin: Dict[int, float] = {}
    fn_label: Dict[int, int] = {}
    for fi, lbl, m in zip(func_indices, labels, margins):
        if fi not in fn_margin or m > fn_margin[fi]:
            fn_margin[fi] = float(m)
        fn_label[fi] = int(lbl)
    keys = sorted(fn_label.keys())
    y_true = np.array([fn_label[k] for k in keys], dtype=np.int64)
    y_margin = np.array([fn_margin[k] for k in keys], dtype=np.float64)
    return y_true, y_margin


def main():
    parser = argparse.ArgumentParser(description="Temperature scaling & threshold tuning for v2.4.")
    parser.add_argument("--tokenized-dir", type=Path, required=True)
    parser.add_argument("--adapter-dir", type=Path, required=True)
    parser.add_argument("--model-name", type=str, default="Qwen/Qwen2.5-Coder-1.5B")
    parser.add_argument("--split", type=str, default="valid")
    parser.add_argument("--batch-size", type=int, default=8)
    parser.add_argument("--max-samples", type=int, default=0)
    parser.add_argument("--out-dir", type=Path, default=Path("/kaggle/working/reports"))
    args = parser.parse_args()

    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    tokenizer = AutoTokenizer.from_pretrained(args.model_name, use_fast=True)
    if tokenizer.pad_token is None:
        tokenizer.pad_token = tokenizer.eos_token

    ds = load_from_disk(str(args.tokenized_dir))[args.split]
    if args.max_samples > 0 and len(ds) > args.max_samples:
        ds = ds.shuffle(seed=42, keep_in_memory=True).select(range(args.max_samples), keep_in_memory=True)

    # Sort indices by length for faster inference
    lengths = [len(x["input_ids"]) for x in ds]
    order = np.argsort(lengths).tolist()
    ds = ds.select(order, keep_in_memory=True)

    loader = DataLoader(ds, batch_size=args.batch_size, shuffle=False, collate_fn=make_collate_fn(tokenizer.pad_token_id), num_workers=2)

    print(f"[CALIBRATE] Loading {args.model_name} + adapter {args.adapter_dir} on {device}...", flush=True)
    base = AutoModelForSequenceClassification.from_pretrained(
        args.model_name,
        num_labels=2,
        dtype=torch.float16,
        attn_implementation="sdpa",
    )
    base.config.pad_token_id = tokenizer.pad_token_id
    model = PeftModel.from_pretrained(base, str(args.adapter_dir)).to(device)
    model.eval()

    all_fi: List[int] = []
    all_lbl: List[int] = []
    all_margin: List[float] = []
    t0 = time.perf_counter()

    with torch.no_grad():
        for batch in loader:
            logits = model(
                input_ids=batch["input_ids"].to(device),
                attention_mask=batch["attention_mask"].to(device),
            ).logits.float()
            margin = (logits[:, 1] - logits[:, 0]).detach().cpu().tolist()
            all_fi.extend(batch["func_index"].tolist())
            all_lbl.extend(batch["labels"].tolist())
            all_margin.extend(margin)

    elapsed_s = time.perf_counter() - t0
    y_true, y_margin = max_pool_logit_margins(all_fi, all_lbl, all_margin)
    raw_probs = sigmoid(y_margin)

    # Fit scalar temperature T on raw margins
    T = fit_temperature(y_margin, y_true)
    cal_probs = sigmoid(y_margin / T)

    ece_raw = expected_calibration_error(y_true, raw_probs)
    ece_cal = expected_calibration_error(y_true, cal_probs)
    pr_auc = float(average_precision_score(y_true, cal_probs))
    roc_auc = float(roc_auc_score(y_true, cal_probs))

    # Threshold sweep on calibrated probabilities
    thresholds = np.linspace(0.01, 0.99, 197)
    sweep = [metrics_at_threshold(y_true, cal_probs, t) for t in thresholds]
    best_f1 = max(sweep, key=lambda r: r["f1"])
    raw_050 = metrics_at_threshold(y_true, raw_probs, 0.50)

    def best_at_max_fpr(max_fpr: float):
        eligible = [r for r in sweep if r["fpr"] <= max_fpr]
        return max(eligible, key=lambda r: r["recall"]) if eligible else None

    report = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "split": args.split,
        "functions": int(len(y_true)),
        "vulnerable": int(y_true.sum()),
        "eval_time_s": round(elapsed_s, 2),
        "temperature": round(T, 4),
        "ece_before": round(ece_raw, 4),
        "ece_after": round(ece_cal, 4),
        "pr_auc": round(pr_auc, 4),
        "roc_auc": round(roc_auc, 4),
        "raw_at_0_50": raw_050,
        "calibrated_best_f1": best_f1,
        "calibrated_fpr_le_5pct": best_at_max_fpr(0.05),
        "calibrated_fpr_le_2pct": best_at_max_fpr(0.02),
        "calibrated_fpr_le_1pct": best_at_max_fpr(0.01),
    }

    args.out_dir.mkdir(parents=True, exist_ok=True)
    json_path = args.out_dir / "v2_4_calibration_v2_3.json"
    md_path = args.out_dir / "v2_4_calibration_v2_3.md"
    json_path.write_text(json.dumps(report, indent=2), encoding="utf-8")

    rows_md = [
        ("Raw (`t = 0.50`)", raw_050),
        ("Calibrated Best F1", best_f1),
        ("Calibrated `FPR <= 5%`", report["calibrated_fpr_le_5pct"]),
        ("Calibrated `FPR <= 2%`", report["calibrated_fpr_le_2pct"]),
        ("Calibrated `FPR <= 1%`", report["calibrated_fpr_le_1pct"]),
    ]
    md_lines = [
        "# CodeShield v2.4.0 — Temperature Scaling & Threshold Tuning (`v2.3` Adapter)",
        f"_Generated: {report['generated_at']}_",
        "",
        f"- **Split:** `{args.split}` (`{report['functions']:,}` functions, `{report['vulnerable']:,}` vulnerable)",
        f"- **Temperature `T`:** `{report['temperature']:.4f}`",
        f"- **ECE (Calibration Error):** `{report['ece_before']:.4f}` → **`{report['ece_after']:.4f}`**",
        f"- **PR-AUC:** `{report['pr_auc']:.4f}` | **ROC-AUC:** `{report['roc_auc']:.4f}` | **Eval time:** `{report['eval_time_s']:.1f}s`",
        "",
        "| Operating Point | Threshold | Precision | Recall | F1 | FPR | TP | FP |",
        "|---|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for label, r in rows_md:
        if r is None:
            continue
        md_lines.append(
            f"| {label} | {r['threshold']:.4f} | {r['precision']:.4f} | {r['recall']:.4f} | "
            f"**{r['f1']:.4f}** | {r['fpr']:.4f} | {r['tp']:,} | {r['fp']:,} |"
        )
    md_text = "\n".join(md_lines) + "\n"
    md_path.write_text(md_text, encoding="utf-8")
    print("\n" + md_text)
    print(f"Saved {json_path} and {md_path}")


if __name__ == "__main__":
    main()
