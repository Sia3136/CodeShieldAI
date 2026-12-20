"""
Final v2.4 Evaluation: Calibrate on `valid`, Lock Thresholds, Evaluate `test` ONCE
=================================================================================
1. Loads the winning v2.4.2 (1:5 ratio) Qwen2.5-Coder-1.5B LoRA adapter.
2. Evaluates `valid.jsonl`, fits temperature T minimizing NLL, and locks:
     - Best-F1 threshold
     - FPR <= 5%, <= 2%, <= 1% thresholds
3. Evaluates `test.jsonl` ONCE using the *locked* T and thresholds from `valid`.
   (Zero tuning or peeking on `test`.)
4. Saves `reports/v2_4_final_eval.{json,md}` with full comparison vs v2.0 baseline.
"""

import argparse
import json
import time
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


def ece_score(y_true: np.ndarray, y_prob: np.ndarray, n_bins: int = 15) -> float:
    bins = np.linspace(0.0, 1.0, n_bins + 1)
    ece = 0.0
    n = len(y_true)
    for i in range(n_bins):
        lo, hi = bins[i], bins[i + 1]
        mask = (y_prob >= lo) & (y_prob < hi if i < n_bins - 1 else y_prob <= hi)
        if mask.sum() == 0:
            continue
        ece += (mask.sum() / n) * abs(y_true[mask].mean() - y_prob[mask].mean())
    return float(ece)


def fit_temperature(margins: np.ndarray, y_true: np.ndarray) -> float:
    def nll(t: float) -> float:
        p = np.clip(sigmoid(margins / t), 1e-7, 1.0 - 1e-7)
        return float(-np.mean(y_true * np.log(p) + (1 - y_true) * np.log(1 - p)))
    return float(minimize_scalar(nll, bounds=(0.1, 10.0), method="bounded").x)


def metrics_at(y_true: np.ndarray, y_prob: np.ndarray, threshold: float) -> Dict[str, Any]:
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


def score_split(model, tokenizer, tok_dir: Path, split: str, device: torch.device, batch_size: int) -> Tuple[np.ndarray, np.ndarray, float]:
    ds = load_from_disk(str(tok_dir))[split]
    lengths = [len(x["input_ids"]) for x in ds]
    order = np.argsort(lengths).tolist()
    ds = ds.select(order, keep_in_memory=True)
    loader = DataLoader(ds, batch_size=batch_size, shuffle=False, collate_fn=make_collate_fn(tokenizer.pad_token_id), num_workers=2)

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
    fn_margin: Dict[int, float] = {}
    fn_label: Dict[int, int] = {}
    for fi, lbl, m in zip(all_fi, all_lbl, all_margin):
        if fi not in fn_margin or m > fn_margin[fi]:
            fn_margin[fi] = float(m)
        fn_label[fi] = int(lbl)

    keys = sorted(fn_label.keys())
    y_true = np.array([fn_label[k] for k in keys], dtype=np.int64)
    y_margin = np.array([fn_margin[k] for k in keys], dtype=np.float64)
    return y_true, y_margin, elapsed_s


def main():
    parser = argparse.ArgumentParser(description="Calibrate winner on valid and evaluate test ONCE.")
    parser.add_argument("--valid-tok-dir", type=Path, required=True)
    parser.add_argument("--test-tok-dir", type=Path, required=True)
    parser.add_argument("--adapter-dir", type=Path, required=True)
    parser.add_argument("--model-name", type=str, default="Qwen/Qwen2.5-Coder-1.5B")
    parser.add_argument("--batch-size", type=int, default=8)
    parser.add_argument("--out-dir", type=Path, default=Path("/kaggle/working/reports"))
    args = parser.parse_args()

    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    tokenizer = AutoTokenizer.from_pretrained(args.model_name, use_fast=True)
    if tokenizer.pad_token is None:
        tokenizer.pad_token = tokenizer.eos_token

    print(f"[FINAL EVAL] Loading {args.model_name} + {args.adapter_dir} on {device}...", flush=True)
    base = AutoModelForSequenceClassification.from_pretrained(
        args.model_name, num_labels=2, dtype=torch.float16, attn_implementation="sdpa"
    )
    base.config.pad_token_id = tokenizer.pad_token_id
    model = PeftModel.from_pretrained(base, str(args.adapter_dir)).to(device)
    model.eval()

    print("[1/2] Scoring valid.jsonl to fit T and lock thresholds...", flush=True)
    yv, mv, tv = score_split(model, tokenizer, args.valid_tok_dir, "valid", device, args.batch_size)
    T = fit_temperature(mv, yv)
    pv_raw = sigmoid(mv)
    pv_cal = sigmoid(mv / T)

    grid = np.linspace(0.01, 0.99, 197)
    val_sweep = [metrics_at(yv, pv_cal, t) for t in grid]
    val_best_f1 = max(val_sweep, key=lambda r: r["f1"])

    def lock_at_max_fpr(max_fpr: float):
        cand = [r for r in val_sweep if r["fpr"] <= max_fpr]
        return max(cand, key=lambda r: r["recall"]) if cand else None

    val_fpr5 = lock_at_max_fpr(0.05)
    val_fpr2 = lock_at_max_fpr(0.02)
    val_fpr1 = lock_at_max_fpr(0.01)

    locked_thresholds = {
        "raw_0_50": 0.50,
        "best_f1": val_best_f1["threshold"],
        "fpr_le_5pct": val_fpr5["threshold"] if val_fpr5 else None,
        "fpr_le_2pct": val_fpr2["threshold"] if val_fpr2 else None,
        "fpr_le_1pct": val_fpr1["threshold"] if val_fpr1 else None,
    }

    print(f"[2/2] Evaluating test.jsonl ONCE with locked T={T:.4f} & valid thresholds...", flush=True)
    yt, mt, tt = score_split(model, tokenizer, args.test_tok_dir, "test", device, args.batch_size)
    pt_raw = sigmoid(mt)
    pt_cal = sigmoid(mt / T)

    test_results = {
        "raw_0_50": metrics_at(yt, pt_raw, 0.50),
        "best_f1": metrics_at(yt, pt_cal, locked_thresholds["best_f1"]),
        "fpr_le_5pct": metrics_at(yt, pt_cal, locked_thresholds["fpr_le_5pct"]) if locked_thresholds["fpr_le_5pct"] else None,
        "fpr_le_2pct": metrics_at(yt, pt_cal, locked_thresholds["fpr_le_2pct"]) if locked_thresholds["fpr_le_2pct"] else None,
        "fpr_le_1pct": metrics_at(yt, pt_cal, locked_thresholds["fpr_le_1pct"]) if locked_thresholds["fpr_le_1pct"] else None,
    }

    report = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "adapter_dir": str(args.adapter_dir),
        "model_name": args.model_name,
        "temperature": round(T, 4),
        "locked_thresholds_from_valid": locked_thresholds,
        "valid": {
            "functions": int(len(yv)),
            "vulnerable": int(yv.sum()),
            "eval_time_s": round(tv, 2),
            "ece_raw": round(ece_score(yv, pv_raw), 4),
            "ece_cal": round(ece_score(yv, pv_cal), 4),
            "pr_auc": round(float(average_precision_score(yv, pv_cal)), 4),
            "roc_auc": round(float(roc_auc_score(yv, pv_cal)), 4),
            "raw_0_50": metrics_at(yv, pv_raw, 0.50),
            "best_f1": val_best_f1,
            "fpr_le_5pct": val_fpr5,
            "fpr_le_2pct": val_fpr2,
            "fpr_le_1pct": val_fpr1,
        },
        "test": {
            "functions": int(len(yt)),
            "vulnerable": int(yt.sum()),
            "eval_time_s": round(tt, 2),
            "ece_raw": round(ece_score(yt, pt_raw), 4),
            "ece_cal": round(ece_score(yt, pt_cal), 4),
            "pr_auc": round(float(average_precision_score(yt, pt_cal)), 4),
            "roc_auc": round(float(roc_auc_score(yt, pt_cal)), 4),
            **test_results,
        },
        "calibration_params_for_v2_5": {
            "temperature": round(T, 4),
            "default_warn_threshold": locked_thresholds["best_f1"],
            "strict_threshold_fpr_2pct": locked_thresholds["fpr_le_2pct"],
        },
    }

    args.out_dir.mkdir(parents=True, exist_ok=True)
    json_path = args.out_dir / "v2_4_final_eval.json"
    md_path = args.out_dir / "v2_4_final_eval.md"
    json_path.write_text(json.dumps(report, indent=2), encoding="utf-8")

    md_lines = [
        "# CodeShield v2.4 — Final Unbiased Evaluation (`1:5` Winner vs v2.0 Baseline)",
        f"_Generated: {report['generated_at']}_",
        "",
        f"- **Locked Temperature `T` (fit on `valid`):** `{report['temperature']:.4f}`",
        f"- **`valid` (`{report['valid']['functions']:,}` fn, `{report['valid']['vulnerable']:,}` vuln):** `PR-AUC = {report['valid']['pr_auc']:.4f}` | `ROC-AUC = {report['valid']['roc_auc']:.4f}` | `ECE: {report['valid']['ece_raw']:.4f} -> {report['valid']['ece_cal']:.4f}`",
        f"- **`test` (`{report['test']['functions']:,}` fn, `{report['test']['vulnerable']:,}` vuln):** **`PR-AUC = {report['test']['pr_auc']:.4f}`** | **`ROC-AUC = {report['test']['roc_auc']:.4f}`** | `ECE: {report['test']['ece_raw']:.4f} -> {report['test']['ece_cal']:.4f}`",
        "",
        "## Test Set Comparison (Locked Thresholds from `valid`)",
        "",
        "| Model / Operating Point | Threshold | Precision | Recall | F1 | PR-AUC | FPR | TP | FP |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|",
        "| CodeBERT (`v2.0` baseline) | 0.8500 | 0.0444 | 0.9672 | 0.0849 | 0.1163 | 0.4713 | — | — |",
        "| GraphCodeBERT (`v2.0` baseline) | 0.8500 | 0.0490 | 0.9490 | 0.0931 | 0.1141 | 0.4174 | — | — |",
    ]
    for label, key in [
        ("Qwen v2.4.2 Raw (`t = 0.50`)", "raw_0_50"),
        ("Qwen v2.4.2 Calibrated (Best-F1 lock)", "best_f1"),
        ("Qwen v2.4.2 Calibrated (`FPR <= 5%` lock)", "fpr_le_5pct"),
        ("Qwen v2.4.2 Calibrated (`FPR <= 2%` lock)", "fpr_le_2pct"),
        ("Qwen v2.4.2 Calibrated (`FPR <= 1%` lock)", "fpr_le_1pct"),
    ]:
        r = report["test"][key]
        if r is None:
            continue
        md_lines.append(
            f"| **{label}** | {r['threshold']:.4f} | {r['precision']:.4f} | {r['recall']:.4f} | "
            f"**{r['f1']:.4f}** | {report['test']['pr_auc']:.4f} | {r['fpr']:.4f} | {r['tp']:,} | {r['fp']:,} |"
        )
    md_text = "\n".join(md_lines) + "\n"
    md_path.write_text(md_text, encoding="utf-8")
    print("\n" + md_text)
    print(f"Saved {json_path} and {md_path}")


if __name__ == "__main__":
    main()
