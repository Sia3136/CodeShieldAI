"""
FP-Triage Threshold Calibrator (CodeShield v4.5)
================================================
Loads a trained `Qwen2.5-Coder-0.5B` FP-triage adapter (or exported ONNX) and:
  1. Scores `data/fp_triage_v4_4/valid.jsonl`
  2. Picks the safest threshold that preserves **recall >= target_recall** (default 0.90)
     so real vulnerabilities are rarely downgraded while slashing false positives!
  3. Reports unseen `data/fp_triage_v4_4/test.jsonl` ROC-AUC, PR-AUC, FP reduction %,
     and TP recall, writing `reports/v4_4_fp_triage_eval.{json,md}`.

Usage:
    python ml/calibrate_fp_triage.py --adapter-dir models/fp_triage_v4_4/best_adapter
"""

import argparse
import json
from pathlib import Path
from typing import Dict, List, Tuple

import numpy as np


def _load_jsonl(path: Path) -> List[Dict]:
    with path.open("r", encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]


def pick_threshold_for_recall(labels: np.ndarray, probs: np.ndarray, min_recall: float = 0.90) -> Dict:
    best = {"threshold": 0.05, "recall": 1.0, "fp_reduction": 0.0, "precision": float(labels.mean())}
    for t in np.linspace(0.05, 0.95, 181):
        preds = (probs >= t).astype(int)
        tp = int(((preds == 1) & (labels == 1)).sum())
        fn = int(((preds == 0) & (labels == 1)).sum())
        fp = int(((preds == 1) & (labels == 0)).sum())
        tn = int(((preds == 0) & (labels == 0)).sum())
        rec = tp / max(1, tp + fn)
        fp_red = tn / max(1, fp + tn)
        prec = tp / max(1, tp + fp)
        if rec >= min_recall and fp_red >= best["fp_reduction"]:
            best = {
                "threshold": round(float(t), 4),
                "recall": round(float(rec), 4),
                "fp_reduction": round(float(fp_red), 4),
                "precision": round(float(prec), 4),
            }
    return best


def eval_at_threshold(labels: np.ndarray, probs: np.ndarray, threshold: float) -> Dict:
    from sklearn.metrics import average_precision_score, f1_score, roc_auc_score
    preds = (probs >= threshold).astype(int)
    tp = int(((preds == 1) & (labels == 1)).sum())
    fn = int(((preds == 0) & (labels == 1)).sum())
    fp = int(((preds == 1) & (labels == 0)).sum())
    tn = int(((preds == 0) & (labels == 0)).sum())
    return {
        "threshold": round(float(threshold), 4),
        "roc_auc": round(float(roc_auc_score(labels, probs)), 4),
        "pr_auc": round(float(average_precision_score(labels, probs)), 4),
        "f1": round(float(f1_score(labels, preds, zero_division=0)), 4),
        "recall": round(tp / max(1, tp + fn), 4),
        "precision": round(tp / max(1, tp + fp), 4),
        "fp_reduction": round(tn / max(1, fp + tn), 4),
        "tp": tp, "fn": fn, "fp": fp, "tn": tn,
    }


def _score_with_onnx(onnx_dir: Path, texts: List[str], max_len: int = 768, label: str = "") -> np.ndarray:
    import os
    import time
    import onnxruntime as ort
    from tokenizers import Tokenizer

    tok = Tokenizer.from_file(str(onnx_dir / "tokenizer" / "tokenizer.json"))
    tok.enable_truncation(max_length=max_len)
    opts = ort.SessionOptions()
    opts.graph_optimization_level = ort.GraphOptimizationLevel.ORT_ENABLE_ALL
    opts.intra_op_num_threads = max(1, min(8, os.cpu_count() or 4))
    sess = ort.InferenceSession(str(onnx_dir / "model_int8_wo.onnx"), sess_options=opts, providers=["CPUExecutionProvider"])
    probs = []
    t0 = time.time()
    n = len(texts)
    for idx, txt in enumerate(texts, 1):
        enc = tok.encode(txt)
        ids = np.array([enc.ids], dtype=np.int64)
        mask = np.array([enc.attention_mask], dtype=np.int64)
        logits = sess.run(None, {"input_ids": ids, "attention_mask": mask})[0]
        margin = float(logits[0, 1] - logits[0, 0])
        probs.append(float(1.0 / (1.0 + np.exp(-max(-50.0, min(50.0, margin))))))
        if idx % 100 == 0 or idx == n:
            elapsed = time.time() - t0
            rate = elapsed / idx
            print(f"[{label}] {idx}/{n} ({elapsed:.1f}s elapsed, {rate:.2f}s/sample, ETA {(n - idx) * rate / 60:.1f}m)", flush=True)
    return np.array(probs, dtype=np.float32)


def main():
    parser = argparse.ArgumentParser(description="Calibrate FP-triage reranker threshold on valid and evaluate test.")
    parser.add_argument("--onnx-dir", type=Path, required=True)
    parser.add_argument("--data-dir", type=Path, default=Path("data/fp_triage_v4_4"))
    parser.add_argument("--min-recall", type=float, default=0.90)
    parser.add_argument("--max-samples", type=int, default=0, help="Optional cap per split (0 = full split).")
    parser.add_argument("--out-dir", type=Path, default=Path("reports"))
    args = parser.parse_args()

    valid_rows = _load_jsonl(args.data_dir / "valid.jsonl")
    test_rows = _load_jsonl(args.data_dir / "test.jsonl")
    if args.max_samples > 0:
        valid_rows = valid_rows[:args.max_samples]
        test_rows = test_rows[:args.max_samples]

    y_val = np.array([r["label"] for r in valid_rows], dtype=np.int32)
    p_val = _score_with_onnx(args.onnx_dir, [r["text"] for r in valid_rows], label="valid")
    locked = pick_threshold_for_recall(y_val, p_val, min_recall=args.min_recall)

    y_test = np.array([r["label"] for r in test_rows], dtype=np.int32)
    p_test = _score_with_onnx(args.onnx_dir, [r["text"] for r in test_rows], label="test")
    test_metrics = eval_at_threshold(y_test, p_test, locked["threshold"])

    report = {"valid_locked": locked, "test": test_metrics, "min_recall_target": args.min_recall}
    args.out_dir.mkdir(parents=True, exist_ok=True)
    (args.out_dir / "v4_4_fp_triage_eval.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    md = (
        "# CodeShield v4.4 — FP-Triage Reranker Evaluation\n\n"
        f"- **Locked threshold (valid recall ≥ {args.min_recall:.0%}):** `{locked['threshold']}`\n"
        f"- **Unseen Test:** `ROC-AUC={test_metrics['roc_auc']}` · `PR-AUC={test_metrics['pr_auc']}` · "
        f"`F1={test_metrics['f1']}` · `Recall={test_metrics['recall']}` · **`FP Reduction={test_metrics['fp_reduction']:.1%}`**\n"
    )
    (args.out_dir / "v4_4_fp_triage_eval.md").write_text(md, encoding="utf-8")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
