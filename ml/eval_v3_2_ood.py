"""
Out-of-Distribution (OOD) Evaluation for CodeShield v3.2 Models
===============================================================
Tests a fine-tuned Qwen2.5-Coder-1.5B LoRA adapter on strictly unseen
`(vul_code, patch)` pairs from Zenodo (`data_Python.csv` / `data_JavaScript.csv`).

Reports:
  - ROC-AUC, PR-AUC, Precision, Recall, F1, FPR at locked threshold & T
  - Pairwise ranking accuracy: % of pairs where score(vuln) > score(patch)
"""

import argparse
import csv
import json
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Tuple

import numpy as np
import torch
from peft import PeftModel
from sklearn.metrics import (
    average_precision_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from transformers import AutoModelForSequenceClassification, AutoTokenizer

csv.field_size_limit(min(sys.maxsize, 2**31 - 1))


def sigmoid(x: np.ndarray) -> np.ndarray:
    return 1.0 / (1.0 + np.exp(-np.clip(x, -50.0, 50.0)))


def load_zenodo_pairs(csv_path: Path, max_pairs: int = 500) -> List[Tuple[str, str]]:
    pairs: List[Tuple[str, str]] = []
    seen = set()
    with open(csv_path, "r", encoding="utf-8", errors="ignore", newline="") as f:
        for row in csv.DictReader(f):
            vul = (row.get("vul_code") or "").strip()
            pat = (row.get("patch") or "").strip()
            if len(vul) < 20 or len(pat) < 20 or vul == pat:
                continue
            key = hash(vul[:200])
            if key in seen:
                continue
            seen.add(key)
            pairs.append((vul, pat))
            if len(pairs) >= max_pairs:
                break
    return pairs


def score_texts(model, tokenizer, texts: List[str], device: torch.device, max_length: int = 2048, batch_size: int = 4) -> np.ndarray:
    margins: List[float] = []
    with torch.no_grad():
        for i in range(0, len(texts), batch_size):
            batch = texts[i:i + batch_size]
            enc = tokenizer(
                batch,
                padding=True,
                truncation=True,
                max_length=max_length,
                return_tensors="pt",
            ).to(device)
            logits = model(**enc).logits.float()
            margins.extend((logits[:, 1] - logits[:, 0]).detach().cpu().tolist())
    return np.array(margins, dtype=np.float64)


def main():
    parser = argparse.ArgumentParser(description="OOD eval on Zenodo (vul_code, patch) pairs.")
    parser.add_argument("--language", choices=["python", "javascript", "java"], required=True)
    parser.add_argument("--adapter-dir", type=Path, required=True)
    parser.add_argument("--csv-path", type=Path, required=True)
    parser.add_argument("--thresholds-json", type=Path, default=Path("config/thresholds.json"))
    parser.add_argument("--model-name", type=str, default="Qwen/Qwen2.5-Coder-1.5B")
    parser.add_argument("--max-pairs", type=int, default=500)
    parser.add_argument("--max-length", type=int, default=2048)
    parser.add_argument("--batch-size", type=int, default=4)
    parser.add_argument("--out-dir", type=Path, default=Path("/kaggle/working/ood_reports"))
    args = parser.parse_args()

    cfg = json.loads(args.thresholds_json.read_text(encoding="utf-8")).get(args.language, {})
    T = float(cfg.get("temperature", 1.0))
    thresh = float(cfg.get("strict_threshold_fpr_2pct", cfg.get("default_warn_threshold", 0.5)))

    pairs = load_zenodo_pairs(args.csv_path, max_pairs=args.max_pairs)
    print(f"[OOD {args.language}] Loaded {len(pairs)} unseen (vul_code, patch) pairs from {args.csv_path.name}", flush=True)
    assert pairs, "No valid pairs loaded from CSV!"

    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    tokenizer = AutoTokenizer.from_pretrained(args.model_name, use_fast=True)
    if tokenizer.pad_token is None:
        tokenizer.pad_token = tokenizer.eos_token

    base = AutoModelForSequenceClassification.from_pretrained(
        args.model_name, num_labels=2, dtype=torch.float16 if device.type == "cuda" else torch.float32, attn_implementation="sdpa"
    )
    base.config.pad_token_id = tokenizer.pad_token_id
    model = PeftModel.from_pretrained(base, str(args.adapter_dir)).to(device)
    model.eval()

    t0 = time.perf_counter()
    vul_margins = score_texts(model, tokenizer, [p[0] for p in pairs], device, args.max_length, args.batch_size)
    pat_margins = score_texts(model, tokenizer, [p[1] for p in pairs], device, args.max_length, args.batch_size)
    elapsed_s = time.perf_counter() - t0

    y_true = np.array([1] * len(pairs) + [0] * len(pairs), dtype=np.int64)
    y_margin = np.concatenate([vul_margins, pat_margins])
    y_prob = sigmoid(y_margin / T)
    y_pred = (y_prob >= thresh).astype(np.int64)

    tn, fp, fn, tp = confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel()
    pair_acc = float(np.mean(vul_margins > pat_margins))

    report: Dict = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "language": args.language,
        "csv": str(args.csv_path),
        "pairs": len(pairs),
        "temperature": T,
        "threshold": thresh,
        "eval_time_s": round(elapsed_s, 2),
        "pair_ranking_acc": round(pair_acc, 4),
        "pr_auc": round(float(average_precision_score(y_true, y_prob)), 4),
        "roc_auc": round(float(roc_auc_score(y_true, y_prob)), 4),
        "precision": round(float(precision_score(y_true, y_pred, zero_division=0)), 4),
        "recall": round(float(recall_score(y_true, y_pred, zero_division=0)), 4),
        "f1": round(float(f1_score(y_true, y_pred, zero_division=0)), 4),
        "fpr": round(float(fp / (fp + tn)) if (fp + tn) else 0.0, 4),
        "tp": int(tp),
        "fp": int(fp),
        "tn": int(tn),
        "fn": int(fn),
    }

    args.out_dir.mkdir(parents=True, exist_ok=True)
    jpath = args.out_dir / f"ood_eval_{args.language}.json"
    mpath = args.out_dir / f"ood_eval_{args.language}.md"
    jpath.write_text(json.dumps(report, indent=2), encoding="utf-8")

    md = (
        f"# CodeShield v3.2 OOD Evaluation — `{args.language}`\n"
        f"_Generated: {report['generated_at']}_\n\n"
        f"- **Dataset:** `{args.csv_path.name}` (`{report['pairs']}` unseen vuln/patch pairs)\n"
        f"- **Locked `T` / threshold:** `{T}` / `{thresh}`\n"
        f"- **Pairwise Ranking Acc (`score(vuln) > score(patch)`):** **`{report['pair_ranking_acc']:.2%}`**\n"
        f"- **PR-AUC:** `{report['pr_auc']:.4f}` | **ROC-AUC:** `{report['roc_auc']:.4f}`\n"
        f"- **Precision:** `{report['precision']:.4f}` | **Recall:** `{report['recall']:.4f}` | **F1:** `{report['f1']:.4f}` | **FPR:** `{report['fpr']:.4f}` (`TP={tp}, FP={fp}`)\n"
        f"- **Time:** `{report['eval_time_s']}s`\n"
    )
    mpath.write_text(md, encoding="utf-8")
    print("\n" + md)
    print(f"Saved {jpath} and {mpath}")


if __name__ == "__main__":
    main()
