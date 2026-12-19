"""
Pairwise Ranking Loss LoRA Trainer for CodeShield v2.4
======================================================
Fine-tunes Qwen2.5-Coder-1.5B (optionally initialized from the v2.3 best adapter)
on PrimeVul's clean (vulnerable, patched) commit pairs (`train_paired.jsonl`).

Loss per pair:
  L = CE(vuln, 1) + CE(patched, 0) + lambda_rank * softplus(margin - (s_vuln - s_patched))
where s = logit_1 - logit_0.

Why this helps:
  Directly teaches the model the *exact bug-fix delta* between two nearly identical
  functions — crushing spurious shortcuts like "longer code = vulnerable".
"""

import argparse
import json
import math
import time
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

import numpy as np
import torch
import torch.nn as nn
import torch.nn.functional as F
from accelerate import Accelerator
from accelerate.utils import set_seed
from datasets import load_from_disk
from peft import LoraConfig, PeftModel, get_peft_model
from sklearn.metrics import (
    average_precision_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from torch.utils.data import DataLoader, Dataset
from transformers import (
    AutoModelForSequenceClassification,
    AutoTokenizer,
    get_cosine_schedule_with_warmup,
)


class PairedCodeDataset(Dataset):
    """Stores pre-tokenized (vuln_ids, safe_ids) pairs truncated safely at max_length."""

    def __init__(self, jsonl_path: Path, tokenizer, max_length: int = 2048):
        self.items: List[Dict[str, Any]] = []
        eos = [tokenizer.eos_token_id] if tokenizer.eos_token_id is not None else []
        bos = [tokenizer.bos_token_id] if tokenizer.bos_token_id is not None else []
        content_cap = max_length - len(bos) - len(eos)

        with open(jsonl_path, "r", encoding="utf-8") as f:
            for line in f:
                if not line.strip():
                    continue
                row = json.loads(line)
                v_ids = tokenizer(row["vuln_func"], add_special_tokens=False, truncation=True, max_length=content_cap)["input_ids"]
                s_ids = tokenizer(row["safe_func"], add_special_tokens=False, truncation=True, max_length=content_cap)["input_ids"]
                self.items.append({"vuln_ids": bos + v_ids + eos, "safe_ids": bos + s_ids + eos})

    def __len__(self) -> int:
        return len(self.items)

    def __getitem__(self, idx: int) -> Dict[str, Any]:
        return self.items[idx]


def make_pair_collate(pad_id: int):
    def collate_fn(batch: List[Dict[str, Any]]) -> Dict[str, torch.Tensor]:
        all_seqs = [x["vuln_ids"] for x in batch] + [x["safe_ids"] for x in batch]
        max_len = max(len(s) for s in all_seqs)
        n = len(batch)
        input_ids = torch.full((2 * n, max_len), pad_id, dtype=torch.long)
        attn_mask = torch.zeros((2 * n, max_len), dtype=torch.long)
        for i, seq in enumerate(all_seqs):
            input_ids[i, :len(seq)] = torch.tensor(seq, dtype=torch.long)
            attn_mask[i, :len(seq)] = 1
        return {"input_ids": input_ids, "attention_mask": attn_mask, "n_pairs": n}
    return collate_fn


def make_val_collate(pad_id: int):
    def collate_fn(batch: List[Dict[str, Any]]) -> Dict[str, torch.Tensor]:
        max_len = max(len(x["input_ids"]) for x in batch)
        input_ids = torch.full((len(batch), max_len), pad_id, dtype=torch.long)
        attn_mask = torch.zeros((len(batch), max_len), dtype=torch.long)
        labels = torch.tensor([int(x["label"]) for x in batch], dtype=torch.long)
        fi = torch.tensor([int(x["func_index"]) for x in batch], dtype=torch.long)
        for i, item in enumerate(batch):
            seq = item["input_ids"]
            input_ids[i, :len(seq)] = torch.tensor(seq, dtype=torch.long)
            attn_mask[i, :len(seq)] = 1
        return {"input_ids": input_ids, "attention_mask": attn_mask, "labels": labels, "func_index": fi}
    return collate_fn


def evaluate(model, val_loader: DataLoader, accelerator: Accelerator) -> Dict[str, Any]:
    model.eval()
    all_fi, all_lbl, all_margin = [], [], []
    with torch.no_grad():
        for batch in val_loader:
            logits = model(
                input_ids=batch["input_ids"],
                attention_mask=batch["attention_mask"],
            ).logits.float()
            margin = logits[:, 1] - logits[:, 0]
            all_fi.extend(accelerator.gather_for_metrics(batch["func_index"]).detach().cpu().tolist())
            all_lbl.extend(accelerator.gather_for_metrics(batch["labels"]).detach().cpu().tolist())
            all_margin.extend(accelerator.gather_for_metrics(margin).detach().cpu().tolist())
    model.train()

    fn_m: Dict[int, float] = {}
    fn_y: Dict[int, int] = {}
    for fi, y, m in zip(all_fi, all_lbl, all_margin):
        if fi not in fn_m or m > fn_m[fi]:
            fn_m[fi] = float(m)
        fn_y[fi] = int(y)

    keys = sorted(fn_y.keys())
    y_true = np.array([fn_y[k] for k in keys], dtype=np.int64)
    y_prob = 1.0 / (1.0 + np.exp(-np.clip(np.array([fn_m[k] for k in keys]), -50.0, 50.0)))
    pr_auc = float(average_precision_score(y_true, y_prob)) if y_true.sum() > 0 else 0.0
    roc_auc = float(roc_auc_score(y_true, y_prob)) if len(np.unique(y_true)) == 2 else 0.0

    # Report best F1 across thresholds on valid
    best = {"f1": 0.0, "threshold": 0.5, "precision": 0.0, "recall": 0.0, "fpr": 0.0}
    for t in np.linspace(0.10, 0.95, 35):
        yp = (y_prob >= t).astype(np.int64)
        f1 = float(f1_score(y_true, yp, zero_division=0))
        if f1 > best["f1"]:
            tn, fp, fn, tp = confusion_matrix(y_true, yp, labels=[0, 1]).ravel()
            best = {
                "f1": round(f1, 4),
                "threshold": round(float(t), 3),
                "precision": round(float(precision_score(y_true, yp, zero_division=0)), 4),
                "recall": round(float(recall_score(y_true, yp, zero_division=0)), 4),
                "fpr": round(float(fp / (fp + tn)) if (fp + tn) > 0 else 0.0, 4),
            }
    return {
        "functions": len(keys),
        "vulnerable": int(y_true.sum()),
        "pr_auc": round(pr_auc, 4),
        "roc_auc": round(roc_auc, 4),
        "best_f1": best,
    }


def main():
    parser = argparse.ArgumentParser(description="Pairwise ranking loss LoRA training for v2.4.")
    parser.add_argument("--paired-jsonl", type=Path, required=True)
    parser.add_argument("--tokenized-val-dir", type=Path, required=True)
    parser.add_argument("--init-adapter", type=Path, default=None, help="Optional v2.3 adapter to continue from.")
    parser.add_argument("--model-name", type=str, default="Qwen/Qwen2.5-Coder-1.5B")
    parser.add_argument("--out-dir", type=Path, default=Path("/kaggle/working/qwen_v2_4_paired"))
    parser.add_argument("--max-length", type=int, default=2048)
    parser.add_argument("--epochs", type=int, default=2)
    parser.add_argument("--pair-batch-size", type=int, default=1, help="Pairs per GPU (2*n seqs per forward).")
    parser.add_argument("--grad-accum", type=int, default=8)
    parser.add_argument("--eval-batch-size", type=int, default=4)
    parser.add_argument("--lr", type=float, default=5e-5, help="Lower LR when continuing from v2.3 adapter.")
    parser.add_argument("--lambda-rank", type=float, default=1.0)
    parser.add_argument("--margin", type=float, default=1.0)
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args()

    set_seed(args.seed)
    accelerator = Accelerator(gradient_accumulation_steps=args.grad_accum, mixed_precision="fp16")
    tokenizer = AutoTokenizer.from_pretrained(args.model_name, use_fast=True)
    if tokenizer.pad_token is None:
        tokenizer.pad_token = tokenizer.eos_token
    pad_id = tokenizer.pad_token_id

    if accelerator.is_main_process:
        args.out_dir.mkdir(parents=True, exist_ok=True)
        print(f"[PAIRED] Loading pairs from {args.paired_jsonl}...", flush=True)

    train_ds = PairedCodeDataset(args.paired_jsonl, tokenizer, max_length=args.max_length)
    val_ds = load_from_disk(str(args.tokenized_val_dir))["valid"]

    train_loader = DataLoader(train_ds, batch_size=args.pair_batch_size, shuffle=True, collate_fn=make_pair_collate(pad_id), num_workers=2)
    val_loader = DataLoader(val_ds, batch_size=args.eval_batch_size, shuffle=False, collate_fn=make_val_collate(pad_id), num_workers=2)

    base = AutoModelForSequenceClassification.from_pretrained(
        args.model_name,
        num_labels=2,
        dtype=torch.float16,
        attn_implementation="sdpa",
    )
    base.config.pad_token_id = pad_id
    base.config.use_cache = False
    base.gradient_checkpointing_enable()

    if args.init_adapter and args.init_adapter.exists():
        if accelerator.is_main_process:
            print(f"[PAIRED] Initializing LoRA from {args.init_adapter}...", flush=True)
        model = PeftModel.from_pretrained(base, str(args.init_adapter), is_trainable=True)
    else:
        lora_cfg = LoraConfig(
            r=16, lora_alpha=32, lora_dropout=0.05, bias="none", task_type="SEQ_CLS",
            target_modules=["q_proj", "k_proj", "v_proj", "o_proj"], modules_to_save=["score"],
        )
        model = get_peft_model(base, lora_cfg)

    for p in model.parameters():
        if p.requires_grad and p.dtype != torch.float32:
            p.data = p.data.float()

    optimizer = torch.optim.AdamW([p for p in model.parameters() if p.requires_grad], lr=args.lr, weight_decay=0.01)
    total_steps = math.ceil(len(train_loader) / args.grad_accum) * args.epochs
    scheduler = get_cosine_schedule_with_warmup(optimizer, int(total_steps * 0.05), total_steps)

    model, optimizer, train_loader, val_loader, scheduler = accelerator.prepare(
        model, optimizer, train_loader, val_loader, scheduler
    )

    ce = nn.CrossEntropyLoss()
    best_pr_auc = -1.0
    history = []
    t0 = time.perf_counter()

    for epoch in range(args.epochs):
        model.train()
        running_loss = 0.0
        n_batches = 0
        for batch in train_loader:
            with accelerator.accumulate(model):
                n = batch["n_pairs"]
                logits = model(input_ids=batch["input_ids"], attention_mask=batch["attention_mask"]).logits.float()
                vuln_logits = logits[:n]
                safe_logits = logits[n:]

                y_v = torch.ones(n, dtype=torch.long, device=logits.device)
                y_s = torch.zeros(n, dtype=torch.long, device=logits.device)
                loss_ce = 0.5 * (ce(vuln_logits, y_v) + ce(safe_logits, y_s))

                s_v = vuln_logits[:, 1] - vuln_logits[:, 0]
                s_s = safe_logits[:, 1] - safe_logits[:, 0]
                loss_rank = F.softplus(args.margin - (s_v - s_s)).mean()

                loss = loss_ce + args.lambda_rank * loss_rank
                accelerator.backward(loss)
                if accelerator.sync_gradients:
                    accelerator.clip_grad_norm_(model.parameters(), 1.0)
                optimizer.step()
                scheduler.step()
                optimizer.zero_grad()

                running_loss += float(loss.detach().item())
                n_batches += 1

        val_metrics = evaluate(model, val_loader, accelerator)
        rec = {
            "epoch": epoch + 1,
            "train_loss": round(running_loss / max(1, n_batches), 4),
            "elapsed_s": round(time.perf_counter() - t0, 1),
            "valid": val_metrics,
        }
        if val_metrics["pr_auc"] > best_pr_auc:
            best_pr_auc = val_metrics["pr_auc"]
            accelerator.wait_for_everyone()
            if accelerator.is_main_process:
                accelerator.unwrap_model(model).save_pretrained(str(args.out_dir / "best" / "adapter"))
        if accelerator.is_main_process:
            history.append(rec)
            print(f"[PAIRED EPOCH {epoch+1}/{args.epochs}] {json.dumps(rec)}", flush=True)

    if accelerator.is_main_process:
        out_report = {
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "args": {k: str(v) if isinstance(v, Path) else v for k, v in vars(args).items()},
            "best_pr_auc": best_pr_auc,
            "history": history,
        }
        (args.out_dir / "v2_4_paired_report.json").write_text(json.dumps(out_report, indent=2), encoding="utf-8")
        print(f"[DONE] Saved {args.out_dir / 'v2_4_paired_report.json'}", flush=True)


if __name__ == "__main__":
    main()
