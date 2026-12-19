"""
Qwen2.5-Coder-1.5B LoRA Fine-Tuning Script for CodeShield v2.3
==============================================================
Designed for Kaggle GPU T4 x2 with Accelerate DDP:
  accelerate launch --multi_gpu --num_processes 2 --mixed_precision fp16 ml/train_qwen_lora.py ...

Key features:
  - Base model: Qwen/Qwen2.5-Coder-1.5B (2-class classification head)
  - LoRA: r=16, alpha=32, dropout=0.05 on q_proj, k_proj, v_proj, o_proj (+ score head)
  - Attention: PyTorch SDPA (uses Flash/Memory-Efficient kernels when available on T4)
  - Memory: gradient checkpointing + use_cache=False + dynamic batch padding
  - Loss: weighted cross-entropy (configurable --pos-weight)
  - Validation: function-level max-pooling across sliding windows -> PR-AUC, F1, Precision, Recall, FPR
  - Checkpoints: saves adapter, classification head, optimizer, scheduler, step & epoch
  - Early stopping: stops when validation PR-AUC stops improving
"""

import argparse
import json
import math
import os
import time
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

import numpy as np
import torch
import torch.nn as nn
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
from torch.utils.data import DataLoader, Sampler
from transformers import (
    AutoModelForSequenceClassification,
    AutoTokenizer,
    get_cosine_schedule_with_warmup,
)


class LengthGroupedBatchSampler(Sampler[List[int]]):
    """
    Groups similar-length sequences into batches (inside randomized mega-batches)
    to eliminate wasted padding and speed up Qwen2.5-Coder training by ~2-3x.
    """

    def __init__(self, lengths: List[int], batch_size: int, mega_batch_mult: int = 50, seed: int = 42):
        self.lengths = lengths
        self.batch_size = batch_size
        self.mega_size = max(batch_size, batch_size * mega_batch_mult)
        self.seed = seed
        self.epoch = 0

    def set_epoch(self, epoch: int) -> None:
        self.epoch = epoch

    def __iter__(self):
        rng = np.random.default_rng(self.seed + self.epoch)
        indices = rng.permutation(len(self.lengths)).tolist()
        batches: List[List[int]] = []
        for i in range(0, len(indices), self.mega_size):
            mega = indices[i : i + self.mega_size]
            mega.sort(key=lambda idx: self.lengths[idx], reverse=True)
            for j in range(0, len(mega), self.batch_size):
                batches.append(mega[j : j + self.batch_size])
        rng.shuffle(batches)
        yield from batches

    def __len__(self) -> int:
        return math.ceil(len(self.lengths) / self.batch_size)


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


def compute_func_level_metrics(
    func_indices: List[int],
    labels: List[int],
    probs: List[float],
    threshold: float = 0.5,
) -> Dict[str, Any]:
    """Max-pool window probabilities to function level before scoring."""
    fn_prob: Dict[int, float] = defaultdict(float)
    fn_label: Dict[int, int] = {}
    for fi, lbl, p in zip(func_indices, labels, probs):
        if fi not in fn_label or p > fn_prob[fi]:
            fn_prob[fi] = float(p)
        fn_label[fi] = int(lbl)

    keys = sorted(fn_label.keys())
    y_true = np.array([fn_label[k] for k in keys], dtype=np.int64)
    y_prob = np.array([fn_prob[k] for k in keys], dtype=np.float64)
    y_pred = (y_prob >= threshold).astype(np.int64)

    tn, fp, fn, tp = confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel()
    fpr = float(fp / (fp + tn)) if (fp + tn) > 0 else 0.0
    has_both = len(np.unique(y_true)) == 2
    return {
        "functions": int(len(keys)),
        "vulnerable": int(y_true.sum()),
        "threshold": round(float(threshold), 4),
        "precision": round(float(precision_score(y_true, y_pred, zero_division=0)), 4),
        "recall": round(float(recall_score(y_true, y_pred, zero_division=0)), 4),
        "f1": round(float(f1_score(y_true, y_pred, zero_division=0)), 4),
        "pr_auc": round(float(average_precision_score(y_true, y_prob)), 4) if y_true.sum() > 0 else 0.0,
        "roc_auc": round(float(roc_auc_score(y_true, y_prob)), 4) if has_both else 0.0,
        "fpr": round(fpr, 4),
        "tp": int(tp),
        "fp": int(fp),
        "tn": int(tn),
        "fn": int(fn),
    }


def evaluate(
    model,
    val_loader: DataLoader,
    accelerator: Accelerator,
    threshold: float = 0.5,
) -> Dict[str, Any]:
    model.eval()
    all_fi: List[int] = []
    all_lbl: List[int] = []
    all_prob: List[float] = []

    with torch.no_grad():
        for batch in val_loader:
            logits = model(
                input_ids=batch["input_ids"],
                attention_mask=batch["attention_mask"],
            ).logits
            probs = torch.softmax(logits.float(), dim=-1)[:, 1]

            g_fi = accelerator.gather_for_metrics(batch["func_index"])
            g_lbl = accelerator.gather_for_metrics(batch["labels"])
            g_prob = accelerator.gather_for_metrics(probs)

            all_fi.extend(g_fi.detach().cpu().tolist())
            all_lbl.extend(g_lbl.detach().cpu().tolist())
            all_prob.extend(g_prob.detach().cpu().tolist())

    model.train()
    return compute_func_level_metrics(all_fi, all_lbl, all_prob, threshold=threshold)


def save_checkpoint(
    out_dir: Path,
    model,
    optimizer,
    scheduler,
    epoch: int,
    global_step: int,
    best_pr_auc: float,
    accelerator: Accelerator,
):
    accelerator.wait_for_everyone()
    if accelerator.is_main_process:
        out_dir.mkdir(parents=True, exist_ok=True)
        unwrapped = accelerator.unwrap_model(model)
        unwrapped.save_pretrained(str(out_dir / "adapter"))
        torch.save(
            {
                "optimizer": optimizer.state_dict(),
                "scheduler": scheduler.state_dict(),
                "epoch": epoch,
                "global_step": global_step,
                "best_pr_auc": best_pr_auc,
            },
            str(out_dir / "trainer_state.pt"),
        )


def main():
    parser = argparse.ArgumentParser(description="Fine-tune Qwen2.5-Coder-1.5B with LoRA on PrimeVul.")
    parser.add_argument("--tokenized-dir", type=Path, required=True)
    parser.add_argument("--train-split", type=str, default="train")
    parser.add_argument("--model-name", type=str, default="Qwen/Qwen2.5-Coder-1.5B")
    parser.add_argument("--out-dir", type=Path, default=Path("/kaggle/working/qwen_v2_3"))
    parser.add_argument("--max-train-samples", type=int, default=0, help="0 = full train split.")
    parser.add_argument("--max-val-samples", type=int, default=0, help="0 = full valid split.")
    parser.add_argument("--epochs", type=int, default=3)
    parser.add_argument("--batch-size", type=int, default=2)
    parser.add_argument("--eval-batch-size", type=int, default=4)
    parser.add_argument("--grad-accum", type=int, default=4)
    parser.add_argument("--lr", type=float, default=2e-4)
    parser.add_argument("--weight-decay", type=float, default=0.01)
    parser.add_argument("--warmup-ratio", type=float, default=0.05)
    parser.add_argument("--lora-r", type=int, default=16)
    parser.add_argument("--lora-alpha", type=int, default=32)
    parser.add_argument("--lora-dropout", type=float, default=0.05)
    parser.add_argument("--pos-weight", type=float, default=1.5, help="Positive class weight in CE loss.")
    parser.add_argument("--patience", type=int, default=2, help="Early stopping patience (epochs).")
    parser.add_argument("--threshold", type=float, default=0.5)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--resume-from", type=Path, default=None, help="Checkpoint dir to resume from.")
    parser.add_argument("--length-grouped", action="store_true", help="Group similar-length windows per batch (~2-3x faster).")
    parser.add_argument("--skip-eval", action="store_true", help="Useful for 50-sample overfit check.")
    args = parser.parse_args()

    set_seed(args.seed)
    accelerator = Accelerator(gradient_accumulation_steps=args.grad_accum, mixed_precision="fp16")

    if accelerator.is_main_process:
        args.out_dir.mkdir(parents=True, exist_ok=True)
        print(f"[v2.3] Loading tokenized dataset from {args.tokenized_dir}...", flush=True)

    ds = load_from_disk(str(args.tokenized_dir))
    train_ds = ds[args.train_split]
    val_ds = ds["valid"] if "valid" in ds else None

    if args.max_train_samples > 0 and len(train_ds) > args.max_train_samples:
        # keep_in_memory=True avoids writing cache files to read-only /kaggle/input/ mounts
        train_ds = train_ds.shuffle(seed=args.seed, keep_in_memory=True).select(
            range(args.max_train_samples), keep_in_memory=True
        )
    if val_ds is not None and args.max_val_samples > 0 and len(val_ds) > args.max_val_samples:
        val_ds = val_ds.shuffle(seed=args.seed, keep_in_memory=True).select(
            range(args.max_val_samples), keep_in_memory=True
        )

    tokenizer = AutoTokenizer.from_pretrained(args.model_name, use_fast=True)
    if tokenizer.pad_token is None:
        tokenizer.pad_token = tokenizer.eos_token
    pad_id = tokenizer.pad_token_id

    collate_fn = make_collate_fn(pad_id)
    batch_sampler = None
    if args.length_grouped:
        train_lengths = [len(x) for x in train_ds["input_ids"]]
        batch_sampler = LengthGroupedBatchSampler(train_lengths, batch_size=args.batch_size, seed=args.seed)
        train_loader = DataLoader(train_ds, batch_sampler=batch_sampler, collate_fn=collate_fn, num_workers=2)
    else:
        train_loader = DataLoader(train_ds, batch_size=args.batch_size, shuffle=True, collate_fn=collate_fn, num_workers=2)
    val_loader = (
        DataLoader(val_ds, batch_size=args.eval_batch_size, shuffle=False, collate_fn=collate_fn, num_workers=2)
        if val_ds is not None and not args.skip_eval
        else None
    )

    # Load base model in fp16 with SDPA attention (fast native kernels on PyTorch 2.x + T4)
    base_model = AutoModelForSequenceClassification.from_pretrained(
        args.model_name,
        num_labels=2,
        dtype=torch.float16,
        attn_implementation="sdpa",
    )
    base_model.config.pad_token_id = pad_id
    base_model.config.use_cache = False  # Must be disabled for gradient checkpointing / training
    base_model.gradient_checkpointing_enable()

    if args.resume_from and (args.resume_from / "adapter").exists():
        if accelerator.is_main_process:
            print(f"[v2.3] Resuming adapter from {args.resume_from / 'adapter'}...", flush=True)
        model = PeftModel.from_pretrained(base_model, str(args.resume_from / "adapter"), is_trainable=True)
    else:
        lora_cfg = LoraConfig(
            r=args.lora_r,
            lora_alpha=args.lora_alpha,
            lora_dropout=args.lora_dropout,
            bias="none",
            task_type="SEQ_CLS",
            target_modules=["q_proj", "k_proj", "v_proj", "o_proj"],
            modules_to_save=["score"],
        )
        model = get_peft_model(base_model, lora_cfg)

    # Keep trainable LoRA + score head weights in fp32 so GradScaler can unscale gradients in fp16 AMP
    for param in model.parameters():
        if param.requires_grad and param.dtype != torch.float32:
            param.data = param.data.float()

    if accelerator.is_main_process:
        model.print_trainable_parameters()

    optimizer = torch.optim.AdamW(
        [p for p in model.parameters() if p.requires_grad],
        lr=args.lr,
        weight_decay=args.weight_decay,
    )

    steps_per_epoch = math.ceil(len(train_loader) / args.grad_accum)
    total_steps = steps_per_epoch * args.epochs
    warmup_steps = int(total_steps * args.warmup_ratio)
    scheduler = get_cosine_schedule_with_warmup(optimizer, warmup_steps, total_steps)

    start_epoch = 0
    global_step = 0
    best_pr_auc = -1.0
    if args.resume_from and (args.resume_from / "trainer_state.pt").exists():
        state = torch.load(str(args.resume_from / "trainer_state.pt"), map_location="cpu")
        optimizer.load_state_dict(state["optimizer"])
        scheduler.load_state_dict(state["scheduler"])
        start_epoch = int(state["epoch"])
        global_step = int(state["global_step"])
        best_pr_auc = float(state["best_pr_auc"])

    if val_loader is not None:
        model, optimizer, train_loader, val_loader, scheduler = accelerator.prepare(
            model, optimizer, train_loader, val_loader, scheduler
        )
    else:
        model, optimizer, train_loader, scheduler = accelerator.prepare(
            model, optimizer, train_loader, scheduler
        )

    class_weights = torch.tensor([1.0, args.pos_weight], dtype=torch.float32, device=accelerator.device)
    criterion = nn.CrossEntropyLoss(weight=class_weights)

    history: List[Dict[str, Any]] = []
    no_improve = 0
    t_start = time.perf_counter()

    for epoch in range(start_epoch, args.epochs):
        if batch_sampler is not None:
            batch_sampler.set_epoch(epoch)
        model.train()
        running_loss = 0.0
        n_batches = 0

        for step, batch in enumerate(train_loader):
            with accelerator.accumulate(model):
                logits = model(
                    input_ids=batch["input_ids"],
                    attention_mask=batch["attention_mask"],
                ).logits
                loss = criterion(logits.float(), batch["labels"])
                accelerator.backward(loss)
                if accelerator.sync_gradients:
                    accelerator.clip_grad_norm_(model.parameters(), 1.0)
                optimizer.step()
                scheduler.step()
                optimizer.zero_grad()

                running_loss += float(loss.detach().item())
                n_batches += 1
                if accelerator.sync_gradients:
                    global_step += 1

        avg_loss = running_loss / max(1, n_batches)
        epoch_record: Dict[str, Any] = {
            "epoch": epoch + 1,
            "train_loss": round(avg_loss, 4),
            "global_step": global_step,
            "elapsed_s": round(time.perf_counter() - t_start, 1),
        }

        if val_loader is not None:
            val_metrics = evaluate(model, val_loader, accelerator, threshold=args.threshold)
            epoch_record["valid"] = val_metrics
            pr_auc = val_metrics["pr_auc"]

            if pr_auc > best_pr_auc:
                best_pr_auc = pr_auc
                no_improve = 0
                save_checkpoint(args.out_dir / "best", model, optimizer, scheduler, epoch + 1, global_step, best_pr_auc, accelerator)
            else:
                no_improve += 1

        save_checkpoint(args.out_dir / "last", model, optimizer, scheduler, epoch + 1, global_step, best_pr_auc, accelerator)

        if accelerator.is_main_process:
            history.append(epoch_record)
            print(f"[EPOCH {epoch+1}/{args.epochs}] {json.dumps(epoch_record)}", flush=True)

        if val_loader is not None and no_improve >= args.patience:
            if accelerator.is_main_process:
                print(f"[EARLY STOP] No PR-AUC improvement for {args.patience} epoch(s).", flush=True)
            break

    if accelerator.is_main_process:
        summary = {
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "args": {k: str(v) if isinstance(v, Path) else v for k, v in vars(args).items()},
            "best_pr_auc": best_pr_auc,
            "history": history,
        }
        (args.out_dir / "v2_3_train_report.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
        print(f"[DONE] Saved report to {args.out_dir / 'v2_3_train_report.json'}", flush=True)


if __name__ == "__main__":
    main()
