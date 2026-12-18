"""
Pre-tokenize PrimeVul Clean v2.1 for Qwen2.5-Coder-1.5B (CPU Session)
======================================================================
Uses ml/windowing.py to split every function into overlapping token windows
(default: 2048 tokens, 256 overlap) with ZERO silent truncation, and saves
compact Hugging Face Arrow datasets to disk for fast GPU T4 x2 training.
"""

import argparse
import json
from pathlib import Path
from typing import Dict, List

from datasets import Dataset, DatasetDict
from transformers import AutoTokenizer

from windowing import chunk_function_to_windows


def tokenize_split(
    jsonl_path: Path,
    tokenizer,
    window_size: int = 2048,
    overlap: int = 256,
    max_functions: int = 0,
) -> Dataset:
    records: List[Dict] = []
    func_idx = 0
    with open(jsonl_path, "r", encoding="utf-8") as f:
        for line in f:
            if not line.strip():
                continue
            row = json.loads(line)
            code = row.get("func", "") or ""
            label = int(row.get("target", 0))
            fname = row.get("file_name", "<snippet>") or "<snippet>"

            wins = chunk_function_to_windows(
                code=code,
                tokenizer=tokenizer,
                window_size=window_size,
                overlap=overlap,
                func_index=func_idx,
                file_path=fname,
                func_name=f"idx_{row.get('idx', func_idx)}",
                base_line=1,
                add_special_tokens=True,
            )
            for w in wins:
                records.append(
                    {
                        "input_ids": w.input_ids,
                        "label": label,
                        "func_index": func_idx,
                        "window_index": w.window_index,
                        "total_tokens": w.total_tokens,
                        "start_line": w.start_line,
                        "end_line": w.end_line,
                    }
                )
            func_idx += 1
            if max_functions > 0 and func_idx >= max_functions:
                break

    print(
        f"[TOKENIZE] {jsonl_path.name}: {func_idx:,} functions -> {len(records):,} windows "
        f"(avg {len(records)/max(1,func_idx):.2f} win/fn, 0 truncated tokens)",
        flush=True,
    )
    return Dataset.from_list(records)


def main():
    parser = argparse.ArgumentParser(description="Pre-tokenize cleaned PrimeVul for Qwen2.5-Coder.")
    parser.add_argument("--data-dir", type=Path, default=Path("data/primevul_clean_v2_1"))
    parser.add_argument("--model-name", type=str, default="Qwen/Qwen2.5-Coder-1.5B")
    parser.add_argument("--window-size", type=int, default=2048)
    parser.add_argument("--overlap", type=int, default=256)
    parser.add_argument("--splits", nargs="+", default=["train", "valid"])
    parser.add_argument("--max-functions", type=int, default=0, help="0 = all functions.")
    parser.add_argument("--out-dir", type=Path, default=Path("data/qwen_tokenized_v2_3"))
    args = parser.parse_args()

    print(f"Loading tokenizer: {args.model_name}", flush=True)
    tokenizer = AutoTokenizer.from_pretrained(args.model_name, use_fast=True)
    if tokenizer.pad_token is None:
        tokenizer.pad_token = tokenizer.eos_token
        print(f"Set pad_token = eos_token ({tokenizer.pad_token!r}, id={tokenizer.pad_token_id})")

    ds_dict = {}
    for split in args.splits:
        ds_dict[split] = tokenize_split(
            jsonl_path=args.data_dir / f"{split}.jsonl",
            tokenizer=tokenizer,
            window_size=args.window_size,
            overlap=args.overlap,
            max_functions=args.max_functions,
        )

    out_ds = DatasetDict(ds_dict)
    args.out_dir.mkdir(parents=True, exist_ok=True)
    out_ds.save_to_disk(str(args.out_dir))

    meta = {
        "model_name": args.model_name,
        "window_size": args.window_size,
        "overlap": args.overlap,
        "pad_token_id": tokenizer.pad_token_id,
        "eos_token_id": tokenizer.eos_token_id,
        "splits": {k: len(v) for k, v in ds_dict.items()},
    }
    (args.out_dir / "tokenize_meta.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")
    print(f"Saved tokenized dataset to {args.out_dir}")


if __name__ == "__main__":
    main()
