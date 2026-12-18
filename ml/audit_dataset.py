"""
Dataset Audit Script for CodeShield v2.0
=========================================
Audits the v1 merged JSONL splits (train.jsonl, valid.jsonl, test.jsonl) for:
  - Class balance (vulnerable vs safe)
  - Exact raw duplicates and whitespace-normalized duplicates (within & across splits)
  - Conflicting labels (same normalized code with both 0 and 1)
  - Project / language distribution
  - Token length distribution (including >256 and >512 truncation rates)
"""

import argparse
import hashlib
import json
import os
import re
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Dict, List

import numpy as np
from transformers import AutoTokenizer


def normalize_code(code: str) -> str:
    """Collapse all whitespace runs into single spaces and strip ends."""
    return re.sub(r"\s+", " ", code.strip())


def md5_text(text: str) -> str:
    return hashlib.md5(text.encode("utf-8", errors="ignore")).hexdigest()


def detect_language_heuristic(code: str) -> str:
    """Lightweight heuristic language tagger when no language column exists."""
    c = code[:1500]
    if re.search(r"\b(def\s+\w+\s*\(|import\s+\w+|from\s+\w+\s+import)\b", c) and ";" not in c[:300]:
        return "Python"
    if re.search(r"\b(public\s+class|private\s+static|System\.out|@Override)\b", c):
        return "Java"
    if re.search(r"\b(function\s+\w+|const\s+\w+\s*=|let\s+\w+\s*=|=>)\b", c):
        return "JavaScript/TS"
    if re.search(r"\b(#include|malloc\s*\(|free\s*\(|sizeof\s*\(|struct\s+\w+|->|std::)\b", c):
        return "C/C++"
    if re.search(r"\b(int|void|char|uint\d+_t|size_t|static\s+inline)\s+\w+\s*\(", c):
        return "C/C++"
    return "Other/C-like"


def audit_splits(
    data_dir: Path,
    tokenizer_path: Path,
    token_sample: int = 50000,
    seed: int = 42,
) -> Dict[str, Any]:
    splits = ["train", "valid", "test"]
    split_stats: Dict[str, Any] = {}

    # Track hashes across all splits
    split_raw_hashes: Dict[str, set] = {}
    split_norm_hashes: Dict[str, set] = {}
    global_norm_labels: Dict[str, set] = defaultdict(set)
    global_norm_counts: Counter = Counter()

    all_projects: Counter = Counter()
    all_languages: Counter = Counter()
    train_funcs_for_tokens: List[str] = []

    for split in splits:
        path = data_dir / f"{split}.jsonl"
        if not path.exists():
            raise FileNotFoundError(f"Missing split file: {path}")

        rows = 0
        targets: Counter = Counter()
        raw_hashes: set = set()
        norm_hashes: set = set()
        raw_dups = 0
        norm_dups = 0
        norm_labels: Dict[str, set] = defaultdict(set)

        with open(path, "r", encoding="utf-8") as f:
            for line in f:
                if not line.strip():
                    continue
                row = json.loads(line)
                rows += 1
                func = row.get("func", "") or ""
                target = int(row.get("target", 0))
                project = row.get("project", "unknown") or "unknown"

                targets[target] += 1
                all_projects[project] += 1
                all_languages[detect_language_heuristic(func)] += 1

                rh = md5_text(func)
                if rh in raw_hashes:
                    raw_dups += 1
                raw_hashes.add(rh)

                nh = md5_text(normalize_code(func))
                if nh in norm_hashes:
                    norm_dups += 1
                norm_hashes.add(nh)

                norm_labels[nh].add(target)
                global_norm_labels[nh].add(target)
                global_norm_counts[nh] += 1

                if split == "train":
                    train_funcs_for_tokens.append(func)

        split_raw_hashes[split] = raw_hashes
        split_norm_hashes[split] = norm_hashes

        n_pos = targets.get(1, 0)
        n_neg = targets.get(0, 0)
        conflicts_in_split = sum(1 for lbls in norm_labels.values() if len(lbls) > 1)

        split_stats[split] = {
            "rows": rows,
            "vulnerable": n_pos,
            "safe": n_neg,
            "vuln_pct": round((n_pos / rows * 100.0) if rows else 0.0, 2),
            "unique_raw": len(raw_hashes),
            "raw_duplicates": raw_dups,
            "unique_normalized": len(norm_hashes),
            "normalized_duplicates": norm_dups,
            "conflicting_labels": conflicts_in_split,
        }

    # Cross-split overlap (normalized hashes)
    cross_overlap = {
        "train_valid": len(split_norm_hashes["train"] & split_norm_hashes["valid"]),
        "train_test": len(split_norm_hashes["train"] & split_norm_hashes["test"]),
        "valid_test": len(split_norm_hashes["valid"] & split_norm_hashes["test"]),
    }

    global_conflicts = sum(1 for lbls in global_norm_labels.values() if len(lbls) > 1)
    total_rows = sum(s["rows"] for s in split_stats.values())

    # Token length audit on train sample
    rng = np.random.default_rng(seed)
    if len(train_funcs_for_tokens) > token_sample:
        idx = rng.choice(len(train_funcs_for_tokens), size=token_sample, replace=False)
        sample_funcs = [train_funcs_for_tokens[i] for i in idx]
    else:
        sample_funcs = train_funcs_for_tokens

    tokenizer = AutoTokenizer.from_pretrained(str(tokenizer_path))
    lengths: List[int] = []
    batch_size = 512
    for i in range(0, len(sample_funcs), batch_size):
        batch = sample_funcs[i : i + batch_size]
        enc = tokenizer(batch, truncation=False, padding=False, add_special_tokens=True)
        lengths.extend(len(ids) for ids in enc["input_ids"])

    arr = np.array(lengths, dtype=np.int64)
    token_stats = {
        "sample_size": len(lengths),
        "min": int(arr.min()) if len(arr) else 0,
        "median": float(np.median(arr)) if len(arr) else 0.0,
        "mean": round(float(arr.mean()), 1) if len(arr) else 0.0,
        "p90": float(np.percentile(arr, 90)) if len(arr) else 0.0,
        "p95": float(np.percentile(arr, 95)) if len(arr) else 0.0,
        "p99": float(np.percentile(arr, 99)) if len(arr) else 0.0,
        "max": int(arr.max()) if len(arr) else 0,
        "pct_gt_256": round(float((arr > 256).mean() * 100.0), 2) if len(arr) else 0.0,
        "pct_gt_512": round(float((arr > 512).mean() * 100.0), 2) if len(arr) else 0.0,
    }

    return {
        "total_rows": total_rows,
        "splits": split_stats,
        "cross_split_normalized_overlap": cross_overlap,
        "global_unique_normalized": len(global_norm_labels),
        "global_conflicting_labels": global_conflicts,
        "top_projects": all_projects.most_common(10),
        "language_heuristic": dict(all_languages.most_common()),
        "token_lengths": token_stats,
    }


def format_audit_markdown(report: Dict[str, Any]) -> str:
    lines = [
        "## Dataset Audit (`data/v1_merged`)",
        "",
        f"- **Total rows across splits:** {report['total_rows']:,}",
        f"- **Global unique (normalized):** {report['global_unique_normalized']:,}",
        f"- **Global conflicting labels (same normalized code with 0 and 1):** {report['global_conflicting_labels']:,}",
        "",
        "| Split | Rows | Vulnerable (1) | Safe (0) | Vuln % | Raw Dups | Norm Dups | Conflicts |",
        "|---|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for split, s in report["splits"].items():
        lines.append(
            f"| {split} | {s['rows']:,} | {s['vulnerable']:,} | {s['safe']:,} | "
            f"{s['vuln_pct']:.2f}% | {s['raw_duplicates']:,} | {s['normalized_duplicates']:,} | {s['conflicting_labels']:,} |"
        )

    ov = report["cross_split_normalized_overlap"]
    lines.extend([
        "",
        "**Cross-split normalized overlap:** "
        f"`train∩valid` = {ov['train_valid']:,}, "
        f"`train∩test` = {ov['train_test']:,}, "
        f"`valid∩test` = {ov['valid_test']:,}",
        "",
        "**Heuristic language breakdown:** "
        + ", ".join(f"{k}: {v:,}" for k, v in report["language_heuristic"].items()),
        "",
        "**Top projects:** "
        + ", ".join(f"{p} ({c:,})" for p, c in report["top_projects"][:8]),
    ])

    tl = report["token_lengths"]
    lines.extend([
        "",
        f"**Token lengths (n={tl['sample_size']:,} train samples, RoBERTa BPE):** "
        f"min={tl['min']}, median={tl['median']:.0f}, mean={tl['mean']:.1f}, "
        f"p90={tl['p90']:.0f}, p95={tl['p95']:.0f}, p99={tl['p99']:.0f}, max={tl['max']:,} | "
        f"**>256 tokens:** {tl['pct_gt_256']:.2f}% | **>512 tokens:** {tl['pct_gt_512']:.2f}%",
    ])
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(description="Audit v1 merged dataset splits.")
    parser.add_argument("--data-dir", type=Path, default=Path("data/v1_merged"))
    parser.add_argument("--tokenizer", type=Path, default=Path("backend/models/graphcodebert"))
    parser.add_argument("--token-sample", type=int, default=50000)
    parser.add_argument("--out-json", type=Path, default=None)
    args = parser.parse_args()

    report = audit_splits(args.data_dir, args.tokenizer, token_sample=args.token_sample)
    print(format_audit_markdown(report))

    if args.out_json:
        args.out_json.parent.mkdir(parents=True, exist_ok=True)
        with open(args.out_json, "w", encoding="utf-8") as f:
            json.dump(report, f, indent=2)


if __name__ == "__main__":
    main()
