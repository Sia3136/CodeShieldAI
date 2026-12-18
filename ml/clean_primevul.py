"""
Clean & Version PrimeVul Dataset for CodeShield v2.1
====================================================
Steps:
  1. Normalize whitespace and compute SHA-256 hash for every function.
  2. Remove conflicting-label hashes (same normalized code with both 0 and 1).
  3. Deduplicate within each split while preserving chronological order.
  4. Remove cross-split overlap with priority: test > valid > train.
  5. Build the 1:3 (vulnerable : safe) training split; leave valid and test imbalanced.
  6. Assert zero normalized overlap across splits and write a versioned manifest.
"""

import argparse
import hashlib
import json
import re
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Set, Tuple

import numpy as np


def normalize_code(code: str) -> str:
    return re.sub(r"\s+", " ", (code or "").strip())


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", errors="ignore")).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def load_and_clean_split(path: Path) -> Tuple[List[Dict[str, Any]], Dict[str, int]]:
    raw_rows = 0
    empty_rows = 0
    records: List[Tuple[str, int, Dict[str, Any]]] = []
    hash_labels: Dict[str, Set[int]] = defaultdict(set)

    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            if not line.strip():
                continue
            raw_rows += 1
            row = json.loads(line)
            norm = normalize_code(row.get("func", ""))
            if not norm:
                empty_rows += 1
                continue
            nh = sha256_text(norm)
            target = int(row.get("target", 0))
            row["_norm_hash"] = nh
            hash_labels[nh].add(target)
            records.append((nh, target, row))

    conflict_hashes = {nh for nh, lbls in hash_labels.items() if len(lbls) > 1}
    seen: Set[str] = set()
    cleaned: List[Dict[str, Any]] = []
    dropped_conflicts = 0
    dropped_dups = 0

    for nh, _, row in records:
        if nh in conflict_hashes:
            dropped_conflicts += 1
            continue
        if nh in seen:
            dropped_dups += 1
            continue
        seen.add(nh)
        cleaned.append(row)

    stats = {
        "raw_rows": raw_rows,
        "empty_rows_dropped": empty_rows,
        "conflict_hashes": len(conflict_hashes),
        "conflict_rows_dropped": dropped_conflicts,
        "within_split_dups_dropped": dropped_dups,
        "unique_clean_rows": len(cleaned),
    }
    return cleaned, stats


def filter_out_hashes(
    rows: List[Dict[str, Any]], forbidden: Set[str]
) -> Tuple[List[Dict[str, Any]], int]:
    kept = [r for r in rows if r["_norm_hash"] not in forbidden]
    return kept, len(rows) - len(kept)


def write_jsonl(path: Path, rows: List[Dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        for r in rows:
            out = {k: v for k, v in r.items() if k != "_norm_hash"}
            f.write(json.dumps(out, ensure_ascii=False) + "\n")


def split_summary(rows: List[Dict[str, Any]]) -> Dict[str, Any]:
    counts = Counter(int(r.get("target", 0)) for r in rows)
    n = len(rows)
    n_pos = counts.get(1, 0)
    n_neg = counts.get(0, 0)
    return {
        "rows": n,
        "vulnerable": n_pos,
        "safe": n_neg,
        "vuln_pct": round((n_pos / n * 100.0) if n else 0.0, 2),
        "safe_to_vuln_ratio": round((n_neg / n_pos) if n_pos else 0.0, 2),
    }


def main():
    parser = argparse.ArgumentParser(description="Clean & version PrimeVul for CodeShield v2.1.")
    parser.add_argument("--primevul-dir", type=Path, default=Path("data/primevul"))
    parser.add_argument("--out-dir", type=Path, default=Path("data/primevul_clean_v2_1"))
    parser.add_argument("--report-dir", type=Path, default=Path("reports"))
    parser.add_argument("--safe-ratio", type=int, default=3, help="Safe:Vulnerable ratio for train split.")
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args()

    print("[1/4] Loading & deduplicating PrimeVul splits...", flush=True)
    test_rows, test_stats = load_and_clean_split(args.primevul_dir / "primevul_test.jsonl")
    valid_rows, valid_stats = load_and_clean_split(args.primevul_dir / "primevul_valid.jsonl")
    train_rows, train_stats = load_and_clean_split(args.primevul_dir / "primevul_train.jsonl")

    print("[2/4] Removing cross-split overlaps (priority: test > valid > train)...", flush=True)
    test_hashes = {r["_norm_hash"] for r in test_rows}
    valid_rows, valid_overlap_test = filter_out_hashes(valid_rows, test_hashes)
    valid_hashes = {r["_norm_hash"] for r in valid_rows}

    forbidden_for_train = test_hashes | valid_hashes
    train_rows, train_overlap_eval = filter_out_hashes(train_rows, forbidden_for_train)

    # Also drop any global cross-split label conflicts if a hash had different labels?
    # Note: since all cross-split overlaps are removed, no hash exists in >1 split.

    print(f"[3/4] Sampling 1:{args.safe_ratio} (vuln:safe) training set...", flush=True)
    train_pos = [r for r in train_rows if int(r.get("target", 0)) == 1]
    train_neg = [r for r in train_rows if int(r.get("target", 0)) == 0]

    target_neg = min(len(train_neg), len(train_pos) * args.safe_ratio)
    rng = np.random.default_rng(args.seed)
    neg_idx = rng.choice(len(train_neg), size=target_neg, replace=False)
    sampled_neg = [train_neg[i] for i in sorted(neg_idx)]

    # Combine and shuffle deterministically
    train_final = train_pos + sampled_neg
    perm = rng.permutation(len(train_final))
    train_final = [train_final[i] for i in perm]

    # Verify zero overlap across final splits
    final_train_hashes = {r["_norm_hash"] for r in train_final}
    final_valid_hashes = {r["_norm_hash"] for r in valid_rows}
    final_test_hashes = {r["_norm_hash"] for r in test_rows}

    ov_tv = len(final_train_hashes & final_valid_hashes)
    ov_tt = len(final_train_hashes & final_test_hashes)
    ov_vt = len(final_valid_hashes & final_test_hashes)
    assert ov_tv == 0 and ov_tt == 0 and ov_vt == 0, f"Overlap detected: {ov_tv}, {ov_tt}, {ov_vt}"

    print(f"[4/4] Writing cleaned splits to {args.out_dir}...", flush=True)
    train_out = args.out_dir / "train.jsonl"
    valid_out = args.out_dir / "valid.jsonl"
    test_out = args.out_dir / "test.jsonl"

    write_jsonl(train_out, train_final)
    write_jsonl(valid_out, valid_rows)
    write_jsonl(test_out, test_rows)

    manifest = {
        "dataset_version": "primevul_clean_v2_1",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "seed": args.seed,
        "train_safe_to_vuln_ratio": args.safe_ratio,
        "cleaning_stats": {
            "train": {**train_stats, "removed_overlap_with_valid_or_test": train_overlap_eval},
            "valid": {**valid_stats, "removed_overlap_with_test": valid_overlap_test},
            "test": test_stats,
        },
        "final_splits": {
            "train": {**split_summary(train_final), "sha256": sha256_file(train_out)},
            "valid": {**split_summary(valid_rows), "sha256": sha256_file(valid_out)},
            "test": {**split_summary(test_rows), "sha256": sha256_file(test_out)},
        },
        "cross_split_overlap_check": {
            "train_valid": ov_tv,
            "train_test": ov_tt,
            "valid_test": ov_vt,
        },
    }

    args.report_dir.mkdir(parents=True, exist_ok=True)
    manifest_json = args.report_dir / "v2_1_clean_manifest.json"
    manifest_md = args.report_dir / "v2_1_clean_manifest.md"
    manifest_json.write_text(json.dumps(manifest, indent=2), encoding="utf-8")

    md_lines = [
        "# CodeShield v2.1 — Cleaned PrimeVul Dataset Manifest",
        f"_Generated: {manifest['generated_at']}_",
        "",
        f"- **Dataset version:** `{manifest['dataset_version']}`",
        f"- **Seed:** `{args.seed}` | **Train ratio:** `1:{args.safe_ratio}` (vuln:safe)",
        f"- **Cross-split overlap:** `train∩valid = {ov_tv}`, `train∩test = {ov_tt}`, `valid∩test = {ov_vt}`",
        "",
        "| Split | Rows | Vulnerable (1) | Safe (0) | Vuln % | Safe:Vuln | SHA-256 (prefix) |",
        "|---|---:|---:|---:|---:|---:|---|",
    ]
    for name in ["train", "valid", "test"]:
        s = manifest["final_splits"][name]
        md_lines.append(
            f"| {name} | {s['rows']:,} | {s['vulnerable']:,} | {s['safe']:,} | "
            f"{s['vuln_pct']:.2f}% | {s['safe_to_vuln_ratio']:.2f}:1 | `{s['sha256'][:16]}...` |"
        )

    md_lines.extend([
        "",
        "## Cleaning Summary",
        f"- **Train:** {train_stats['raw_rows']:,} raw → dropped {train_stats['conflict_rows_dropped']:,} conflict rows, "
        f"{train_stats['within_split_dups_dropped']:,} within-split dups, {train_overlap_eval:,} overlap with valid/test → "
        f"pool {len(train_pos):,} vuln + {len(train_neg):,} safe → sampled {len(train_final):,}",
        f"- **Valid:** {valid_stats['raw_rows']:,} raw → dropped {valid_stats['conflict_rows_dropped']:,} conflict rows, "
        f"{valid_stats['within_split_dups_dropped']:,} within-split dups, {valid_overlap_test:,} overlap with test → {len(valid_rows):,}",
        f"- **Test:** {test_stats['raw_rows']:,} raw → dropped {test_stats['conflict_rows_dropped']:,} conflict rows, "
        f"{test_stats['within_split_dups_dropped']:,} within-split dups → {len(test_rows):,}",
    ])

    md_text = "\n".join(md_lines) + "\n"
    manifest_md.write_text(md_text, encoding="utf-8")
    print("\n" + md_text)


if __name__ == "__main__":
    main()
