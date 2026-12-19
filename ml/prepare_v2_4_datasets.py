"""
Prepare v2.4 Experiment Datasets (Local CPU — Zero GPU Cost)
============================================================
From data/primevul/ and data/primevul_clean_v2_1/, builds:
  1. train_ratio_1_1.jsonl  (4,862 vuln + 4,862 safe =  9,724 rows)
  2. train_ratio_1_5.jsonl  (4,862 vuln + 24,310 safe = 29,172 rows)
  3. train_paired.jsonl     (clean (vuln, patched) pairs for pairwise ranking loss)

Strictly asserts ZERO normalized whitespace hash overlap with valid.jsonl and test.jsonl.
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


def norm_hash(code: str) -> str:
    norm = re.sub(r"\s+", " ", (code or "").strip())
    return hashlib.sha256(norm.encode("utf-8", errors="ignore")).hexdigest()


def load_hash_set(path: Path) -> Set[str]:
    hs = set()
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            if line.strip():
                hs.add(norm_hash(json.loads(line).get("func", "")))
    return hs


def write_jsonl(path: Path, rows: List[Dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        for r in rows:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")


def main():
    parser = argparse.ArgumentParser(description="Build v2.4 ratio and paired datasets.")
    parser.add_argument("--primevul-dir", type=Path, default=Path("data/primevul"))
    parser.add_argument("--clean-dir", type=Path, default=Path("data/primevul_clean_v2_1"))
    parser.add_argument("--out-dir", type=Path, default=Path("data/primevul_v2_4"))
    parser.add_argument("--report-dir", type=Path, default=Path("reports"))
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args()

    print("[1/4] Loading valid/test forbidden hash sets...", flush=True)
    valid_hashes = load_hash_set(args.clean_dir / "valid.jsonl")
    test_hashes = load_hash_set(args.clean_dir / "test.jsonl")
    forbidden = valid_hashes | test_hashes

    print("[2/4] Loading full clean PrimeVul train pool...", flush=True)
    seen = set()
    pos_rows: List[Dict[str, Any]] = []
    neg_rows: List[Dict[str, Any]] = []
    hash_labels: Dict[str, Set[int]] = defaultdict(set)
    raw_train: List[Tuple[str, Dict[str, Any]]] = []

    with open(args.primevul_dir / "primevul_train.jsonl", "r", encoding="utf-8") as f:
        for line in f:
            if not line.strip():
                continue
            row = json.loads(line)
            h = norm_hash(row.get("func", ""))
            if not h or h in forbidden:
                continue
            t = int(row.get("target", 0))
            hash_labels[h].add(t)
            raw_train.append((h, row))

    conflicts = {h for h, ls in hash_labels.items() if len(ls) > 1}
    for h, row in raw_train:
        if h in conflicts or h in seen:
            continue
        seen.add(h)
        if int(row.get("target", 0)) == 1:
            pos_rows.append(row)
        else:
            neg_rows.append(row)

    print(f"  Pool: {len(pos_rows):,} vuln, {len(neg_rows):,} safe (conflicts dropped: {len(conflicts)})", flush=True)

    print("[3/4] Building 1:1 and 1:5 ratio splits...", flush=True)
    rng = np.random.default_rng(args.seed)
    ratio_manifest: Dict[str, Any] = {}
    for ratio in [1, 5]:
        n_neg = min(len(neg_rows), len(pos_rows) * ratio)
        idx = rng.choice(len(neg_rows), size=n_neg, replace=False)
        subset = pos_rows + [neg_rows[i] for i in sorted(idx)]
        perm = rng.permutation(len(subset))
        subset = [subset[i] for i in perm]

        # Assert zero overlap
        sub_hashes = {norm_hash(r.get("func", "")) for r in subset}
        assert len(sub_hashes & forbidden) == 0, f"Leakage in ratio 1:{ratio}!"

        out_path = args.out_dir / f"train_ratio_1_{ratio}.jsonl"
        write_jsonl(out_path, subset)
        ratio_manifest[f"1_{ratio}"] = {
            "path": str(out_path),
            "rows": len(subset),
            "vulnerable": len(pos_rows),
            "safe": n_neg,
            "vuln_pct": round(len(pos_rows) / len(subset) * 100.0, 2),
            "overlap_with_valid_or_test": 0,
        }
        print(f"  -> {out_path}: {len(subset):,} rows ({len(pos_rows):,} vuln, {n_neg:,} safe)", flush=True)

    print("[4/4] Building clean (vuln, patched) pairs from primevul_train_paired.jsonl...", flush=True)
    paired_raw = []
    with open(args.primevul_dir / "primevul_train_paired.jsonl", "r", encoding="utf-8") as f:
        for line in f:
            if line.strip():
                paired_raw.append(json.loads(line))

    clean_pairs: List[Dict[str, Any]] = []
    skipped_order = 0
    skipped_leak = 0
    for i in range(0, len(paired_raw) - 1, 2):
        r1, r2 = paired_raw[i], paired_raw[i + 1]
        t1, t2 = int(r1.get("target", -1)), int(r2.get("target", -1))
        if {t1, t2} != {0, 1}:
            skipped_order += 1
            continue
        vuln_r, safe_r = (r1, r2) if t1 == 1 else (r2, r1)
        hv, hs = norm_hash(vuln_r.get("func", "")), norm_hash(safe_r.get("func", ""))
        if hv in forbidden or hs in forbidden or hv == hs:
            skipped_leak += 1
            continue
        clean_pairs.append(
            {
                "pair_id": len(clean_pairs),
                "commit_id": vuln_r.get("commit_id", ""),
                "project": vuln_r.get("project", ""),
                "cwe": vuln_r.get("cwe", []),
                "vuln_func": vuln_r.get("func", ""),
                "safe_func": safe_r.get("func", ""),
            }
        )

    paired_out = args.out_dir / "train_paired.jsonl"
    write_jsonl(paired_out, clean_pairs)
    print(f"  -> {paired_out}: {len(clean_pairs):,} clean pairs (skipped_order={skipped_order}, skipped_leak={skipped_leak})", flush=True)

    manifest = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "seed": args.seed,
        "ratios": ratio_manifest,
        "paired": {
            "path": str(paired_out),
            "clean_pairs": len(clean_pairs),
            "skipped_order": skipped_order,
            "skipped_leak": skipped_leak,
            "overlap_with_valid_or_test": 0,
        },
    }
    args.report_dir.mkdir(parents=True, exist_ok=True)
    m_path = args.report_dir / "v2_4_datasets_manifest.json"
    m_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    print(f"Saved manifest to {m_path}")


if __name__ == "__main__":
    main()
