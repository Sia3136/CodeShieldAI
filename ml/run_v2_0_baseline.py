"""
Version 2.0 Reproducible Baseline Runner
========================================
Runs:
  1. 50k+ merged dataset audit (`ml/audit_dataset.py`)
  2. PrimeVul baseline evaluation for CodeBERT and GraphCodeBERT (`ml/eval_primevul.py`)
Writes combined Markdown and JSON reports to `ml/reports/v2_0_baseline.{md,json}`.
"""

import argparse
import json
from datetime import datetime, timezone
from pathlib import Path

from audit_dataset import audit_splits, format_audit_markdown
from eval_primevul import evaluate_model_on_split, format_eval_markdown, load_primevul_split


def main():
    parser = argparse.ArgumentParser(description="Reproduce CodeShield v2.0 audit & PrimeVul baseline.")
    parser.add_argument("--v1-data-dir", type=Path, default=Path("data/v1_merged"))
    parser.add_argument("--primevul-dir", type=Path, default=Path("data/primevul"))
    parser.add_argument("--models-dir", type=Path, default=Path("backend/models"))
    parser.add_argument("--token-sample", type=int, default=50000)
    parser.add_argument("--batch-size", type=int, default=32)
    parser.add_argument("--max-samples", type=int, default=None, help="Optional cap per PrimeVul split.")
    parser.add_argument("--out-dir", type=Path, default=Path("ml/reports"))
    args = parser.parse_args()

    print("[1/2] Auditing v1 merged dataset...", flush=True)
    audit_report = audit_splits(
        data_dir=args.v1_data_dir,
        tokenizer_path=args.models_dir / "graphcodebert",
        token_sample=args.token_sample,
    )

    print("[2/2] Evaluating CodeBERT and GraphCodeBERT on PrimeVul...", flush=True)
    eval_results = []
    for split in ["valid", "test"]:
        split_path = args.primevul_dir / f"primevul_{split}.jsonl"
        funcs, y_true = load_primevul_split(split_path, max_samples=args.max_samples)
        for model_name, sub_dir in [("CodeBERT", "codebert"), ("GraphCodeBERT", "graphcodebert")]:
            print(f"  -> {model_name} on primevul_{split} (n={len(funcs)})...", flush=True)
            res = evaluate_model_on_split(
                model_name=model_name,
                model_dir=args.models_dir / sub_dir,
                funcs=funcs,
                y_true=y_true,
                split_name=split,
                batch_size=args.batch_size,
            )
            eval_results.append(res)

    md_parts = [
        "# CodeShield v2.0 — Audit & Baseline Report",
        f"_Generated: {datetime.now(timezone.utc).isoformat()}_",
        "",
        format_audit_markdown(audit_report),
        "",
        format_eval_markdown(eval_results),
        "",
    ]
    md_text = "\n".join(md_parts)

    args.out_dir.mkdir(parents=True, exist_ok=True)
    md_path = args.out_dir / "v2_0_baseline.md"
    json_path = args.out_dir / "v2_0_baseline.json"
    md_path.write_text(md_text, encoding="utf-8")
    json_path.write_text(
        json.dumps({"audit": audit_report, "primevul_eval": eval_results}, indent=2),
        encoding="utf-8",
    )

    print("\n" + md_text)
    print(f"Saved reports to {md_path} and {json_path}")


if __name__ == "__main__":
    main()
