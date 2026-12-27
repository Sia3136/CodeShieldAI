"""
FP-Triage Reranker Dataset Builder (CodeShield v4.4)
====================================================
Mines real (rule_finding + context_window) examples from our leak-free
datasets (`data/primevul_clean_v2_1/`, `data/multilang_v3_2/java/`) where
CodeShield's deterministic rule engine actually triggers.

Every sample inherits the REAL ground-truth vulnerability label:
  - label = 1  -> True Positive alert (rule fired on a genuinely vulnerable function)
  - label = 0  -> False Positive alert (rule fired on a genuinely safe function)

Strictly preserves original `train` / `valid` / `test` splits so zero leakage
is introduced. Designed for fast fine-tuning of a tiny reranker
(`Qwen/Qwen2.5-Coder-0.5B`) that runs ONLY on rule-flagged lines!

Usage:
    python ml/build_fp_triage_dataset.py --out-dir data/fp_triage_v4_4
"""

import argparse
import json
import sys
from collections import Counter
from pathlib import Path
from typing import Dict, List, Tuple

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "backend"))
sys.path.insert(0, str(REPO_ROOT / "ml"))

from hybrid_detection import rule_based_scan  # noqa: E402
from scan_cache import matching_rule_categories  # noqa: E402


def _extract_context(code: str, line_no: int, radius: int = 12) -> str:
    lines = code.splitlines()
    start = max(0, line_no - 1 - radius)
    end = min(len(lines), line_no + radius)
    numbered = []
    for idx in range(start, end):
        marker = ">>" if idx == line_no - 1 else "  "
        numbered.append(f"{marker} {idx + 1:4d} | {lines[idx]}")
    return "\n".join(numbered)


def _format_prompt(lang: str, cwe_id: str, title: str, snippet: str, context: str) -> str:
    return (
        f"LANG: {lang}\n"
        f"RULE: {cwe_id} - {title}\n"
        f"FLAGGED: {snippet}\n"
        f"CONTEXT:\n{context}\n"
        f"QUESTION: Is this rule alert a TRUE vulnerability (1) or a FALSE positive (0)?"
    )


def mine_jsonl(
    jsonl_path: Path,
    lang: str,
    fake_filename: str,
    max_rows: int = 25000,
) -> Tuple[List[Dict], Counter]:
    rows: List[Dict] = []
    counts: Counter = Counter()
    if not jsonl_path.exists():
        return rows, counts

    with jsonl_path.open("r", encoding="utf-8", errors="ignore") as f:
        for i, line in enumerate(f):
            if max_rows and i >= max_rows:
                break
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                continue
            code = rec.get("code") or rec.get("func") or ""
            label = rec.get("label")
            if label is None:
                label = rec.get("target")
            if not code or label not in (0, 1):
                continue
            if not matching_rule_categories(code):
                continue
            hits = rule_based_scan(code, filename=fake_filename)
            if not hits:
                continue
            # Keep up to 2 distinct rule hits per function to avoid flooding long files
            seen_cwe = set()
            for h in hits:
                cwe = h.get("cwe_id", "CWE-000")
                if cwe in seen_cwe:
                    continue
                seen_cwe.add(cwe)
                ctx = _extract_context(code, int(h.get("line", 1)), radius=12)
                rows.append({
                    "lang": lang,
                    "cwe_id": cwe,
                    "title": h.get("title", ""),
                    "severity": h.get("severity", "MEDIUM"),
                    "label": int(label),
                    "text": _format_prompt(lang, cwe, h.get("title", ""), h.get("content", ""), ctx),
                })
                counts[int(label)] += 1
                counts[f"{lang}:{cwe}"] += 1
                if len(seen_cwe) >= 2:
                    break
    return rows, counts


def main():
    parser = argparse.ArgumentParser(description="Build leak-free FP-triage reranker dataset.")
    parser.add_argument("--out-dir", type=Path, default=Path("data/fp_triage_v4_4"))
    parser.add_argument("--max-per-split", type=int, default=25000)
    args = parser.parse_args()

    sources = [
        ("c_cpp", Path("data/primevul_clean_v2_1"), "sample.c"),
        ("java", Path("data/multilang_v3_2/java"), "Sample.java"),
    ]
    args.out_dir.mkdir(parents=True, exist_ok=True)
    summary: Dict = {"splits": {}}

    for split in ("train", "valid", "test"):
        split_rows: List[Dict] = []
        split_counts: Counter = Counter()
        for lang, root, fname in sources:
            r, c = mine_jsonl(root / f"{split}.jsonl", lang, fname, max_rows=args.max_per_split)
            split_rows.extend(r)
            split_counts.update(c)
        out_file = args.out_dir / f"{split}.jsonl"
        with out_file.open("w", encoding="utf-8") as out:
            for item in split_rows:
                out.write(json.dumps(item, ensure_ascii=False) + "\n")
        tp, fp = split_counts[1], split_counts[0]
        summary["splits"][split] = {
            "total": len(split_rows),
            "tp_label_1": tp,
            "fp_label_0": fp,
            "tp_rate": round(tp / max(1, tp + fp), 4),
            "top_cwes": dict(Counter({k: v for k, v in split_counts.items() if isinstance(k, str)}).most_common(10)),
        }
        print(f"[FP-TRIAGE] {split}: {len(split_rows):,} alerts (TP={tp:,}, FP={fp:,}, TP%={100*tp/max(1,tp+fp):.1f}%) -> {out_file}")

    manifest_path = args.out_dir / "manifest.json"
    manifest_path.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(f"[FP-TRIAGE] Wrote manifest: {manifest_path}")


if __name__ == "__main__":
    main()
