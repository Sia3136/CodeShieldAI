"""
CodeShield v3.2 — Multi-Language Clean Dataset Builder (Python, JS, Java)
==========================================================================
Builds leak-free, deduplicated, conflict-free JSONL splits under
`data/multilang_v3_2/{python,javascript,java}/` with:
  - Normalized SHA-256 deduplication & conflicting-label removal
  - Guaranteed zero cross-split overlap (train ∩ valid = 0, train ∩ test = 0, valid ∩ test = 0)
  - Comment-stripped validation copy (`valid_nocomments.jsonl`) to catch spoiler bias
  - Real-world imbalanced valid/test for Java (`MegaVul`, ~5.8% vuln, 1:5 train)
  - Exact manifest saved to `reports/v3_2_datasets_manifest.{json,md}`
"""

import csv
import hashlib
import json
import random
import re
import shutil
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Set, Tuple

csv.field_size_limit(min(sys.maxsize, 2**31 - 1))

SEED = 42
OUT_ROOT = Path("data/multilang_v3_2")
REPORT_DIR = Path("reports")


def norm_hash(code: str) -> str:
    norm = re.sub(r"\s+", " ", (code or "").strip())
    if not norm:
        return ""
    return hashlib.sha256(norm.encode("utf-8", errors="ignore")).hexdigest()


def strip_comments(code: str, language: str) -> str:
    if language == "python":
        # Strip # line comments (simple heuristic, preserving line structure)
        lines = [re.sub(r"#.*$", "", ln) for ln in code.splitlines()]
        return "\n".join(lines)
    # C-style comments for JS / Java
    text = re.sub(r"/\*.*?\*/", "", code, flags=re.S)
    text = re.sub(r"//.*$", "", text, flags=re.M)
    return text


def dedup_and_clean(rows: List[Dict], language: str) -> Tuple[List[Dict], Dict[str, int]]:
    hash_labels: Dict[str, Set[int]] = defaultdict(set)
    valid_rows = []
    for r in rows:
        code = (r.get("func") or "").strip()
        if len(code) < 10:
            continue
        label = int(r["target"])
        h = norm_hash(code)
        if not h:
            continue
        hash_labels[h].add(label)
        valid_rows.append((h, label, {**r, "func": code, "target": label, "language": language, "norm_hash": h}))

    conflicts = {h for h, ls in hash_labels.items() if len(ls) > 1}
    seen = set()
    clean = []
    for h, _, obj in valid_rows:
        if h in conflicts or h in seen:
            continue
        seen.add(h)
        clean.append(obj)

    stats = {
        "raw_rows": len(rows),
        "clean_rows": len(clean),
        "duplicates_dropped": len(valid_rows) - len(clean) - sum(1 for h, _, _ in valid_rows if h in conflicts),
        "conflicts_dropped": len(conflicts),
    }
    return clean, stats


def write_jsonl(path: Path, rows: List[Dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        for r in rows:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")


def split_stats(rows: List[Dict]) -> Dict:
    n = len(rows)
    v = sum(1 for r in rows if r["target"] == 1)
    s = n - v
    ratio = round(s / v, 2) if v else 0.0
    avg_chars = round(sum(len(r["func"]) for r in rows) / n, 1) if n else 0.0
    return {"rows": n, "vuln": v, "safe": s, "vuln_pct": round(100 * v / n, 2) if n else 0.0, "safe_to_vuln": ratio, "avg_chars": avg_chars}


def verify_zero_overlap(train: List[Dict], valid: List[Dict], test: List[Dict]) -> Dict[str, int]:
    ht = {r["norm_hash"] for r in train}
    hv = {r["norm_hash"] for r in valid}
    he = {r["norm_hash"] for r in test}
    ov = {
        "train_valid": len(ht & hv),
        "train_test": len(ht & he),
        "valid_test": len(hv & he),
    }
    assert all(v == 0 for v in ov.values()), f"Overlap detected: {ov}"
    return ov


def save_language_bundle(language: str, train: List[Dict], valid: List[Dict], test: List[Dict], clean_stats: Dict, notes: str) -> Dict:
    lang_dir = OUT_ROOT / language
    write_jsonl(lang_dir / "train.jsonl", train)
    write_jsonl(lang_dir / "valid.jsonl", valid)
    write_jsonl(lang_dir / "test.jsonl", test)

    valid_nc = [{**r, "func": strip_comments(r["func"], language)} for r in valid]
    write_jsonl(lang_dir / "valid_nocomments.jsonl", valid_nc)

    ov = verify_zero_overlap(train, valid, test)
    return {
        "language": language,
        "notes": notes,
        "cleaning": clean_stats,
        "overlap": ov,
        "splits": {
            "train": split_stats(train),
            "valid": split_stats(valid),
            "test": split_stats(test),
        },
    }


def build_python() -> Dict:
    train_raw = []
    with open("data/pyvul/pycode_vul/PyCode_Vul- train-set.csv", "r", encoding="utf-8", errors="ignore", newline="") as f:
        for row in csv.DictReader(f):
            code = row.get("vulnerable_function_source") or ""
            label = int(str(row.get("label", "0")).strip() or 0)
            if code.strip():
                train_raw.append({"func": code, "target": label, "source": "pycode_vul_train", "cwe": row.get("cwe_ids", ""), "repo": row.get("repo", "")})

    test_raw = []
    with open("data/pyvul/pycode_vul/PyCode_Vul test-set.csv", "r", encoding="utf-8", errors="ignore", newline="") as f:
        for row in csv.DictReader(f):
            code = row.get("function_code") or ""
            label = int(str(row.get("class", "0")).strip() or 0)
            if code.strip():
                test_raw.append({"func": code, "target": label, "source": "pycode_vul_test", "cwe": row.get("cwe_ids", ""), "repo": row.get("repo", "")})

    train_clean, st_tr = dedup_and_clean(train_raw, "python")
    test_clean, st_te = dedup_and_clean(test_raw, "python")

    # Remove any test hashes from train_clean so official test stays strictly unseen
    test_hashes = {r["norm_hash"] for r in test_clean}
    dropped_leak = sum(1 for r in train_clean if r["norm_hash"] in test_hashes)
    train_pool = [r for r in train_clean if r["norm_hash"] not in test_hashes]

    rng = random.Random(SEED)
    rng.shuffle(train_pool)
    n_val = int(0.15 * len(train_pool))
    valid = train_pool[:n_val]
    train = train_pool[n_val:]

    clean_stats = {
        "raw_rows": st_tr["raw_rows"] + st_te["raw_rows"],
        "clean_rows": len(train) + len(valid) + len(test_clean),
        "duplicates_dropped": st_tr["duplicates_dropped"] + st_te["duplicates_dropped"],
        "conflicts_dropped": st_tr["conflicts_dropped"] + st_te["conflicts_dropped"],
        "cross_split_leak_removed": dropped_leak,
    }
    return save_language_bundle(
        "python", train, valid, test_clean, clean_stats,
        "S-AIR-L/PyCode-Vul (MIT). Official test held out unseen; train/valid carved 85/15 from train-set.csv.",
    )


def build_javascript() -> Dict:
    rows = []
    # 1. Kaggle 10-CWE JS dataset (clean npm safe files + advisory vulns)
    kj = Path("data/jsvul/kaggle_js_vuln")
    for jp in kj.rglob("*.json"):
        try:
            obj = json.loads(jp.read_text(encoding="utf-8", errors="ignore"))
        except Exception:
            continue
        is_vul = bool(obj.get("is_vulnerable"))
        code = obj.get("vulnerable_code") if is_vul else (obj.get("code") or obj.get("fixed_code") or obj.get("vulnerable_code"))
        if not code:
            continue
        cwe = ""
        meta = obj.get("metadata") or {}
        if isinstance(meta, dict):
            cwe = str(meta.get("cwe", meta.get("cwe_id", "")))
        rows.append({"func": code, "target": 1 if is_vul else 0, "source": "kaggle_js_vuln", "cwe": cwe})

    # 2. sijjeel/js-vuln-dataset parquet splits (use non-overlapping samples to enrich JS coverage)
    try:
        import pyarrow.parquet as pq
        for pf in sorted(Path("data/jsvul/sijjeel_js_vuln/data").glob("*.parquet")):
            t = pq.read_table(pf, columns=["code", "label"])
            for code, lbl in zip(t["code"].to_pylist(), t["label"].to_pylist()):
                if code:
                    rows.append({"func": code, "target": int(lbl), "source": f"sijjeel_{pf.stem}", "cwe": ""})
    except Exception as e:
        print(f"[WARN] Could not read sijjeel parquet: {e}")

    clean, st = dedup_and_clean(rows, "javascript")
    rng = random.Random(SEED)
    rng.shuffle(clean)
    n = len(clean)
    n_val = int(0.15 * n)
    n_test = int(0.15 * n)
    valid = clean[:n_val]
    test = clean[n_val:n_val + n_test]
    train = clean[n_val + n_test:]
    return save_language_bundle(
        "javascript", train, valid, test, st,
        "Merged Kaggle 10-CWE JS dataset + sijjeel/js-vuln-dataset (deduplicated, conflict-free, 70/15/15 split). Note: ~50/50 balanced; monitor FPR on real JS repos.",
    )


def build_java() -> Dict:
    mv = json.loads(Path("data/java/megavul_simple.json").read_text(encoding="utf-8", errors="ignore"))
    rows = []
    for it in mv:
        is_vul = bool(it.get("is_vul"))
        # For vulnerable records, func_before is the vulnerable code; for non-vul, func is the safe code.
        code = (it.get("func_before") or "") if is_vul else (it.get("func") or "")
        if not code.strip():
            continue
        rows.append({
            "func": code,
            "target": 1 if is_vul else 0,
            "source": "megavul_java",
            "cwe": ",".join(it.get("cwe_ids") or []),
            "repo": it.get("repo_name", ""),
        })

    clean, st = dedup_and_clean(rows, "java")
    # Stratified 70/15/15 keeping REAL imbalance (~5.8% vuln) in valid & test,
    # and downsampling train to the winning v2.4.2 1:5 safe:vuln ratio!
    vulns = [r for r in clean if r["target"] == 1]
    safes = [r for r in clean if r["target"] == 0]
    rng = random.Random(SEED)
    rng.shuffle(vulns)
    rng.shuffle(safes)

    nv_val, nv_test = int(0.15 * len(vulns)), int(0.15 * len(vulns))
    ns_val, ns_test = int(0.15 * len(safes)), int(0.15 * len(safes))

    valid = vulns[:nv_val] + safes[:ns_val]
    test = vulns[nv_val:nv_val + nv_test] + safes[ns_val:ns_val + ns_test]
    train_vulns = vulns[nv_val + nv_test:]
    train_safes = safes[ns_val + ns_test:]
    max_safes = min(len(train_safes), 5 * len(train_vulns))
    train = train_vulns + train_safes[:max_safes]

    rng.shuffle(train)
    rng.shuffle(valid)
    rng.shuffle(test)

    st["train_safe_pool_total"] = len(train_safes)
    st["train_safe_downsampled_to_1_5"] = max_safes
    return save_language_bundle(
        "java", train, valid, test, st,
        "MegaVul Java (megavul_simple.json). Real-world imbalance preserved in valid/test; train uses winning v2.4.2 1:5 safe:vuln ratio.",
    )


def main():
    # Remove metrics-only js_vuln_v1 (no source code column)
    v1_dir = Path("data/jsvul/js_vuln_v1")
    if v1_dir.exists():
        shutil.rmtree(v1_dir)
        print("[DEL] Removed metrics-only data/jsvul/js_vuln_v1/ (no source code)")

    manifest = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "seed": SEED,
        "languages": {
            "python": build_python(),
            "javascript": build_javascript(),
            "java": build_java(),
        },
    }

    REPORT_DIR.mkdir(parents=True, exist_ok=True)
    (REPORT_DIR / "v3_2_datasets_manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")

    md = [
        "# CodeShield v3.2 — Multi-Language Dataset Manifest",
        f"_Generated: {manifest['generated_at']}_",
        "",
        "All splits verified: **0 duplicates**, **0 conflicting labels**, **0 cross-split overlap**.",
        "Each language also includes `valid_nocomments.jsonl` to measure comment-shortcut bias.",
        "",
        "| Language | Split | Rows | Vuln (1) | Safe (0) | Vuln % | Safe:Vuln | Avg Chars | Overlap (tr∩va / tr∩te / va∩te) |",
        "|---|---|---:|---:|---:|---:|---:|---:|---|",
    ]
    for lang, info in manifest["languages"].items():
        ov = info["overlap"]
        ov_str = f"{ov['train_valid']} / {ov['train_test']} / {ov['valid_test']}"
        for sp in ("train", "valid", "test"):
            s = info["splits"][sp]
            md.append(
                f"| `{lang}` | `{sp}` | {s['rows']:,} | {s['vuln']:,} | {s['safe']:,} | "
                f"{s['vuln_pct']:.2f}% | 1:{s['safe_to_vuln']:.2f} | {s['avg_chars']:.0f} | `{ov_str}` |"
            )

    md.extend(["", "## Dataset Notes"])
    for lang, info in manifest["languages"].items():
        c = info["cleaning"]
        md.append(
            f"- **`{lang}`**: {info['notes']} "
            f"(raw={c['raw_rows']:,}, clean={c['clean_rows']:,}, dups_dropped={c['duplicates_dropped']:,}, conflicts_dropped={c['conflicts_dropped']:,})"
        )

    md_text = "\n".join(md) + "\n"
    (REPORT_DIR / "v3_2_datasets_manifest.md").write_text(md_text, encoding="utf-8")
    print(md_text)


if __name__ == "__main__":
    main()
