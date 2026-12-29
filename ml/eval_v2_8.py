"""
Version 2.8 Evaluation: AI-Generated Code (C/C++, Python, JS) + Multi-File Taint
=================================================================================
Evaluates CodeShield v2.8 across:
  1. Manually reviewed AI-generated code set (`data_eval/ai_generated_benchmark.json`)
     broken down separately by language (C/C++, Python, JavaScript).
  2. Multi-file Python cross-file taint benchmark (vulnerable 2-file SQLi flow,
     vulnerable 3-file command injection flow, and sanitized parameterized flow).

Saves `reports/v2_8_multilang_eval.{json,md}`.
"""

import json
import sys
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))
sys.path.insert(0, str(REPO_ROOT / "backend"))

from codeshield.scanner import _run_rule_engine
from codeshield.secrets import scan_secrets_in_text
from codeshield.taint_python import analyze_python_files


def eval_ai_benchmark(path: Path):
    items = json.loads(path.read_text(encoding="utf-8"))
    by_lang = defaultdict(lambda: {"tp": 0, "fp": 0, "tn": 0, "fn": 0})
    details = []

    for it in items:
        code = it["code"]
        fname = it["filename"]
        lang = it["language"]
        y = int(it["label"])

        hits = scan_secrets_in_text(code, fname) + _run_rule_engine(code, fname)
        pred = 1 if len(hits) > 0 else 0

        if y == 1 and pred == 1:
            by_lang[lang]["tp"] += 1
        elif y == 0 and pred == 1:
            by_lang[lang]["fp"] += 1
        elif y == 0 and pred == 0:
            by_lang[lang]["tn"] += 1
        else:
            by_lang[lang]["fn"] += 1

        details.append({"id": it["id"], "language": lang, "label": y, "pred": pred, "hits": [h["cwe_id"] for h in hits]})

    summary = {}
    for lang, c in sorted(by_lang.items()):
        tp, fp, tn, fn = c["tp"], c["fp"], c["tn"], c["fn"]
        prec = tp / (tp + fp) if (tp + fp) else 0.0
        rec = tp / (tp + fn) if (tp + fn) else 0.0
        f1 = (2 * prec * rec / (prec + rec)) if (prec + rec) else 0.0
        fpr = fp / (fp + tn) if (fp + tn) else 0.0
        summary[lang] = {
            **c,
            "precision": round(prec, 4),
            "recall": round(rec, 4),
            "f1": round(f1, 4),
            "fpr": round(fpr, 4),
        }
    return summary, details


def eval_multifile_taint():
    cases = [
        {
            "name": "2-file SQLi (routes.py -> db.py)",
            "expected_vuln": True,
            "files": {
                "routes.py": "from db import run_user_query\ndef handle():\n    uid = request.args.get('id')\n    return run_user_query(uid)\n",
                "db.py": "def run_user_query(uid):\n    return cursor.execute(f\"SELECT * FROM users WHERE id = {uid}\")\n",
            },
        },
        {
            "name": "3-file Command Injection (api.py -> helpers.py -> runner.py)",
            "expected_vuln": True,
            "files": {
                "api.py": "from helpers import prepare\ndef endpoint():\n    host = request.form.get('host')\n    return prepare(host)\n",
                "helpers.py": "from runner import exec_ping\ndef prepare(target):\n    cmd = f\"ping -c 1 {target}\"\n    return exec_ping(cmd)\n",
                "runner.py": "import os\ndef exec_ping(command):\n    return os.system(command)\n",
            },
        },
        {
            "name": "2-file Safe Parameterized SQL (routes.py -> db.py)",
            "expected_vuln": False,
            "files": {
                "routes.py": "from db import run_safe_query\ndef handle():\n    uid = request.args.get('id')\n    return run_safe_query(uid)\n",
                "db.py": "def run_safe_query(uid):\n    return cursor.execute(\"SELECT * FROM users WHERE id = %s\", (uid,))\n",
            },
        },
    ]

    results = []
    for case in cases:
        res = analyze_python_files(case["files"])
        detected = len(res["findings"]) > 0
        results.append({
            "case": case["name"],
            "expected_vuln": case["expected_vuln"],
            "detected": detected,
            "correct": detected == case["expected_vuln"],
            "call_edges": len(res["call_graph_edges"]),
            "findings": [f["cwe_id"] for f in res["findings"]],
        })
    return results


def main():
    ai_summary, ai_details = eval_ai_benchmark(REPO_ROOT / "ml" / "benchmarks" / "ai_generated_benchmark.json")
    taint_results = eval_multifile_taint()

    report = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "ai_generated_benchmark_by_language": ai_summary,
        "ai_generated_details": ai_details,
        "multifile_python_taint": taint_results,
    }

    out_dir = REPO_ROOT / "reports"
    out_dir.mkdir(parents=True, exist_ok=True)
    json_path = out_dir / "v2_8_multilang_eval.json"
    md_path = out_dir / "v2_8_multilang_eval.md"

    # Skip rewriting timestamp-only churn if metrics & details are unchanged.
    if json_path.exists() and md_path.exists():
        try:
            prev = json.loads(json_path.read_text(encoding="utf-8"))
            if (
                prev.get("ai_generated_benchmark_by_language") == report["ai_generated_benchmark_by_language"]
                and prev.get("ai_generated_details") == report["ai_generated_details"]
                and prev.get("multifile_python_taint") == report["multifile_python_taint"]
            ):
                print(md_path.read_text(encoding="utf-8"))
                print("[eval_v2_8] Results unchanged — skipped timestamp rewrite.")
                return
        except Exception:
            pass

    json_path.write_text(json.dumps(report, indent=2), encoding="utf-8")

    md = [
        "# CodeShield v2.8 — Multi-Language, AI-Generated Code & Multi-File Taint Results",
        f"_Generated: {report['generated_at']}_",
        "",
        "## 1. Manually Reviewed AI-Generated Code Set (12 samples, deterministic rules + redacted secrets)",
        "",
        "| Language | TP | FP | TN | FN | Precision | Recall | F1 | FPR |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for lang, s in ai_summary.items():
        md.append(
            f"| `{lang}` | {s['tp']} | {s['fp']} | {s['tn']} | {s['fn']} | "
            f"{s['precision']:.4f} | {s['recall']:.4f} | **{s['f1']:.4f}** | {s['fpr']:.4f} |"
        )

    md.extend([
        "",
        "## 2. Cross-File Python Call Graph & Taint Tracing",
        "",
        "| Case | Expected | Detected | Pass | Call Edges | CWEs |",
        "|---|---|---|---|---:|---|",
    ])
    for t in taint_results:
        md.append(
            f"| {t['case']} | {'Vuln' if t['expected_vuln'] else 'Safe'} | "
            f"{'Vuln' if t['detected'] else 'Safe'} | {'PASS' if t['correct'] else 'FAIL'} | "
            f"{t['call_edges']} | {', '.join(t['findings']) or 'none'} |"
        )
    md.extend([
        "",
        "## 3. ML Model Coverage Status",
        "- **`c_cpp`:** Trained & evaluated (`PrimeVul v0.1`, `PR-AUC = 0.1715`, `ROC-AUC = 0.8662`, `F1 = 0.2461`, `FPR = 2.32%`).",
        "- **`python` / `javascript`:** Per-language threshold config ready (`config/thresholds.json`) and ingestion/audit script ready (`ml/prepare_multilang.py`) for **PyVul** / **JsVul** once downloaded.",
        "",
    ])

    md_text = "\n".join(md)
    (out_dir / "v2_8_multilang_eval.md").write_text(md_text, encoding="utf-8")
    print(md_text)


if __name__ == "__main__":
    main()
