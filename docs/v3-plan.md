# CodeShield v3 — Detailed Implementation & Run Plan

CodeShield v2 established a trustworthy, leak-free C/C++ ML model, an offline CLI + Git-hook scanner, a PR-gating GitHub Action, and basic Python cross-file taint tracing. **Version 3** turns it from a strong engineering system into a mature, multi-language developer security tool.

---

## 3.1 — Real-Repo Benchmarks & Rule Tuning
**Goal:** Measure real false positives & true positives on actual open-source codebases (not just synthetic snippets).

**Do**
1. Clone 2–4 real repos locally (outside git): e.g., `DVWA` (PHP), `PyGoat` (Python), `OWASP Juice Shop` (JS/TS), and one small C/C++ repo.
2. Run CodeShield v2 against each:
   ```bash
   python -m codeshield scan --repo ../PyGoat --all --format json --out reports/v3_1_pygoat.json
   python -m codeshield scan --repo ../juice-shop --all --format json --out reports/v3_1_juiceshop.json
   python -m codeshield scan --repo ../c_repo --all --use-model --format json --out reports/v3_1_c_repo.json
   ```
3. Manually triage the top 30 alerts per repo; record precision & noisy regexes in `reports/v3_1_real_repo_eval.md`.
4. Tighten noisy rules in `backend/hybrid_detection.py` and re-run to verify FPR drop.

**Done when:** Every tuned rule has a unit test preventing regression and real-repo precision/alert counts are logged.

---

## 3.2 — Multi-Language ML Models (PyVul & JsVul)
**Goal:** Extend calibrated fine-tuned ML coverage from **C/C++ only** to **Python** and **JavaScript/TypeScript**.

**Do**
1. Download **PyVul** (Python) and **JsVul** (JavaScript); verify licenses and label quality.
2. Clean & verify zero cross-split leakage with:
   ```bash
   python ml/prepare_multilang.py --language python --input-jsonl data/pyvul/raw.jsonl --out-dir data/multilang_clean
   python ml/prepare_multilang.py --language javascript --input-jsonl data/jsvul/raw.jsonl --out-dir data/multilang_clean
   ```
3. Train `Qwen2.5-Coder-1.5B` LoRA using the proven **`v2.4.2` winning recipe**: `1:5` safe:vuln ratio, `pos_weight=1.0`, `2,048`-token windows, `--length-grouped`, Kaggle **GPU T4 x2**.
4. Calibrate temperature `T` + thresholds **separately per language** in `config/thresholds.json` (never share one threshold across languages!).
5. Export winning adapters to **`MatMulNBits` INT8 ONNX** (`ml/merge_and_export_onnx.py`) and verify `Spearman r >= 0.99`.

**Done when:** Separate unseen test reports (`PR-AUC`, `ROC-AUC`, `F1`, `FPR`) exist for `c_cpp`, `python`, and `javascript`.

---

## 3.3 — Expanded Cross-File Taint & ML Explainability
**Goal:** Close the gap with CodeQL/Semgrep on multi-file tracking and make ML warnings actionable at line level.

**Do**
1. Extend cross-file AST call-graph & source-to-sink taint tracing to **JavaScript/TypeScript** (using `tree-sitter-javascript` / `tree-sitter-typescript`) for Express/Fastify routes → controllers → sinks (`eval`, `child_process.exec`, raw SQL, `res.send` XSS).
2. Add **line-level explainability** for `CWE-ML` warnings:
   - Offline default: sliding-window peak line range + Integrated Gradients / occlusion token highlighting (no external API).
   - Strictly opt-in: optional local Ollama / API explanation explaining the flagged lines and proposing a patch diff (never enabled by default).
3. Add an automatic **offline OSV snapshot updater** script (`scripts/update_offline_osv.py`) so air-gapped teams can refresh `data/offline_osv.json` cleanly once per week.

**Done when:** Cross-file JS/TS taint tests pass (2-file + 3-file + sanitized) and ML warnings show highlighted peak lines.

---

## 3.4 — Packaging & IDE Experience
**Goal:** Make installation and daily use effortless.

**Do**
1. Build an installable wheel (`python -m build`) and add a `codeshield download-models` / `codeshield update-db` CLI command to pull the offline ONNX INT8 models and OSV snapshots in one step.
2. Add a lightweight **VS Code extension** wrapper that invokes `codeshield scan` on save (fast rules + secrets) and on demand (cached ML model) to render inline squiggly diagnostics and quick-fix templates.
3. Optional: add an opt-in CPU benchmark script checking **INT4 (`MatMulNBits` 4-bit)** against INT8 once `Spearman r >= 0.95` is confirmed (targeting `<3s/fn` on standard laptops).

**Done when:** A new developer can install `codeshield`, download offline assets once, disconnect Wi-Fi, and run CLI + hooks + VS Code diagnostics seamlessly.

---

## How to Access & Run v3 Steps
- **Today (v3.1 ready immediately):** Clone any target repo and run `python -m codeshield scan --repo <path> --all`.
- **v3.2 (Kaggle):** Reuse `ml/prepare_multilang.py`, `ml/tokenize_qwen.py`, `ml/train_qwen_lora.py`, `ml/eval_v2_4_final.py`, and `ml/merge_and_export_onnx.py`.
- **v3.3 & v3.4 (Local):** Extend `codeshield/` and `config/thresholds.json`, keeping `python codeshield/tests/test_v2_6_offline.py` and `test_v2_7_pr_scan.py` green at every milestone.
