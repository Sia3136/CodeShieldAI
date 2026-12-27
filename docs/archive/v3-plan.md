# CodeShield v3 — Detailed Implementation & Run Plan

CodeShield v2 established a trustworthy, leak-free C/C++ ML model, an offline CLI + Git-hook scanner, a PR-gating GitHub Action, and basic Python cross-file taint tracing. **Version 3** turns it from a strong engineering system into a mature, multi-language developer security tool.

---

## 3.1 — Real-Repo Benchmarks, C/C++ Fixes & Rule Tuning
**Goal:** Measure real false positives & true positives on actual open-source codebases (not just synthetic snippets), and fix confirmed C/C++ gaps.

**Done (`v3.1.0`)**
- Tuned `PyGoat` (`47 → 18` hits, `-62%`) and `NodeGoat` (`43 → 8` hits, `-81%`); skipped `vendor/` & `*.min.*`; skipped code rules on `.md/.html/.css/.ipynb`; redacted `RULE-CWE-312`; fail-closed `--repo` validation (`996e83c`).
- Logged pre-fix C/C++ baselines on `Damn_Vulnerable_C_Program`, `vulnserver`, and `vulnerable-c-and-cpp` (rules + offline Qwen INT8 ONNX).

**Remaining To-Do**
1. **FP fixes:** skip `target/` + `.d` (`codeshield/gates.py`); ignore `printf(const char[])`, safe `= NULL` pointer init, and constant-only `malloc(10 * sizeof(int))` (`backend/hybrid_detection.py`).
2. **C/C++ rule gaps (`_scan_cpp`):** `CWE-190` add/sub/non-const `malloc`, `CWE-787`/`CWE-120` `memcpy`/`memmove`, `CWE-415`/`CWE-416` double-free/UAF, `CWE-369` div-by-zero, `CWE-674` unconditional recursion, optional `CWE-400`/`CWE-401`.
3. **C/C++ fix templates (`codeshield/fixes.py`):** add `CWE-190`, `369`, `415`, `416`, `476`, `674`, `787`, and expand `CWE-120`.
4. **Parser & warning:** install `tree-sitter`, `tree-sitter-c`, `tree-sitter-cpp` locally; emit an explicit warning instead of silently falling back to whole-file mode.
5. **More testing:** scan a **clean/benign C/C++ repo** (real FP check), an **older real CVE C/C++ tag**, **`DVWA` (PHP)**, and **`OWASP Juice Shop` (JS/TS)**; re-test DVCP/`vulnserver`/`vuln_cpp` with Tree-sitter + comment-stripped ablation; test offline OSV + `gitleaks`.
6. **Regression tests & CI:** add `codeshield/tests/test_v3_1_rules.py` and a GitHub Actions workflow running offline unit tests on push/PR.

**Done when:** Every tuned rule has a unit test preventing regression and before/after precision/alert counts are logged in `reports/`.

---

## 3.2 — Multi-Language ML Models & Bias Fixes (C/C++, PyVul & JsVul)
**Goal:** Extend calibrated fine-tuned ML coverage from **C/C++ only** to **Python** and **JavaScript/TypeScript**, and address the C/C++ length/complexity bias.

**Do**
1. Address C/C++ **length/complexity bias** (`Function1()=0.0001`, `program4.c=0.0694` vs `vulnserver.c=0.8633`, `program3.c=0.8330`): keep deterministic rules covering short unsafe calls, do not blindly lower calibrated thresholds, and test adding short vulnerable/patched C pairs in the next retrain.
2. Download **PyVul** (Python) and **JsVul** (JavaScript); verify licenses (plus PrimeVul license) and label quality.
3. Clean & verify zero cross-split leakage with:
   ```bash
   python ml/prepare_multilang.py --language python --input-jsonl data/pyvul/raw.jsonl --out-dir data/multilang_clean
   python ml/prepare_multilang.py --language javascript --input-jsonl data/jsvul/raw.jsonl --out-dir data/multilang_clean
   ```
4. Train `Qwen2.5-Coder-1.5B` LoRA using the proven **`v2.4.2` winning recipe**: `1:5` safe:vuln ratio, `pos_weight=1.0`, `2,048`-token windows, `--length-grouped`, Kaggle **GPU T4 x2** (guardrails: `fp32` trainable params, `keep_in_memory=True` on read-only Kaggle inputs, never train solely on balanced pairs).
5. Calibrate temperature `T` + thresholds **separately per language** in `config/thresholds.json` (monitor ECE drift under prior shift).
6. Export winning adapters to **`MatMulNBits` INT8 ONNX** (`ml/merge_and_export_onnx.py` with `use_external_data_format=True` and `--opset 18`) and verify `Spearman r >= 0.99`.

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

## 3.4 — Packaging, Hygiene & IDE Experience
**Goal:** Make installation, releases, and daily use effortless.

**Do**
1. Sync version numbers (`pyproject.toml`, `codeshield/__init__.py`, `RULES_VERSION`) to the active release tag.
2. Decouple `codeshield` from `backend/` & `ml/` `sys.path` imports so the wheel installs standalone (`python -m build`).
3. Add `codeshield download-models` / `codeshield update-db` CLI commands to pull the offline ONNX INT8 models and OSV snapshots in one step.
4. Fill `.env.example` and add a root `LICENSE`. *(Done: `CHANGELOG.md` added with release notes for `v1.0.0`, `v2.8.0`, and `v3.1.0`.)*
5. Add a lightweight **VS Code extension** wrapper that invokes `codeshield scan` on save (fast rules + secrets) and on demand (cached ML model) to render inline squiggly diagnostics and quick-fix templates.
6. Optional: add an opt-in CPU benchmark script checking **INT4 (`MatMulNBits` 4-bit)** against INT8 once `Spearman r >= 0.95` is confirmed (targeting `<3s/fn` on standard laptops).

**Done when:** A new developer can install `codeshield`, download offline assets once, disconnect Wi-Fi, and run CLI + hooks + VS Code diagnostics seamlessly.

---

## How to Access & Run v3 Steps
- **Today (v3.1 ready immediately):** Clone any target repo and run `python -m codeshield scan --repo <path> --all`.
- **v3.2 (Kaggle):** Reuse `ml/prepare_multilang.py`, `ml/tokenize_qwen.py`, `ml/train_qwen_lora.py`, `ml/eval_v2_4_final.py`, and `ml/merge_and_export_onnx.py`.
- **v3.3 & v3.4 (Local):** Extend `codeshield/` and `config/thresholds.json`, keeping `python codeshield/tests/test_v2_6_offline.py` and `test_v2_7_pr_scan.py` green at every milestone.
