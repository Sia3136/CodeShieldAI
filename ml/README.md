# CodeShieldAI — ML Pipeline, Training, Calibration & Honest Benchmarks (`ml/`)

This directory contains the complete reproducible ML pipeline behind CodeShield's **production ONNX models** (`c_cpp`, `java`, and `fp_triage`) **and** the **honestly rejected experiments** (`python`, `javascript`) that were gated out by out-of-distribution (OOD) evaluation.

---

## 1. Executive Summary: What Shipped vs. What Was Rejected

| Model | Base Model | Dataset (Train → Valid → Test) | Test `ROC-AUC` | Test `PR-AUC` | Test `F1` | Test `FPR` | OOD Check (500 Unseen Pairs) | Status |
|---|---|---|---:|---:|---:|---:|---|---|
| **CodeBERT** (`v2.0` baseline) | `microsoft/codebert-base` | PrimeVul (`23,948` valid / `24,788` test, `2.2%` vuln) | `0.8370` | `0.1163` | `0.0849` | `47.13%` | `96.67%` patched FPR (`60.7%` ties) | Baseline only |
| **GraphCodeBERT** (`v2.0` baseline) | `microsoft/graphcodebert-base` | PrimeVul (`24,788` test, `2.2%` vuln) | `0.8451` | `0.1141` | `0.0931` | `41.74%` | `96.00%` patched FPR (`61.3%` ties) | Baseline only |
| **`c_cpp` Classifier** (`v2.4.2`) | `Qwen2.5-Coder-1.5B` (LoRA) | PrimeVul (`1:5` train, `2.2%` vuln test) | **`0.8662`** | **`0.1715`** | **`0.2461`** | **`2.32%`** | Real-repo verified | **✅ SHIPPED** (`2.41 GB` INT8 ONNX) |
| **`java` Classifier** (`v3.2`) | `Qwen2.5-Coder-1.5B` (LoRA) | MegaVul (`9,744` train, `6,088` test, `5.7%` vuln) | **`0.9010`** | **`0.4908`** | **`0.4845`** | **`4.58%`** (`1.90%` strict) | Live `WebGoat`/`petclinic` verified | **✅ SHIPPED** (`2.41 GB` INT8 ONNX) |
| **FP-Triage Reranker** (`v4.4`) | `Qwen2.5-Coder-0.5B` (LoRA) | Real rule hits on `PrimeVul` + `MegaVul` (`1,152` train, `869` valid, `727` test, `12.0%` TP) | **`0.6684`** | **`0.3202`** (`2.7×` rand) | `0.2436` | **`-28.0%` FPs** (`t=0.425`) | `87.4%` TP recall (`76/87`) | **✅ SHIPPED** (`0.91 GB` INT8 ONNX, opt-in) |
| `python` Classifier (`v3.2`) | `Qwen2.5-Coder-1.5B` (LoRA) | `PyCode-Vul` (`3,558` in-dist test) | `0.9983` *(in-dist)* | `0.9977` *(in-dist)* | `0.9844` *(in-dist)* | `1.33%` *(in-dist)* | **`ROC-AUC = 0.4364`**, pairwise **`42.2%`** | **❌ REJECTED** (overfit / shortcut) |
| `javascript` Classifier (`v3.2`) | `Qwen2.5-Coder-1.5B` (LoRA) | Kaggle + `sijjeel` (`2,437` in-dist test) | `0.9583` *(in-dist)* | `0.9568` *(in-dist)* | `0.8740` *(in-dist)* | `13.34%` *(in-dist)* | **`ROC-AUC = 0.5750`**, **`FPR = 94.6%`** | **❌ REJECTED** (overfit / noise) |

> **Why we did this (key engineering takeaway):**
> In-distribution metrics **lied badly** on Python (`F1 = 0.9844` collapsed to `42.2%` pairwise accuracy on unseen Zenodo vuln/patch pairs — *worse than a coin flip!*). Adding a mandatory **OOD pair gate** caught both bad models before they could ever mislead a developer. Python, JS/TS, Go, and Rust instead use deterministic rules + cross-file taint + 5-ecosystem OSV checks.

---

## 2. Why Every Design Choice Was Made

1. **Audited & cleaned `v1_merged` first (`v2.0`–`v2.1`):**
   - Found **`523,956` raw rows**, **`1,997` conflicting labels** (identical normalized code labeled both `0` and `1`), and **`3,636` `train ∩ test` duplicate leaks**!
   - Also found **`44.89%`** of functions exceeded `256` tokens and **`25.69%`** exceeded `512` tokens — explaining why CodeBERT/GraphCodeBERT (truncated at `256`/`512`) missed bugs.
2. **Switched to `Qwen2.5-Coder-1.5B` + `2048`-token sliding windows (`v2.2`–`v2.3`):**
   - Zero silent truncation (`2048` window, `256` overlap) + Tree-sitter AST function splitting (`C`, `C++`, `Java`, `Go`, `Rust`).
3. **Matched real-world class imbalance (`1:5` train, natural `2.2%`–`5.7%` test) + temperature calibration (`v2.4`):**
   - Training with balanced `1:1` or heavy `pos_weight` inflated FPR. Winning recipe: **`1:5` train ratio + `pos_weight = 1.0` + post-hoc temperature scaling `T` on `valid`**, locking `warn` and `strict (FPR ≤ 2%)` thresholds *without ever peeking at `test`*.
   - Result on `c_cpp`: **`2.6×` higher F1** (`0.0931 → 0.2461`) and **`18×` lower FPR** (`41.74% → 2.32%`) vs. GraphCodeBERT!
4. **ONNX quantization benchmark (`v2.5`):**
   | Format | Disk (MB) | Load (s) | ms/fn (50-fn CPU) | Peak RAM (MB) | Spearman `r` vs FP32 | Verdict |
   |---|---:|---:|---:|---:|---:|---|
   | ONNX FP32 | `5,893.2` | `40.62` | `6,694.4` | `5,887.5` | `1.0000` | Reference |
   | Naive `QInt8` | `1,479.8` | `8.64` | `3,633.5` | `2,783.2` | `0.1814` | **Rejected** (destroyed ranking) |
   | Safe `QUInt8` | `2,144.4` | `13.20` | `5,012.3` | `2,122.4` | `0.8339` | Fallback only |
   | **`MatMulNBits` INT8 WO** | **`2,300.6`** | **`11.57`** | `10,039.4` | **`2,584.2`** | **`0.9991`** | **✅ Winner** (`0.0030` mean diff!) |
   - **SQLite scan cache lookup:** **`0.036 ms/fn`** (`~278,000×` faster than re-running inference!).
5. **FP-Triage `0.5B` reranker (`v4.4`):**
   - Instead of scoring every function with a `1.5B` model, we trained a tiny **`0.5B` (`907 MB` INT8)** model ONLY on lines already flagged by deterministic rules (`PrimeVul` + `MegaVul`).
   - Switched loader from `AutoTokenizer` (`75s+` boot) to standalone `tokenizers` + `intra_op_num_threads=8`: **`6.3s` load, `2.42s/sample` (`3.6×` CPU speedup)**.
   - Calibrated threshold locked at **`t = 0.425`** (accounts for `59.8% → 10%` class-prior shift): **`valid` `91.8%` recall / `34.3%` FP reduction**; unseen **`test` `87.4%` recall / `28.0%` FP reduction**.
   - **Strict safety invariant:** kept opt-in (`--triage`), scoped to **in-domain `c_cpp`/`java` by default**, runs *after* suppressions, and **never** downgrades secrets, archive escapes, or malicious/vulnerable dependencies.

---

## 3. Every File in `ml/` Explained

| File | Purpose |
|---|---|
| `audit_dataset.py` | Audits raw datasets for duplicates, label conflicts, cross-split leaks, language mix, and token length percentiles (`v2.0`). |
| `eval_primevul.py` | Reproducible evaluator for CodeBERT / GraphCodeBERT baselines on PrimeVul (`v2.0`). |
| `run_v2_0_baseline.py` | Runs the complete `v2.0` audit + baseline reproduction script (`reports/archive/v2_0_baseline.{md,json}`). |
| `clean_primevul.py` | Removes duplicates, label conflicts, and cross-split overlaps (`v2.1`). |
| `parser_treesitter.py` | Tree-sitter AST function/method splitter with exact line numbers for **C, C++, Java, Go, and Rust** (mirrored to `codeshield/_bundled/`). |
| `windowing.py` | Sliding-window tokenizer helper (`2048` tokens, `256` overlap, zero silent truncation; mirrored to `codeshield/_bundled/`). |
| `eval_v2_2_long_context.py` | Compares `256`/`512` truncation vs `2048` sliding-window recall on long functions (`v2.2`). |
| `tokenize_qwen.py` | Pre-tokenizes JSONL splits into Hugging Face Arrow datasets for Qwen LoRA training. |
| `train_qwen_lora.py` | Distributed (`accelerate` T4×2) LoRA fine-tuning script for `Qwen2ForSequenceClassification` (`r=16, alpha=32`). |
| `train_qwen_paired_lora.py` | Experimental paired vuln/patch ranking loss trainer (`v2.4` ablation). |
| `prepare_v2_4_datasets.py` | Builds `1:5` imbalanced real-ratio splits for `v2.4` winner training. |
| `calibrate_threshold.py` | Fits post-hoc temperature `T` on `valid` and locks `warn` / `FPR ≤ 2%` thresholds. |
| `eval_v2_4_final.py` | Unbiased single-pass `test` evaluator comparing locked Qwen operating points vs `v2.0` baselines. |
| `merge_and_export_onnx.py` | Merges LoRA adapter into base model, exports FP32 ONNX (`--opset 18`), quantizes to `MatMulNBits` INT8 WO, verifies logit agreement, writes `export_meta.json` (`--language`, `--thresholds-json`). |
| `benchmark_v2_5_cpu.py` | Compares FP32 vs `QInt8` vs `QUInt8` vs `MatMulNBits` INT8 WO (RAM, speed, Spearman `r`, cache speedup). |
| `scan_cache.py` | Content-addressed SQLite inference cache (`0.036 ms/fn`, mirrored to `codeshield/_bundled/`). |
| `prepare_multilang.py` | Early `v2.8` multi-language data prep utility. |
| `eval_v2_8.py` | Evaluates rules + taint on the manually curated AI-generated snippet benchmark (`ml/benchmarks/ai_generated_benchmark.json`). |
| `compare_baselines_live.py` | **Live CPU baseline diff:** runs `CodeBERT` & `GraphCodeBERT` vs `Qwen2.5-Coder-1.5B` INT8 ONNX & Hybrid on paired CVE functions (`primevul_test_paired.jsonl`) and `ml/benchmarks/ai_generated_benchmark.json` (`reports/v6_0_codebert_vs_qwen_live.{md,json}`). |
| `compute_bootstrap_ci.py` | `10,000`-resample 95% bootstrap confidence intervals & two-proportion z-test (`reports/v6_0_bootstrap_ci.{md,json}`). |
| `build_v3_2_datasets.py` | Builds leak-free Java (`MegaVul`), Python (`PyCode-Vul`), and JS (`Kaggle + sijjeel`) splits (`v3.2`). |
| `eval_v3_2_ood.py` | **OOD gate:** scores strictly unseen Zenodo `(vul_code, patch)` pairs (`500` each) — caught Python/JS failure before shipping! |
| `build_fp_triage_dataset.py` | Runs CodeShield's own rules on `PrimeVul` + `MegaVul` to create leak-free `(alert, context) → TP/FP` data for `v4.4`. |
| `calibrate_fp_triage.py` | Recall-guarded calibrator (`recall ≥ 90%`) for `fp_triage` (uses standalone `tokenizers` + 8-thread ORT). |

## 4. Exact Locked Thresholds (`config/thresholds.json`) & Cloud Deployment
- **`c_cpp`:** `T = 1.35`, `warn = 0.745`, `strict (FPR ≤ 2%) = 0.82`
- **`java`:** `T = 1.1616`, `warn = 0.505`, `strict (FPR ≤ 2%) = 0.75`
- **`fp_triage`:** `threshold = 0.425` (`valid` recall `91.8%`, `test` recall `87.4%`, `FP reduction = 28.0%`)
- All 3 exported `MatMulNBits` INT8 models are hosted on **Modal** (`codeshield-models` volume, `5.81 GB` total) via [`backend/modal_worker.py`](../backend/modal_worker.py) and live-verified `HTTP 200`.

## 5. Reproducing / Running Evaluation
```bash
# Check local ONNX model status & verify SHA-256
python -m codeshield download-models --verify-sha256 models/SHA256SUMS

# Re-run FP-triage threshold calibration
python ml/calibrate_fp_triage.py --onnx-dir models/fp_triage_v4_4_onnx --min-recall 0.90

# Re-run rules + AI-generated snippet evaluation
python ml/eval_v2_8.py
```
Training notebooks live in [`notebooks/`](../notebooks/) (`v4_4_fp_triage_t4x2.ipynb`, `v4_4_export_fp_triage_cpu.ipynb`, historical ones in `notebooks/archive/`). All raw reports live in [`reports/`](../reports/) and [`reports/archive/`](../reports/archive/).
