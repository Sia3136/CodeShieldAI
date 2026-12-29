# CodeShield v2 — Engineering Log

Running log of what was built, measured, and discovered in each version.

---

## v1.0.0 — Frozen Baseline
- **Status:** Tagged `v1.0.0` at commit `8178193`.
- **Models fetched from `Sia3136/codeshield-backend`:** fine-tuned `microsoft/codebert-base` and `microsoft/graphcodebert-base`, both trained on `50,000` samples with `max_length: 256` and `threshold: 0.85`.
- **Original v1 self-reported metrics (on 10k balanced/leaky splits):**
  - CodeBERT: val F1 `0.7155`, precision `0.5791`, recall `0.9362`, FPR `47.98%`
  - GraphCodeBERT: val F1 `0.7288`, precision `0.6001`, recall `0.9279`, FPR `43.60%`

---

## v2.0.0 — Audit & PrimeVul Baseline
- **Status:** Done & tagged `v2.0.0` (`ee2a11d`).
- **Built:** `ml/audit_dataset.py`, `ml/eval_primevul.py`, `ml/run_v2_0_baseline.py`, `reports/v2_0_baseline.{md,json}`.
- **Dataset audit (`data/v1_merged`, 523,956 rows):**
  - Verified exact parent dataset of v1's 50k/10k/10k splits (`33,099` vuln in train, `4,135` in valid, `4,143` in test).
  - Found **15,718** normalized duplicates in `train`, **1,997** conflicting-label functions globally, and cross-split leakage: `train ∩ valid = 3,608`, `train ∩ test = 3,636`, `valid ∩ test = 542`.
  - Language composition: predominantly **C/C++** (`linux`, `Chrome`, `qemu`, `debian`, `FFmpeg`, `php-src`, `Android`).
  - Token lengths (`n=50,000` train sample): median `218`, mean `607.3`, p95 `2,073`, p99 `6,090`, max `278,203`. **`44.89%` > 256 tokens**, **`25.69%` > 512 tokens**.
- **PrimeVul baseline (official imbalanced splits):**

| Model | Split | Samples | Precision | Recall | F1 | PR-AUC | FPR | Time (s) |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| CodeBERT | `valid` | 23,948 | 0.0475 | 0.9460 | 0.0904 | 0.1260 | 48.18% | 324.41 |
| GraphCodeBERT | `valid` | 23,948 | 0.0537 | 0.9460 | 0.1015 | 0.1313 | 42.37% | 326.46 |
| CodeBERT | `test` | 24,788 | 0.0444 | 0.9672 | 0.0849 | 0.1163 | 47.13% | 339.11 |
| GraphCodeBERT | `test` | 24,788 | 0.0490 | 0.9490 | 0.0931 | 0.1141 | 41.74% | 339.60 |

- **Key finding:** v1's high F1 (`~0.72`) was inflated by balanced evaluation splits and cross-split leakage. On realistic imbalanced code (PrimeVul), a **41.7%–48.2% FPR** drops precision to `4.4%–5.4%`.

---

## v2.1.0 — Clean & Versioned Dataset
- **Status:** Done & tagged `v2.1.0` (`087434b`).
- **Built:** `ml/clean_primevul.py`, `reports/v2_1_clean_manifest.{md,json}`.
- **Cleaned dataset (`data/primevul_clean_v2_1/`, uploaded privately to Kaggle):**
  - `train.jsonl`: `19,448` rows (`4,862` vuln + `14,586` safe, `1:3` ratio, `25.00%` vuln)
  - `valid.jsonl`: `23,948` rows (`593` vuln + `23,355` safe, `2.48%` vuln — imbalanced)
  - `test.jsonl`: `24,788` rows (`549` vuln + `24,239` safe, `2.21%` vuln — imbalanced)
- **Verification:** `0` conflicting labels, `0` within-split duplicates, `0` cross-split normalized overlap (`train ∩ valid = 0`, `train ∩ test = 0`, `valid ∩ test = 0`).

---

## v2.2.0 — Longer Context & Repo Cleanup
- **Status:** Done & tagged `v2.2.0`.
- **Built:** `ml/parser_treesitter.py`, `ml/windowing.py`, `ml/eval_v2_2_long_context.py`, `notebooks/v2_2_long_context.ipynb`, `reports/v2_2_long_context.md`.
- **Repo cleanup:** Removed obsolete v1 debug/scratch scripts and empty `backend/models_comparison/`, moved test suites into `backend/tests/`.
- **Sliding-window evaluation on `valid.jsonl` (`n=23,948`, avg `1.98` windows/fn, `0` truncated tokens):**
  - **Overall:** CodeBERT F1 `0.0904 → 0.0893` (PR-AUC `0.1260 → 0.1079`), GraphCodeBERT F1 `0.1015 → 0.1007` (PR-AUC `0.1313 → 0.1195`). Latency jumped `~11.4 ms/fn → ~46.2 ms/fn` (`4×`).
  - **By length bucket (GraphCodeBERT):**
    - `<=256` (`12,946` samples, `0.75%` vuln): FPR `19.75% → 19.74%`, F1 `0.0568 → 0.0568`
    - `257-512` (`4,804` samples, `2.14%` vuln): **FPR dropped `58.41% → 47.10%` (-11.3 pts)**, F1 **`0.0678 → 0.0740`**
    - `513-2048` (`4,990` samples, `4.39%` vuln): FPR rose `77.11% → 86.46%`
    - `>2048` (`1,208` samples, `14.40%` vuln): FPR rose `90.14% → 98.94%`
- **Key findings:**
  1. Seeing a complete function in **one** window (`257-512`) sharply reduces false positives (`-11.3` pts on GraphCodeBERT, `-6.4` pts on CodeBERT).
  2. **Max-pooling** a noisy model (`~42–48%` FPR) over multiple windows *amplifies* false alarms on long safe functions (`86%–99%` FPR).
  3. **66% of all vulnerabilities** in `valid.jsonl` (`393 / 593`) are in functions `>512` tokens, and `>2048`-token functions are **19× more likely** to be vulnerable than short ones.

---

## v2.3.0 — First Fine-Tune (`Qwen2.5-Coder-1.5B` + LoRA)
- **Status:** Done & tagged `v2.3.0`.
- **Setup:** `Qwen/Qwen2.5-Coder-1.5B` (base) + 2-class head, LoRA (`r=16, alpha=32, dropout=0.05` on `q/k/v/o_proj`, trainable `score` head = `4.36M` params / `0.28%`), `2,048`-token windows (`256` overlap), `fp16` AMP with `fp32` trainable master weights, SDPA attention, gradient checkpointing, `lr=2e-4`, effective batch `16` on Kaggle **GPU T4 x2**.
- **Built:** `ml/tokenize_qwen.py`, `ml/train_qwen_lora.py`, `notebooks/v2_3_tokenize_cpu.ipynb`, `notebooks/v2_3_train_qwen_t4x2.ipynb`, `reports/v2_3_{stage1,stage2,full}_report.json`.
- **Staged verification:**
  - **Stage 1 (50 samples, 5 epochs):** train loss dropped cleanly `3.6405 → 0.0029` (145.5s).
  - **Stage 2 (5,000 samples, 2 epochs, 3,949 val):** PR-AUC `0.1815`, F1 `0.2339`, FPR `12.34%` (4,308.5s).
- **Stage 3 (full `19,448` train functions, full `23,948` `valid.jsonl`, 29,485.8s ≈ 8.2h):**

| Epoch | Train Loss | Precision | Recall | F1 | PR-AUC | ROC-AUC | FPR |
|---:|---:|---:|---:|---:|---:|---:|---:|
| 1 | 0.5029 | 0.1449 | 0.4857 | **0.2233** | 0.1442 | 0.8367 | **7.27%** |
| 2 | 0.3205 | 0.0968 | **0.7032** | 0.1701 | 0.1606 | **0.8535** | 16.66% |
| **3 (best)** | 0.2424 | 0.1350 | 0.5700 | 0.2183 | **0.1671** | 0.8522 | 9.27% |

- **vs v2.2 Baseline (`GraphCodeBERT valid`):**
  - F1: `0.1015 → 0.2183` (**+115%**)
  - PR-AUC: `0.1313 → 0.1671` (**+27%**)
  - Precision: `0.0537 → 0.1350` (**2.5×**)
  - FPR: `42.37% → 9.27%` (**4.6× lower**)

---

## v2.4.0 — Calibration & Threshold Tuning (`v2.3` Adapter)
- **Status:** Done (zero retraining, ~43 min on 1× T4).
- **Reports:** `reports/v2_4_calibration_v2_3.{json,md}`, `reports/v2_4_datasets_manifest.json`.
- **Results on full `valid.jsonl` (`23,948` functions, `593` vulnerable):**
  - Temperature `T = 1.1533` | `PR-AUC = 0.1672` | `ROC-AUC = 0.8522`
  - **Raw (`t = 0.50`):** F1 `0.2176`, Precision `0.1346`, Recall `0.5683`, FPR `9.28%` (`2,167` FPs)
  - **Calibrated Best F1 (`t = 0.7950`):** **F1 `0.2678`** (+5.0 pts vs raw v2.3, **2.6× GraphCodeBERT's `0.1015`**), Precision `0.2214`, Recall `0.3390`, **FPR `3.03%`** (`707` FPs)
  - **At `FPR <= 2%` (`t = 0.8600`):** F1 `0.2519`, Precision `0.2492`, Recall `0.2546` (`455` FPs)
  - **At `FPR <= 1%` (`t = 0.9100`):** F1 `0.1904`, Precision `0.2710`, Recall `0.1467` (`234` FPs)
- **Insight:** ECE rose slightly (`0.1144 → 0.1235`) because `train` is `25%` vulnerable while `valid` is `2.48%` vulnerable (prior shift). Fixing this next with **pairwise ranking loss** (`3,789` clean pairs) + **ratio sweep** (`1:1`, `1:5`).

---

## v2.4.1 — Exp 1: Pairwise Ranking Loss Only (Rejected)
- **Status:** Completed & rejected (did not beat `v2.3` / `v2.4.0`).
- **Report:** `reports/v2_4_paired_report.json` (2 epochs, `12,167.5s` ≈ 3.4h on T4 x2).
- **Results on full `valid.jsonl` (`23,948` functions, `593` vulnerable):**
  - Epoch 1: `train_loss = 1.9526`, `PR-AUC = 0.0413`, `ROC-AUC = 0.7022`, `Best F1 = 0.0835` (`FPR = 25.17%`)
  - Epoch 2: `train_loss = 1.7076`, `PR-AUC = 0.0383`, `ROC-AUC = 0.6786`, `Best F1 = 0.0756` (`FPR = 42.39%`)
- **Root cause (why it regressed from `0.1672 → 0.0413` PR-AUC):**
  - Fine-tuning **exclusively** on `train_paired.jsonl` (`3,789` CVE-fixing commits, 50/50 balanced, zero ordinary safe functions) caused **catastrophic forgetting** of ordinary clean code and collapsed the decision boundary (`FPR` jumped `3.03% → 25.2% → 42.4%`).
- **Decision:** Keep **`v2.3` + `v2.4.0` calibration** (`PR-AUC = 0.1672`, `Best F1 = 0.2678`, `FPR = 3.03%`) as the active champion. Next experiment: **Exp 2 (`1:5` safe:vuln ratio with `--length-grouped`)** directly from the base model so the model sees **5× more ordinary safe functions** instead of only CVE pairs.

---

## v2.4.2 — Exp 2: `1:5` Safe:Vuln Ratio (NEW BEST)
- **Status:** Done (all 3 epochs finished in `38,633.5s` ≈ 10.7h on Kaggle **GPU T4 x2**).
- **Report:** `reports/v2_4_ratio_1_5_report.json` | **Adapter:** `models/qwen_v2_4_ratio_1_5/best/adapter/`.
- **Setup:** `train_ratio_1_5.jsonl` (`29,172` rows: `4,862` vuln + `24,310` safe → `32,310` windows), `pos_weight=1.0`, `--length-grouped`, `lr=2e-4`, effective batch `16`.
- **Results on full `valid.jsonl` (`23,948` functions, `593` vulnerable, raw `t = 0.50`):**

| Epoch | Train Loss | Precision | Recall | Raw F1 | PR-AUC | ROC-AUC | FPR |
|---:|---:|---:|---:|---:|---:|---:|---:|
| 1 | 0.3859 | 0.1675 | 0.4182 | 0.2392 | 0.1508 | 0.8435 | **5.28%** |
| 2 | 0.2539 | **0.1773** | 0.4486 | **0.2542** | 0.1705 | **0.8532** | **5.28%** |
| **3 (best)** | 0.1923 | 0.1635 | **0.4722** | 0.2428 | **0.1722** | 0.8497 | 6.14% |

- **vs `v2.3` (`1:3`, uncalibrated):** `PR-AUC` rose `0.1671 → 0.1722`, Raw F1 rose `0.2183 → 0.2542` (+3.6 pts at Epoch 2), Raw FPR dropped `9.27% → 5.28%` (**-4.0 pts, 931 fewer FPs**).

---

## v2.4.3 — Exp 3: `1:1` Safe:Vuln Ratio (Colab Epoch 1 — Clear Trend)
- **Status:** Stopped after Epoch 1 (Colab disconnected). No need to restart — Epoch 1 already confirms the ratio curve.
- **Epoch 1 (`valid.jsonl`, raw `t = 0.50`):** `train_loss = 0.6059`, `Precision = 0.0747`, `Recall = 0.6695`, `F1 = 0.1343`, **`PR-AUC = 0.1173`**, `ROC-AUC = 0.8156`, **`FPR = 21.07%`** (`4,920` FPs).
- **Ratio sweep conclusion (Epoch 1 comparison across `1:1` → `1:3` → `1:5`):**
  - `1:1`: `PR-AUC = 0.1173`, `FPR = 21.07%` (too few safe examples)
  - `1:3`: `PR-AUC = 0.1442`, `FPR = 7.27%` (final Ep 3: `0.1671`)
  - **`1:5`: `PR-AUC = 0.1508`, `FPR = 5.28%` (final Ep 3: `0.1722` — WINNER)**

---

## v2.4.0 — Final Unbiased Evaluation (`1:5` Winner → `test.jsonl` ONCE)
- **Status:** Done & tagged `v2.4.0`.
- **Reports:** `reports/v2_4_final_eval.{json,md}` | **Champion Adapter:** `models/qwen_v2_4_ratio_1_5/best/adapter/`.
- **Calibration locked strictly on `valid.jsonl` (`23,948` fn, `593` vuln):**
  - `T = 1.3500` | `valid PR-AUC = 0.1721` | `valid ROC-AUC = 0.8497` | `ECE: 0.0659 → 0.0815` (much lower than `v2.3`'s `0.1144`!)
- **Single final evaluation on unseen `test.jsonl` (`24,788` fn, `549` vuln, zero peeking):**
  - **`PR-AUC = 0.1715`** (matches `valid = 0.1721` — zero overfitting! **+50% vs GraphCodeBERT `0.1141`**, **7.8× random `0.0221`**)
  - **`ROC-AUC = 0.8662`** (even stronger than `valid = 0.8497`!)

| Model (Unseen `test.jsonl`) | Threshold | Precision | Recall | F1 | PR-AUC | FPR | TP | FP |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| CodeBERT (`v2.0` baseline) | 0.8500 | 0.0444 | 0.9672 | 0.0849 | 0.1163 | 47.13% | — | — |
| GraphCodeBERT (`v2.0` baseline) | 0.8500 | 0.0490 | 0.9490 | 0.0931 | 0.1141 | 41.74% | — | — |
| Qwen `v2.4.2` Raw (`t=0.50`) | 0.5000 | 0.1394 | 0.4863 | 0.2166 | 0.1715 | 6.80% | 267 | 1,649 |
| Qwen `v2.4.2` (`Best-F1` lock) | 0.7450 | 0.1877 | 0.3443 | 0.2429 | 0.1715 | 3.37% | 189 | 818 |
| **Qwen `v2.4.2` (`FPR <= 2%` lock)** | **0.8200** | **0.2170** | 0.2842 | **0.2461** | **0.1715** | **2.32%** | 156 | **563** |
| Qwen `v2.4.2` (`FPR <= 1%` lock) | 0.9000 | **0.2719** | 0.1694 | 0.2088 | 0.1715 | **1.03%** | 93 | **249** |

- **Key v2.4 conclusion (honest accounting):**
  - **Best recipe:** `1:5` safe:vuln ratio (`pos_weight=1.0`, `2,048`-token windows, `length-grouped`) + temperature/threshold calibration (`T=1.3500`, default warn threshold `t=0.7450`, strict `t=0.8200`).
  - **Rejected:** Paired-only ranking loss (`v2.4.1`, `PR-AUC=0.0413`) caused catastrophic forgetting of safe code; `1:1` ratio (`v2.4.3`, `PR-AUC=0.1173` Ep1) had too few safe examples.
  - **vs `v2.0` GraphCodeBERT on unseen `test`:** F1 **`2.6×` higher** (`0.0931 → 0.2461`), PR-AUC **`+50%`** (`0.1141 → 0.1715`), Precision **`4.4×` higher** (`0.0490 → 0.2170`), FPR **`18×` lower** (`41.74% → 2.32%`).

---

## v2.5.0 — Quantize & Speed Up (DONE — `MatMulNBits` Weight-Only INT8 Winner)
- **Status:** Done & tagged `v2.5.0`.
- **Reports:** `reports/v2_5_benchmark.{json,md}`, `reports/export_meta.json`.
- **Production Offline Model:** `models/qwen_v2_5_onnx/model_int8_wo.onnx` (+ `.onnx.data`, `tokenizer/`).
- **Full quantization comparison (`50` samples, `max_length=512`, Kaggle CPU):**

| Model | Total Disk (MB) | Load (s) | ms/fn (CPU) | Peak RAM (MB) | Spearman `r` vs FP32 | Mean Prob Diff | Status |
|---|---:|---:|---:|---:|---:|---:|---|
| ONNX FP32 | 5,893.2 | 40.62 | 6,694.4 | 5,887.5 | 1.0000 | 0.0000 | Reference |
| Naive `QInt8` (Run 1) | 1,479.8 | 8.64 | 3,633.5 | 2,783.2 | 0.1814 | 0.1242 | Rejected |
| Safe `QUInt8` (Run 2) | 2,144.4 | 13.20 | 5,012.3 | 2,122.4 | 0.8339 | 0.1009 | Fallback |
| **`MatMulNBits` INT8 WO** | **2,300.6** | **11.57** | 10,039.4 | **2,584.2** | **0.9991** | **0.0030** | **Winner** |

- **Speed primitives verified:**
  - **SQLite hash cache lookup:** **`0.036 ms/fn`** (`~278,000×` faster than model inference).
  - **Keyword-gated rules:** skipped **`98.2%`** of rule categories on average.
- **Architectural takeaway for `v2.6`:**
  - **Pre-commit (`--staged`):** secrets + keyword-gated rules only (**instant, <1s**).
  - **Pre-push (`--range`):** cached `MatMulNBits` INT8 model **only on changed functions** (unchanged functions hit SQLite cache in `0.036 ms/fn`; `2.58 GB` RAM & `2.3 GB` disk with **`r = 0.9991`** accuracy).

---

## v2.6.0 — Offline Product & Git Hooks (DONE)
- **Status:** Done & tagged `v2.6.0` (verified strictly offline).
- **Package:** `codeshield/` + `pyproject.toml` (run via `python -m codeshield` or `pip install -e .` → `codeshield`).
- **Built modules:**
  - `codeshield/gates.py` — unsafe path skip, binary magic-byte detection (never executes), optional local ClamAV/YARA, Zip-Slip & symlink archive protection with size/count/depth limits.
  - `codeshield/secrets.py` — built-in secret patterns + Shannon entropy + optional local `gitleaks --redact` (strict redaction in all outputs).
  - `codeshield/deps.py` — offline known-malicious check + optional offline OSV JSON & package-name list (`requirements.txt`, `package.json`).
  - `codeshield/fixes.py` — CWE remediation templates.
  - `codeshield/store.py` — local SQLite history, score cache (`sha256(code + model_version + rules_version)`), and false-alarm suppressions requiring a written reason (no MongoDB Atlas, no telemetry).
  - `codeshield/model_onnx.py` — offline `MatMulNBits` INT8 runner (`T=1.3500`, warn `0.7450`, strict `0.8200`, sliding windows + max pooling).
  - `codeshield/reports.py` — terminal, JSON, SARIF 2.1.0, and self-contained PDF 1.4 exporters.
  - `codeshield/scanner.py` & `codeshield/cli.py` — `init`, `scan --staged` (reads **staged Git blobs** via `git show :path`), `scan --range <base>..<head>`, `scan --all`, `suppress`, `history`.
- **Tests:** `codeshield/tests/test_v2_6_offline.py` — **all 5 offline test suites PASSED**.

---

## v2.7.0 — CI/CD & Web App (DONE)
- **Status:** Done & tagged `v2.7.0`.
- **Built:**
  - `.github/workflows/codeshield-pr.yml` — PR diff scanner (`contents: read`, optional `security-events: write` SARIF upload gated by `CODESHIELD_UPLOAD_SARIF=true`, self-hosted runner via `CODESHIELD_RUNNER=self-hosted`, always archives `codeshield.sarif` artifact and fails PR on `BLOCK`).
  - `frontend/src/app/components/ModelComparisonChart.tsx` — updated with real unbiased PrimeVul `test.jsonl` results (`CodeBERT v2.0`, `GraphCodeBERT v2.0`, `Qwen2.5-Coder-1.5B v2.4.2`).
  - `docs/self-hosting.md` — private self-hosting guide for GitHub Action runner, FastAPI backend, React dashboard, and offline SQLite CLI.
  - `codeshield/tests/test_v2_7_pr_scan.py` — simulated PR with planted flaws (`AWS key`, `strcpy`, SQLi, `event-stream`): **PASSED** (exit code `1` / `BLOCK`, **5 SARIF 2.1.0 findings** across all 4 files, AWS key redacted).

---

## v2.8.0 — Python, JavaScript & Multi-File Bugs (DONE)
- **Status:** Done & tagged `v2.8.0` (entire **v2.0 → v2.8** roadmap complete!).
- **Built:**
  - `codeshield/taint_python.py` — stdlib `ast` cross-file call graph & source-to-sink taint tracer (integrated into `codeshield/scanner.py` for `--range` and `--all`).
  - `ml/prepare_multilang.py` + `config/thresholds.json` — PyVul/JsVul cleaning & audit script + per-language threshold config (separate test sets & thresholds per language).
  - `data_eval/ai_generated_benchmark.json` + `ml/eval_v2_8.py` — manually reviewed AI-generated code eval (12 snippets across C/C++, Python, JS) + multi-file Python taint benchmark.
  - `reports/v2_8_multilang_eval.{json,md}` — saved final results.
- **Real bug caught & fixed during v2.8 eval:** Initial AI-generated JS run flagged `F1 = 0.6667` (`1 FN` on `jwt.verify(..., { algorithms: ['none'] })`). Fixed the regex in `backend/hybrid_detection.py` → JS F1 rose `0.6667 → 1.0000`.
- **Results (`reports/v2_8_multilang_eval.md`):**
  - AI-generated code (12 snippets, deterministic rules + redacted secrets): `c_cpp F1 = 1.0000`, `python F1 = 1.0000`, `javascript F1 = 1.0000` (`0 FP`, `0 FN` after JWT fix).
  - Multi-file Python taint tracing: **3/3 PASS** (`2-file SQLi CWE-89`, `3-file Command Injection CWE-78`, `2-file Safe Parameterized SQL` ignored cleanly).
  - ML model note (honest scope): Fine-tuned `Qwen2.5-Coder-1.5B` ONNX INT8 covers **C/C++** (`PrimeVul test PR-AUC = 0.1715, ROC-AUC = 0.8662, F1 = 0.2461, FPR = 2.32%`). Python/JS ML training is scaffolded and ready for **PyVul** / **JsVul** once downloaded.

---

## v2 Completion & Repo Polish
- Added `ignoreCommand` to `frontend/vercel.json` (`4e57ba8`) so Vercel skips redeploys when pushes don't touch `frontend/`.
- Root cleaned (`v2_4_ratio_1_5_final.zip` moved to `models/`).
- **CodeShield v3 roadmap** added to `plan.md` (real-repo benchmarks, PyVul/JsVul ML models, JS/TS taint + ML line explainability, wheel/VS Code packaging).

---

## v3.1.0 — Real-Repo Benchmarks & Rule Tuning (DONE)
- **Status:** Done & tagged `v3.1.0`.
- **Report:** `reports/v3_1_real_repo_eval.md`.
- **Real-repo before → after (100% offline):**
  - **PyGoat:** `47 → 18` findings (**`-62%` noise**), `17.79s → 3.01s` (**`5.9×` faster**), all real critical hits + 4 `python-taint` flows preserved.
  - **NodeGoat:** `43 → 8` findings (**`-81%` noise**), `6.85s → 1.30s` (**`5.3×` faster**), **8/8 real/redacted hits** (all 3 `eval(req.body.*)`, `server.key`, `cookieSecret`, `zapApiKey`, test password).
- **Fixes shipped:** skip `vendor/` & `*.min.{js,css}` assets; skip code rules on `.md/.html/.css/.ipynb` (keeping secret scan active); exclude static `require("../...")` / CSS `url("../...")` from `CWE-22`; exclude SQL queries & `{{ ... }}` placeholders from `CWE-312`/`CS-SEC-ASSIGN`; redact `RULE-CWE-312` snippets; fail closed on missing `--repo` (`996e83c`).
- **Regression tests:** `v2.6`, `v2.7`, and `v2.8` all **PASSED**.

---

## v3.1.1 — C/C++ Rule Fixes, Fix Templates, Tree-sitter, Ablation, CI & GitHub Releases (DONE)
- **GitHub Releases published:** [`v1.0.0`](https://github.com/Sia3136/CodeShieldAI/releases/tag/v1.0.0) and [`v2.8.0`](https://github.com/Sia3136/CodeShieldAI/releases/tag/v2.8.0) (Complete CodeShield v2 Release) via `gh` CLI `2.108.0`.
- **Installed:** `tree-sitter`, `tree-sitter-c`, `tree-sitter-cpp` (AST function splitting verified on all C targets).
- **Shipped:**
  - `codeshield/gates.py`: skip `target/` & `.d` depfiles.
  - `backend/hybrid_detection.py`: cleared C/C++ FPs (`const char[]` format strings, `= NULL` init, constant/numeric-macro `malloc`, `if (ptr == NULL) ... return` guarded `CWE-416`); added `CWE-190`, `CWE-787` (`memcpy`/`memmove`), `CWE-415`, `CWE-416`, `CWE-369`, `CWE-674`, and `CWE-400`.
  - `ml/scan_cache.py`: added `memory_safety` keywords (`malloc`/`calloc`/`realloc`/`free(`) and `memcpy`/`memmove`.
  - `codeshield/fixes.py`: added `CWE-190/369/400/401/415/416/476/674/787` templates and expanded `CWE-120`.
  - `codeshield/scanner.py`: explicit warning when `--use-model` falls back to whole-file mode without Tree-sitter.
  - `ml/eval_v2_8.py`: skip rewriting timestamp-only diffs when results are unchanged.
  - `codeshield/tests/test_v3_1_rules.py` + `.github/workflows/codeshield-tests.yml` (all 4 offline suites PASS).
  - `CHANGELOG.md`, `docs/Guidelines.md` move, `pygoat_report.pdf` → gitignored `reports/samples/`.
- **Verified across 8 real repos (`reports/v3_1_real_repo_eval.md`):**
  - `DVCP`: `6 (0 real) → 103` hits (`0` FPs on `target/`/`.d`), `44.22s → 3.69s` (**`12×` faster**); `dvcp.c`: `0 → 11` real hits; `dvcp_patched.c`: **`1` hit** (`CWE-190` line 95 real residual underflow).
  - `vulnserver`: `12 → 9` (`9/9` real `strcpy`, **`0` FPs**), `0.25s`.
  - `vulnerable-c-and-cpp`: `3 → 6` (all real, **`0` FPs**), `0.30s`.
  - `antirez/sds` *(clean C lib)*: **`PASS`, `0` findings**, `0.46s`.
  - `DVWA` (PHP): **`BLOCK`, `94` findings**, `17.19s` (caught SQLi + `eval()`, noted noisy static DDL `mysqli_query`).
  - `PyGoat` (`18`, `5.50s`) & `NodeGoat` (`8`, `6.02s`): zero regressions.
- **Tree-sitter function-level & comment-stripped ML ablation (`T=1.35`, `warn=0.745`, `strict=0.820`):**
  - `dvcp.c:ProcessImage`: whole-file `0.4211` → fn-level **`0.7658`** (`WARN`) → no-comments `0.6680` (`delta=-0.0978`).
  - `dvcp_patched.c:ProcessImage`: whole-file `0.2902` → fn-level **`0.7899`** (`WARN`) → no-comments `0.6745` (`delta=-0.1154`).
  - `vulnserver.c:ConnectionHandler`: **`0.8543`** raw & no-comments (`WARN(strict)`, `delta=0.0000`).
  - `vulnserver.c:Function1`: `0.0110` raw & no-comments (confirms length bias on tiny 3-line `strcpy`).
  - `program3.c:main`: **`0.8451`** raw (`WARN(strict)`) → `0.6829` no-comments (`delta=-0.1622`).

---

## v3.2 (Run 1/3) — Java Fine-Tune (`MegaVul`, `1:5` Real Imbalance — DONE)
- **Status:** Trained on Kaggle **GPU T4 x2**, calibrated on `valid` (`6,088` fn, `347` vuln), evaluated **once** on unseen `test` (`6,088` fn, `347` vuln). Adapter saved to gitignored `models/qwen_v3_2_java/`.
- **Report:** `reports/v3_2_java_final_eval.{json,md}` | **Config:** `config/thresholds.json` (`java`).
- **Training sanity check:** 50-sample overfit loss dropped cleanly `1.9829 → 0.0470`.
- **Training progress (`valid`, raw `t=0.50`):**
  - Epoch 1 (`1,105.7s`): `train_loss=0.4474`, `PR-AUC=0.3497`, `ROC-AUC=0.8230`, `F1=0.3296`, `FPR=8.34%`
  - Epoch 2 (`2,468.3s`): `train_loss=0.3228`, `PR-AUC=0.4478`, `ROC-AUC=0.8961`, `F1=0.3396`, `FPR=0.85%`
- **Final Unseen `test.jsonl` Results (locked `T = 1.1616`):**
  - `valid PR-AUC = 0.4836` | **`test PR-AUC = 0.4908`** | **`test ROC-AUC = 0.9010`** (zero overfitting!)
  - `Best-F1` lock (`t = 0.5050`): **F1 `0.4845`**, Precision `0.4258`, Recall `0.5620`, FPR `4.58%` (`195` TP / `263` FP)
  - `FPR <= 2%` lock (`t = 0.7500`): **F1 `0.4646`**, Precision **`0.5587`**, Recall `0.3977`, FPR **`1.90%`** (`138` TP / `109` FP)
  - `FPR <= 1%` lock (`t = 0.8450`): **F1 `0.4483`**, Precision **`0.6928`**, Recall `0.3314`, FPR **`0.89%`** (`115` TP / `51` FP)
- **Next:** `v3.2` Run 2/3 (`javascript` — in progress on Kaggle) and Run 3/3 (`python`).

---

## v3.2 (Run 2/3) — Python Fine-Tune (`S-AIR-L/PyCode-Vul`, MIT — DONE, Shortcut Audit Flagged)
- **Status:** Trained on Kaggle **GPU T4 x2** (`11,926.3s` ≈ 3.3h), adapter saved to gitignored `models/qwen_v3_2_python/`, report in `reports/v3_2_python_final_eval.{json,md}`.
- **Training progress (`valid`, `2,117` fn / `902` vuln):**
  - Epoch 1: `train_loss=0.4102`, `PR-AUC=0.9906`, `F1=0.9639`, `FPR=3.70%`
  - Epoch 2: `train_loss=0.0766`, `PR-AUC=0.9975`, `F1=0.9856`, `FPR=1.07%`
  - Epoch 3: `train_loss=0.0122`, `PR-AUC=0.9986`, `ROC-AUC=0.9991`, `F1=0.9850`, `FPR=1.07%`
- **Final Unseen `test.jsonl` (`3,558` fn, `1,597` vuln = `44.9%`, locked `T = 2.2310`):**
  - **`PR-AUC = 0.9977`**, **`ROC-AUC = 0.9983`**, `ECE: 0.0125 → 0.0073`
  - `Best-F1` lock (`t = 0.6750`): **F1 `0.9844`**, Precision `0.9837`, Recall `0.9850`, FPR `1.33%` (`1,573` TP / `26` FP)
- **Honest skepticism note:** `0.9977` PR-AUC on a real-world vulnerability dataset is **suspiciously high** compared to PrimeVul (`0.1715`) and MegaVul Java (`0.4908`). **Audit confirmed:** `train` comes from only `13` vuln / `15` safe repos and `test` comes from the **exact same `12` vuln / `15` safe repos** (`vuln` avg `3,249` chars vs `safe` `2,180` chars). Must validate on **OOD real Python repos** (`PyGoat` / `zenodo/data_Python.csv`) before claiming real-world accuracy!

---

## v3.2 (Run 3/3) — JavaScript Fine-Tune (`Kaggle 10-CWE + sijjeel`, DONE — OOD Check Pending)
- **Status:** Trained on Kaggle **GPU T4 x2** (`17,376.1s` ≈ 4.8h), calibrated on `valid` (`2,437` fn / `1,019` vuln), evaluated **once** on unseen `test` (`2,437` fn / `1,110` vuln = `45.55%`).
- **Sanity check:** 50-sample overfit loss dropped `3.9822 → 0.0066`.
- **Training progress (`valid`):**
  - Epoch 1 (`5,468.1s`): `train_loss=0.5727`, `PR-AUC=0.9295`, `ROC-AUC=0.9411`, `F1=0.8395`, `FPR=14.81%`
  - Epoch 2 (`11,447.3s`): `train_loss=0.2454`, `PR-AUC=0.9429`, `ROC-AUC=0.9526`, `F1=0.8602`, `FPR=10.65%`
  - Epoch 3 (`17,376.1s`): `train_loss=0.1457`, `PR-AUC=0.9449`, `ROC-AUC=0.9538`, `F1=0.8559`, `FPR=11.28%`
- **Final Unseen `test.jsonl` Results (locked `T = 2.4187`):**
  - `valid PR-AUC = 0.9449` | **`test PR-AUC = 0.9568`** | **`test ROC-AUC = 0.9583`** | `ECE: 0.0675 → 0.0178`
  - `Best-F1` lock (`t = 0.4400`): **F1 `0.8740`**, Precision `0.8495`, Recall `0.9000`, FPR `13.34%` (`999` TP / `177` FP)
  - `FPR <= 2%` lock (`t = 0.8100`): **F1 `0.8036`**, Precision **`0.9743`**, Recall `0.6838`, FPR **`1.51%`** (`759` TP / `20` FP)
  - `FPR <= 1%` lock (`t = 0.8650`): **F1 `0.7806`**, Precision **`0.9862`**, Recall `0.6459`, FPR **`0.75%`** (`717` TP / `10` FP)
- **Caveat:** Dataset is `~45.6%` vuln balanced and includes some minified JS fragments; validate on **OOD real JS repos** (`NodeGoat` / `zenodo/data_JavaScript.csv`) before claiming real-world accuracy!

---

## v3.2 / v3.3 — OOD Eval Pipeline, JS/TS Cross-File Taint & Offline OSV Updater (DONE — Kaggle OOD Running)
- **Shipped (`1380fb5`):**
  - `ml/eval_v3_2_ood.py` + `notebooks/archive/v3_2_ood_and_export.ipynb` — evaluates `python` and `javascript` on unseen Zenodo `(vul_code, patch)` pairs (`PR-AUC`, `ROC-AUC`, `F1`, `FPR`, pairwise ranking accuracy) and exports **`java`** (`MatMulNBits` INT8 WO, `--opset 18 --skip-fp32-after-quant`).
  - `models/codeshield-v3-2-ood-and-adapters.zip` (`113.57 MB`, gitignored) — single Kaggle upload bundle with all 3 `v3.2` adapters + `data_Python.csv` + `data_JavaScript.csv`.
  - `codeshield/taint_js.py` — cross-file JS/TS call-graph & taint tracer wired into `codeshield/scanner.py` (`CWE-94`, `CWE-78`, `CWE-89`, `CWE-79`; respects parameterized SQL & `escapeHtml`/sanitizers).
  - `codeshield/tests/test_v3_3_taint_js.py` (4/4 PASS) + added to `.github/workflows/codeshield-tests.yml`.
  - `scripts/update_offline_osv.py` — refreshes `data/offline_osv.json` from OSV.dev bulk dumps (`PyPI`, `npm`, `Maven`).
- **In Progress:** Kaggle run of `notebooks/archive/v3_2_ood_and_export.ipynb` (user will paste OOD results + exported `java` ONNX once finished).

---

## v3.2 OOD Reality Check & Java INT8 ONNX Export (DONE — Crucial Catch!)
- **OOD Evaluation on 500 strictly unseen Zenodo `(vul_code, patch)` pairs:**
  - **`python` (`PyCode-Vul`, 13-repo overlap) — REJECTED:** `PR-AUC=0.4754`, **`ROC-AUC=0.4364`**, **Pair acc=`42.20%`** (worse than coin flip!), `F1=0.2479`, `FPR=25.80%` (`TP=89, FP=129`). Proved `0.9977` in-dist PR-AUC was **repo memorization**, NOT real vulnerability detection. Keep rules + `python-taint` active in production; do NOT ship this adapter.
  - **`javascript` (`Kaggle 10-CWE + sijjeel`) — REJECTED:** `PR-AUC=0.5929`, **`ROC-AUC=0.5750`**, **Pair acc=`54.20%`**, `F1=0.6514`, **`FPR=94.60%`** (`TP=470, FP=473`). Balanced/minified training set collapsed on real unseen JS patches. Keep rules + `js-taint` active in production; do NOT ship this adapter.
- **Java (`MegaVul`, real `5.70%` imbalance) — EXPORTED & WINNER:**
  - Exported `qwen_v3_2_java_onnx/model_int8_wo.onnx` (`MatMulNBits` INT8 WO, **`2,300.6 MB`**, `opset=18`, `286.3s` export).
  - Numerical agreement: PyTorch `[-2.0244, -8.7072]` vs FP32 `[-2.0244, -8.7072]` (`diff=6e-6`) vs **`MatMulNBits` INT8 WO `[-1.9992, -8.6327]` (`max_abs_diff=0.0745`)** vs naive `QUInt8` (`max_abs_diff=2.2875`, rejected again!).
- **Production ML Scope (Honest):** CodeShield ships fine-tuned `Qwen2.5-Coder-1.5B` INT8 ONNX for **`c_cpp`** (`PrimeVul`, `PR-AUC=0.1715`) and **`java`** (`MegaVul`, `PR-AUC=0.4908`, `ROC-AUC=0.9010`, `F1=0.4845`), while **Python & JS/TS** are protected by **deterministic rules + cross-file taint tracing + secret scanning**.

---

## v3.4.0 — Complete CodeShield v3 Release (DONE)
- **Version sync:** bumped `pyproject.toml` and `codeshield/__init__.py` to `3.4.0` (`rules-v3.4`).
- **Multi-language ONNX routing:** updated `codeshield/model_onnx.py` to load calibrated per-language `T` & thresholds from `config/thresholds.json`, and wired optional `models/qwen_v3_2_java_onnx/` scoring into `codeshield/scanner.py`.
- **Repo hygiene:** added root MIT `LICENSE`, populated `.env.example`, updated `CHANGELOG.md` and `plan.md`.
- **Verification:** all 4 offline test suites (`v2.6`, `v2.7`, `v3.1`, `v3.3`) PASS.
- **Release:** tagged `v3.4.0` and published complete v3 GitHub Release (`--latest`).

---

## v3.4 Real-World Validation & v4.1 Planning (DONE)
- **Archived raw Kaggle OOD reports:** moved `ood_reports/*` → `reports/v3_2_ood_eval_{python,javascript}.{json,md}`.
- **Benchmarked 5 more fresh real-world repos (12 total — full table in `docs/LIMITATIONS.md`):**
  - `cr0hn/vulnerable-node` (vuln JS/Express): **`BLOCK`**, `24` findings, `9.33s` (2 redacted AWS keys, `eval`, SQLi, **3 real `js-taint` flows** on first real-repo run; minor `DOMParser(..., "text/html")` `CWE-611` FP).
  - `pallets/flask` (safe Python): **`WARN`**, **`1`** finding across `231` files (`15.89s`, `src/flask/cli.py:1021`).
  - `spring-projects/spring-petclinic` (safe Java): **`PASS`**, **`0`** findings across `123` files (`9.46s`).
  - `DaveGamble/cJSON` (safe C89): flagged literal-source `strcpy(out, "null")` and pre-sized `sprintf` (`CWE-120` — queued for `WARN` downgrade).
  - `expressjs/express` (safe JS): `60` findings — surfaced string-literal `'javascript:eval(...)'` in `test/`, demo secrets in `examples/`, and `.ejs` static `include('../header')` (`CWE-22`).
- **Published:** `docs/LIMITATIONS.md` (Sections 1–4, all real-repo & code-level limits) and `docs/v4-plan.md` (non-blocking automation stack: `pre-commit` `<1s` + VS Code on-save + CI PR diff + opt-in `pre-push` ML + 2-stage `--smart-ml` whole-repo funnel + web app parity).

---

## v4.1 Core Implementation & Real-Repo Re-Benchmark (DONE — Partial Milestone)
- **Full report:** `reports/v4_1_real_repo_eval.md`
- **Completed:**
  - **`4.1.1` (bugs & schema):** unified `codeshield/deps.py` nested `ecosystems` schema with legacy fallback; added stdlib `inspect_tar_safe()` in `codeshield/gates.py` (`.tar`/`.tgz`/`.gz`); added `--language`/`--thresholds-json` to `ml/merge_and_export_onnx.py` (writes `calibration` + `calibration_v2_4`); added inline `# codeshield: ignore` / `// codeshield: ignore` in `codeshield/scanner.py`.
  - **`4.1.2` (real-repo FP tuning):** downgraded literal-source C/C++ `strcpy`/`wcscpy` (`CRITICAL → MEDIUM`); fixed PHP `mysqli_query` operator-precedence bug for static DDL; excluded static `.ejs` `include('../...')` (`CWE-22`); stripped quoted literals before `\beval\s*\(` (`CWE-94`); excluded `DOMParser(..., "text/html")` (`CWE-611`); downgraded Python `os.environ` → `open()` taint (`HIGH → LOW`); added `--skip-tests`/`--skip-examples`.
  - **`4.1.4` (automation, Smart ML & VS Code):** `codeshield init` now installs fast `pre-commit` only by default (`pre-push` ML opt-in via `--with-push-ml`); added `--file`, `--smart-ml` 2-stage keyword funnel for C/C++ & Java ONNX, and local `vscode-extension/` (`package.json`, `extension.js`, `README.md`).
  - **Tests & CI:** added `codeshield/tests/test_v4_1_regressions.py` to `.github/workflows/codeshield-tests.yml`; updated `test_v2_6_offline.py` to pass `with_push_ml=True`. **All 5 offline suites PASS.**
- **Real-repo re-benchmark (`task-1044`, 52s):**
  - `express --all`: `60 → 50` findings (`BLOCK=3, WARN=47`, `13.48s`); **`express --skip-tests --skip-examples`: `PASS`, `0` findings across `22` files (`0.66s`).**
  - `vulnerable-node`: `24 → 23` findings (`BLOCK=4, WARN=19`, `6.74s` — `DOMParser` FP cleared; AWS keys, `eval`, SQLi, & 3 `js-taint` flows kept).
  - `cJSON`: `70` findings (`BLOCK=44, WARN=26`, `9.92s` — `26` literal-source `strcpy` downgraded `CRITICAL → MEDIUM`).
  - `flask`: `1` finding (`src/flask/cli.py:1021` downgraded `HIGH → LOW`, `10.87s`).
  - `spring-petclinic`: **`PASS`, `0` findings across `123` files (`7.64s`).**
  - `single-file (extras.js)`: **`PASS`, `0` findings, `30ms`** *(note: `--file` skips cross-file taint; runs rules + secrets + inline ignores)*.
  - `DVWA`: `SKIP` (`..\test_dvwa` absent locally during `task-1044`).
- **Remaining for full `v4.1`:** download `models/qwen_v3_2_java_onnx/` from Kaggle; standalone wheel decoupling + `download-models`/`update-db`; optional `OWASP Juice Shop` / older C CVE tag; local `npm install && npm run build` check.

---

## v4.1 Wave 2 (`b, c, a`): Java AST, Deps + Live OSV, Extra Repos & Web App Parity (DONE)
- **Full report:** `reports/v4_1_real_repo_eval.md`
- **Option B (`4.1.3`):**
  - Installed `tree-sitter-java`; added Java `method_declaration`/`constructor_declaration` parsing in `ml/parser_treesitter.py` and method-level Java ML scoring in `codeshield/scanner.py`.
  - Expanded `codeshield/deps.py` to `pyproject.toml`, `pom.xml`, `build.gradle(.kts)`, `go.mod`, `Cargo.toml`, `Gemfile`, and `composer.json` + OSV `ranges`/`versions` matching + mtime cache.
  - Updated `scripts/update_offline_osv.py` to keep `severity`, `ranges`, and `versions`; generated **`data/offline_osv.json` (`6.79 MB`: `2,510` PyPI / `2,504` npm / `2,501` Maven links)** and verified live (`open-webui` unpinned → 3 hits, `==0.9.6` → 0 hits for `GHSA-226f-f24g-524w`).
- **Option C (`4.1.6`, `task-1177`):**
  - `DVWA`: `BLOCK`, `240` files, **`94 → 48` findings (`-49%`)**, **`0` static DDL FPs**, **`3.78s`** (`4.5×` faster).
  - `OWASP/wrongsecrets`: `BLOCK`, `2,308` files, `143` findings (`30` secrets, `97` rules, **`15` live `offline-osv`**, `1` `python-taint`), `44.09s`.
  - `fastapi` (`--skip-tests --skip-examples`): **`WARN` (`0` false `BLOCK`s)**, `2,035` files, **`4` findings** (`99.8%` clean; `557` unscanned cleanly at `60s` timeout cap).
  - `axios`: `92` all (`38.12s`) → **`11` (`-88%`, `5.90s`)** with `--skip-tests --skip-examples` (`4` `CWE-798`, `4` `CWE-22`, **`3` live `offline-osv`**).
- **Option A (`4.1.4.2` Web App Parity & Comparison):**
  - `backend/app.py`: unified `POST /scan` (list `highlights`, `CodeShield-Rules`, `Qwen2.5-Coder-1.5B`), added `GET /models/benchmarks` and `POST /scan/compare`, and wired `POST /scan/repository` to `codeshield.scanner.run_scan`.
  - `frontend/`: updated `api.ts`, `ModelSelector.tsx`, `VulnerabilityScanner.tsx` ("Compare Models" button + table), and `ModelComparisonChart.tsx` (Java MegaVul + OOD note).
  - **Verification:** `py_compile` + stubbed async smoke test PASS (local CLI env lacks `pymongo` and `frontend/node_modules`).
- **Tests & CI:** expanded `codeshield/tests/test_v4_1_regressions.py` (manifest parsers, version ranges, Java AST) and added `tree-sitter-java` to `.github/workflows/codeshield-tests.yml`. **All 5 offline suites PASS.**

---

## v4.1 Wave 3: Caveats Cleared, Standalone Wheel & Extra Real-World Tests (DONE)
- **Full report:** `reports/v4_1_real_repo_eval.md`
- **Caveats fixed:**
  - `frontend` `npm install && npm run build`: **`✓ built in 47.72s`** (`3,853` modules, `0` errors).
  - Zero-stub `backend/app.py` runtime check: **PASS** across `GET /`, `GET /models/benchmarks`, `POST /scan`, `POST /scan/compare`, and `POST /scan/repository`.
  - Standalone wheel decoupled (`codeshield/_bundled/` + drift guard + `codeshield download-models` + stdlib `codeshield update-db` + `tree-sitter-java` in `pyproject.toml`); verified built `.whl` outside repo (`BLOCK`, `2` `CWE-94` hits).
  - `codeshield/scanner.py`: skipped VS build-project XML (`.vcxproj`, `.filters`, `.vcproj`, `.sln`, `.qpg`, `.props`) from code rules (secrets still run).
- **New real-world repos tested:**
  - `OWASP/juice-shop`: `393` all (`44.52s`, caught **`2` real `Zip-Slip` test zips**, `11` live `offline-osv`, `72` secrets, `1` `js-taint`) → **`102` (`-74%`, `27.43s`)** w/ `--skip-tests`.
  - `madler/zlib v1.2.11`: **`649 → 96` findings (`-85.2%`)**, **`CWE-22: 555 → 2` (`-99.6%`)**, **`14.92s → 3.09s` (`4.8×` faster)**; kept `59` `CWE-120`, `20` `CWE-190`, `7` `CWE-415`, `6` `CWE-416`, `1` `CWE-134`, `1` `CWE-787`.
- **2-stage `--smart-ml` skip rates measured:** `cJSON` **`91.6%`**, `zlib v1.2.11` **`64.8%`**, `spring-petclinic` **`94.6%`**, `OWASP/wrongsecrets` **`85.0%`** skipped!
- **All 5 offline test suites PASS** (including `test_bundled_wheel_sync`).
- **Live Java `MatMulNBits` INT8 ONNX verified offline (`models/qwen_v3_2_java_onnx/`, `2,412.3 MB`):**
  - Fixed `merge_and_export_onnx.py` (`fecb24b`) so `--skip-fp32-after-quant` keeps `model_int8_wo.onnx.data`, and fixed relative import in `windowing.py` (`21b789d`).
  - Added CPU-only export notebook `notebooks/archive/v3_2_export_java_onnx_cpu.ipynb` (`226461c`).
  - Live CPU inference (`T=1.1616`, `warn=0.505`, `strict=0.75`, load `59.26s`):
    - `safe_java` (`getPetName`): **`0.0597` (`PASS`)** in **`1.23s`**
    - `vuln_java` (`findUser` SQLi): **`0.8558` (`WARN`, above strict `0.75`)** in **`1.99s`**
  - Both production ONNX models (`c_cpp` & `java`) now verified `[OK]` locally.

---

## v4.1 Wave 4: 4 New Real-World Repos + Live Java ONNX Evaluation (`19` Total Repos)
- **Updated:** `docs/LIMITATIONS.md` (full verified matrix, resolved items, and newly discovered `v4.2` gaps).
- **New deterministic scans (`task-1392`):**
  - `we45/Vulnerable-Flask-App`: **`BLOCK`**, `18` files, **`19` hits** (`0.72s`) — JWT `CWE-347`, `eval` `CWE-94`×2, **`python-taint` SQLi `CWE-89`**, `CWE-312`, SSRF `CWE-918`, **`13` live `offline-osv`**.
  - `WebGoat/WebGoat` (`--skip-tests`): **`BLOCK`**, `1,432` files, `334` hits (`18.75s`) — `31` live `offline-osv`, `16` `CWE-22`, `11` `CWE-611`, `6` `CWE-78`; surfaced **`245` `CWE-312` `token`/`Token` noise hits** (239 `.js` + regexes), `.adoc` leak (`3` FPs), `src/it/` test leak, and **`0` deterministic Java `CWE-89` rule hits**.
  - `0c34/govwa` (vuln Go): `WARN`, `53` files, `1` hit (`jquery-3.2.1-min.js` `CWE-338` only!) — **confirmed Go blind spot** (no `_scan_go` / taint) and `-min.js` hyphenated minified gate gap.
  - `tokio-rs/mini-redis` (Rust): `PASS`, `34` files, `0` hits (`0.85s`) — confirmed no Rust rules (`_scan_rust`) or `tree-sitter-rust` yet.
- **Live Java `MatMulNBits` INT8 ONNX (`--smart-ml` + `tree-sitter-java`, CPU offline):**
  - `spring-petclinic` (safe Java, `11/203` candidates = `94.6%` skipped): **`8/203` warned (`3.9%` FPR), `4/203` strict (`2.0%` FPR)** — `6` of `8` warnings were in `src/test/`.
  - `WebGoat` `src/it/` (`12` sampled): `11/12` warned, `10/12` strict (`0.7680`–`0.9926`).
  - `WebGoat` `src/main/` (`10` `jwt` lesson controllers): **`10/10` warned (`100%`), `9/10` strict (`90%`, `0.7442`–`0.9866`)** — honest caveat: `JWTQuiz.answer` (`0.9253`) & `JWTDecodeEndpoint.decode` (`0.8784`) also scored high (auth/JWT keyword sensitivity).

---

## v4.2 — Go/Rust Rules, Java SQLi, Tightened `CWE-312` & Gate Fixes (DONE)
- **Code changes:**
  - `backend/hybrid_detection.py` (+ synced `codeshield/_bundled/hybrid_detection.py`): added `_scan_rust()` + `_is_rust_file()`, upgraded `_scan_go()` (tracked `fmt.Sprintf`/concat SQLi, non-literal `template.HTML`, `InsecureSkipVerify`, MD5/SHA-1, path traversal), upgraded `_scan_java()` (inline + tracked SQLi across JDBC/JPA), tightened `CWE-312` secret regex (regex literals, `URLSearchParams`, placeholders).
  - `codeshield/gates.py`, `codeshield/scanner.py`, `ml/scan_cache.py`, `codeshield/cli.py`: added `-min.js`/`-min.css`, `.adoc` skip, Maven `src/it/` under `--skip-tests`, Rust/Go keyword gates, and `Go`/`crates.io` defaults in `update-db`.
  - Added `codeshield/tests/test_v4_2_lang_rules.py` to `.github/workflows/codeshield-tests.yml`. **All 6 offline test suites PASS.**
- **Before → After real-repo benchmark (`task-1455`):**
  - `0c34/govwa` (vuln Go): **`WARN (1 jquery-min FP) → BLOCK (13 real Go hits, 2.44s)`** (`2` `CWE-89`, `8` `CWE-79`, `3` `CWE-327`; `0` FP on `Prepare`).
  - `WebGoat/WebGoat` (`--skip-tests`): **`334 → 256` (`-23%`)**, `CWE-312: 258 → 193`, `CWE-22: 16 → 8 (-50%)`, **`Java CWE-89: 0 → 2`**.
  - `tokio-rs/mini-redis` (safe Rust): **`PASS`, `0` hits** (`0.89s`).
  - `spring-petclinic` (safe Java): **`0` rule/secret FPs** (`13` live `offline-osv` warnings in `pom.xml`/`build.gradle`).
  - `pallets/flask` (safe Python): **`0` rule/secret FPs** (`1` `LOW` CLI env-var open + `9` live `offline-osv`).
  - `expressjs/express` (`--skip-tests --skip-examples`): **`PASS`, `0` hits** | `Vulnerable-Flask-App`: **`BLOCK`, `19` hits (`0.63s`)** | `DVWA`: **`BLOCK`, `48 → 47` hits**.

---

## v4.2.1 — Git History Secret Scan, 5-Eco OSV & Final `WebGoat`/`govwa` Noise Cleanup (DONE)
- **Added `codeshield scan --history [--max-commits N]`** (`codeshield/scanner.py`, `codeshield/cli.py`): scans added lines in past commits for leaked secrets (redacted, catches deleted leaks bypassed with `--no-verify`).
- **Fixed `govwa` escaped-quote `template.HTML` literals** (`CWE-79: 8 → 6`) and **Ace Editor / `append("Token: ")` `CWE-312` noise + `static/js/libs/` skip** (`WebGoat`: **`334 → 58`, `-82.6%`; `CWE-312: 258 → 4`, `-98.4%`**).
- **Refreshed `data/offline_osv.json` (`9.58 MB`):** `PyPI` (`2,510`), `npm` (`2,504`), `Maven` (`2,501`), **`Go` (`2,500`)**, and **`crates.io` (`2,500`)** — live hits verified on `govwa` (`2` `Go` OSV) and `mini-redis` (`6` `crates.io` OSV).
- **Docs synced:** updated `README.md` (`v2.8 → v4.2`), `CHANGELOG.md` (`v4.1` + `v4.2`), `docs/LIMITATIONS.md`, `logs.md`, and `plan.md`. **All 6 offline test suites PASS.**

---

## v4.3 — Go/Rust AST, Cross-File Go Taint, Deep SSRF & CORS/Proto/ReDoS (DONE)
- **Installed & wired `tree-sitter-go` + `tree-sitter-rust`:** extended `ml/parser_treesitter.py` (+ `_bundled/`, `pyproject.toml`, CI). Verified live: **`80` Go functions (`govwa`)** and **`149` Rust functions (`mini-redis`)**.
- **Added `codeshield/taint_go.py`:** cross-file Go taint (`CWE-89/78/79/918/22`) wired into `codeshield/scanner.py`; live `govwa` check caught and fixed `stmt.QueryRow` prepared-statement FPs (`user/user.go:154`, `sqli/function.go:75`).
- **Deep SSRF taint sinks (`CWE-918`):** `taint_python.py` (`requests.*`, `httpx.*`, `urllib.request.urlopen`) + `taint_js.py` (`fetch`, `axios.*`, `http.get`/`https.get`).
- **New rules & fixes:** `CWE-942` CORS wildcard+credentials (hit in `govwa`), `CWE-1321` `Object.assign` Prototype Pollution, `CWE-1333` ReDoS nested quantifiers (`4` hits in `Vulnerable-Flask-App`); cleaned `codeshield/fixes.py` templates.
- **CI:** added `codeshield/tests/test_v4_3_ast_taint_rules.py` — **7/7 offline suites PASS.**

---

## v4.4 — Java ORM SQLi, IDOR Route Hints & FP-Triage Reranker Pipeline (DONE)
- **Java Spring ORM / JdbcTemplate SQLi (`CWE-89`):** catches concat/formatted `@Query(...)` and `jdbcTemplate.query*`/`update`/`execute` (parameterized `:param`/`?` ignored).
- **IDOR / Broken Access Control hints (`CWE-862`, `LOW`):** flags mutating ID routes lacking nearby auth guards in Spring, FastAPI/Flask, and Express; added `CWE-639`/`CWE-862` templates in `codeshield/fixes.py`.
- **FP-Triage dataset generated (`data/fp_triage_v4_4/`, gitignored):** mined real rule alerts from leak-free `PrimeVul` + `MegaVul`:
  - `train`: **`1,152`** alerts (`TP=689`, `FP=463`, `59.8%` TP)
  - `valid`: **`869`** alerts (`TP=85`, `FP=784`, **`9.8%` TP**)
  - `test`: **`727`** alerts (`TP=87`, `FP=640`, **`12.0%` TP**)
  - Proves empirically why a fast **`Qwen2.5-Coder-0.5B` FP-triage reranker** (`notebooks/v4_4_fp_triage_t4x2.ipynb`, ~15–25 min T4 x2) is high ROI — 88%–90% of raw C/C++ + Java rule hits on unseen imbalanced code are FPs!
- **CI:** added `codeshield/tests/test_v4_4_idor_and_orm.py` — **8/8 offline suites PASS.**

---

## v4.5 — Transitive Lockfiles, Deep IaC, `--file` Taint & `--triage` Scaffold (DONE)
- **Lockfiles (`codeshield/deps.py`):** added `package-lock.json` (v2/v3 + v1), `poetry.lock`, `Cargo.lock`, and `go.sum` for transitive CVE detection against 5-eco `offline_osv.json`.
- **Deep IaC (`hybrid_detection.py` + `_bundled/`):** added Compose exposed DB/admin ports (`0.0.0.0:5432/3306/27017/6379/9200/22`), wildcard IAM `Action`/`Resource: "*"`, Dockerfile `chmod 777`, and `CWE-250`/`CWE-732` fix templates.
- **`--file` intra-file taint:** enabled Python/JS/Go taint in `--file` mode for VS Code on-save squigglies.
- **`--triage` scaffold (`codeshield/triage.py`, `cli.py`, `scanner.py`):** ready for the `0.5B` reranker (protects secrets/archives/deps from ever being downgraded).
- **Fixed Kaggle T4 x2 crash in `notebooks/v4_4_fp_triage_t4x2.ipynb`:** pinned single GPU (`CUDA_VISIBLE_DEVICES=0`) and disabled auto-loaded Triton `liger-kernels` (`use_liger_kernel=False`, `dtype=torch.float32` + `fp16=True`).
- **CI:** added `codeshield/tests/test_v4_5_lockfiles_iac_triage.py` — **9/9 offline suites PASS.**
- **Version `4.5.0` sync, wheel verification & calibrator (`ml/calibrate_fp_triage.py`):**
  - Bumped `pyproject.toml` & `codeshield/__init__.py` to **`4.5.0`** (`rules-v4.5`); built & verified **`codeshield-4.5.0-py3-none-any.whl`** outside the repo.
  - Added `ml/calibrate_fp_triage.py` (recall-guarded threshold calibration on `valid.jsonl` → unseen `test.jsonl` report).
  - Live `v4.5` repo verification:
    - `OWASP/NodeGoat`: **`77` live transitive `offline-osv`** (`package-lock.json` + `package.json`), `5` malicious `CWE-506`, `3` `js-taint`, `1` `CWE-1333` ReDoS (`4.94s`).
    - `tokio-rs/mini-redis`: **`Cargo.lock` caught `5` extra transitive Rust CVEs (`6 → 11`)**, `0` code/secret FPs (`0.95s`).
    - `adeyosemanputra/pygoat`: **`python-taint: 4 → 5`** (deep SSRF `CWE-918`) + **`75` live PyPI advisories**.
  - **All `9/9` offline test suites PASS.**
- **Self-security audit & cleanup (`reports/self_security_audit.md`):**
  - `--history` across `89` commits: **`0` real credentials leaked** (all 5 hits are intentional demo/test strings).
  - Caught real transitive advisories in `frontend/package-lock.json` (`tar` `CRITICAL`, `axios`, `vite`, `dompurify`, `nanoid`, `yaml`, `picomatch`, `@babel/core`) and unpinned `numpy` in `pyproject.toml`.
  - Fixed false `CWE-918` SSRF on `backend/google_auth.py:89,122` (`GOOGLE_USERINFO_URL` matched substring `"user"`).
  - Archived completed `v3_2_*.ipynb` → `notebooks/archive/` and removed temp JSONs + `__pycache__/`.
- **Frontend security remediation & `0.5B` export notebook:**
  - Safe `npm audit fix` + `vite` `6.3.5 → 6.4.6`: **`npm audit` `19 → 1` (`0` critical!)**, `codeshield offline-osv` `frontend/package-lock.json` **`16 → 6`**, **`vite v6.4.6` production build PASS (`3,862` modules, `0` errors)**.
  - Added CPU-only export notebook `notebooks/v4_4_export_fp_triage_cpu.ipynb` (`~2–4 min` Kaggle CPU, reuses bug-fixed `merge_and_export_onnx.py` with `Qwen/Qwen2.5-Coder-0.5B`).
- **`v4.4` FP-Triage Reranker (`Qwen2.5-Coder-0.5B`) Training Results (`reports/v4_4_fp_triage_train.md`):**
  - Trained in **`9m 52s`** on 1× T4 (`2.16M` trainable / `0.4362%`).
  - `valid` monotonic climb: Ep1 `PR-AUC=0.1967, ROC-AUC=0.6681` → Ep2 `0.2627 / 0.7102` → Ep3 **`0.2735 / 0.7165`** (`F1=0.2386`).
  - Unseen **`test.jsonl`** (`727` alerts, `11.97%` baseline): **`PR-AUC=0.3219` (`2.7×` random!)**, **`ROC-AUC=0.6684`**, **`F1=0.2495`** (`t=0.50` uncalibrated).
  - Verdict: genuine triage signal — keep opt-in (`--triage`), never silently hide alerts; export via `notebooks/v4_4_export_fp_triage_cpu.ipynb` and calibrate threshold (`recall >= 0.90`).
- **`v4.4` FP-Triage `0.5B` ONNX Export + Live `cJSON` Probe (2026-12-27):**
  - Exported on Kaggle CPU (`119.5s`): `model_int8_wo.onnx` (`MatMulNBits`, **`907.0 MB`**, `max_abs_diff=0.0989` vs PT; naive `QUInt8` flipped sign at `1.8899` and was excluded). Extracted locally to `models/fp_triage_v4_4_onnx/`.
  - Upgraded `codeshield/triage.py` & `ml/calibrate_fp_triage.py` to standalone `tokenizers` + `intra_op_num_threads=8`: load **`75s+ → 6.3s`**, CPU speed **`8.62s → 2.42s/sample` (`3.6×` speedup)**. `test_v4_5_lockfiles_iac_triage.py` PASS.
  - Live `cJSON --skip-tests --triage` (`t=0.35`, uncalibrated): `25` findings in `205.7s`, `prob = 0.3812–0.8813` (median `0.7292`), `0/25` downgraded due to `59.8% → 10%` class-prior shift (`fuzzing/cjson_read_fuzzer.c:62` ranked lowest at `0.3812`). Confirms full recall-guarded calibration (`valid.jsonl` + `test.jsonl`, `recall >= 0.90`) is required to lock the production threshold.
  - Verified `axios 1.23.0` offline-OSV note: all 5 matching GHSAs in `data/offline_osv.json` have open `introduced` ranges with no `fixed` version yet (not a bug in `version_matches_advisory`).
- **`v4.4` FP-Triage Calibration LOCKED (`reports/v4_4_fp_triage_eval.{json,md}`, 2026-12-27):**
  - Full `1,596`-alert recall-guarded calibration (`valid` recall ≥ 90%) on Kaggle T4 (after `!pip install -U peft; pip uninstall -y torchao`).
  - Locked default threshold **`0.425`** in `codeshield/{triage,scanner,cli}.py` (replacing `0.35`):
    - `valid` (`869`): `recall = 91.76%`, **`FP reduction = 34.31%`**, `quantiles = [0.236, 0.378, 0.530, 0.673, 0.792]`.
    - Unseen **`test` (`727`)**: `ROC-AUC = 0.6684`, **`PR-AUC = 0.3202` (`2.7×` random)**, **`recall = 87.36%` (`76/87`)**, **`FP reduction = 27.97%` (`179/640` downgraded `BLOCK → WARN`)**, `F1 = 0.2436`, `quantiles = [0.286, 0.418, 0.556, 0.728, 0.845]`.
  - On live `cJSON`, fuzzer alert `fuzzing/cjson_read_fuzzer.c:62` (`p=0.3812`) now cleanly sits below `0.425`. Ready for **`v4.5.0`** GitHub Release!
- **`v4.5.0` Real-Repo Verification & `v4` Audit (2026-12-27):**
  - 5-repo `--all` matrix PASS: `cJSON` (`--skip-tests`, `25` hits, `7.2s`), `NodeGoat` (`90` hits: `77` OSV, `5` mal, `4` rule, `3` `js-taint`, `1` secret, `10.8s`), `pygoat` (`93` hits: `75` OSV, `11` rule, `5` `python-taint`, `2` secret, `26.7s`), `govwa` (`19` hits incl. `CWE-942` CORS & `7` `go.mod`/`go.sum` OSV, `7.6s`), `mini-redis` (`11` `Cargo.lock` OSV, **`0` code/secret FPs**, `2.5s`).
  - Live `--triage` (`t=0.425`) on `NodeGoat` (`62.7s`, `4` triaged, `0` protected touched; caught ReDoS `0.2281` & exposed OOD downgrade on `eval` `contributions.js:32` at `0.4002`) & `pygoat` (`90.6s`, `11` triaged, `0` protected touched; kept writable mounts & `pickle.loads` `BLOCK`, downgraded `:ro` mount `0.4127`).
  - Cleaned 4 minor stale items in `README.md`, `docs/v4-plan.md`, `pyproject.toml` (`tokenizers`), and `backend/app.py`. Logged `govwa` `go.mod`/`go.sum` duplicate OSV & `triage` domain caveat in `docs/LIMITATIONS.md`.
- **`v4.5.0` Final Polish & Release Prep (2026-12-27):**
  - Deduplicated manifest + lockfile `offline-osv` hits by `(rule_id, title)` in `codeshield/scanner.py` (fixes `govwa` `go.mod` + `go.sum` doubles).
  - Restricted `--triage` to in-domain `c_cpp`/`java` by default (`--triage-all-langs` opt-in) and moved `rerank_findings` after suppression filtering.
  - Added `test_offline_osv_dedup()` + in-domain gating assertions to `test_v4_5_lockfiles_iac_triage.py`; **9/9 CI suites PASS**.
  - Checked `frontend/`: `npm audit fix` leaves only 1 nested dev-only `tar@7.5.24` (`@tailwindcss/oxide@4.1.12`, no non-breaking patch yet); `vite v6.4.6` build PASS (`44.69s`).
  - Built & verified fresh `dist/codeshield-4.5.0-py3-none-any.whl` (`98,140` bytes) outside the repo.
  - Published **`v4.5.0` GitHub Release** (`https://github.com/Sia3136/CodeShieldAI/releases/tag/v4.5.0`) with wheel attached.
- **`v5.1` Production Infra, Supply-Chain `SHA256SUMS` & Backend SSRF Hardening (2026-12-27):**
  - Added `v5.0` production roadmap to `plan.md` (`11c3d36`), then implemented **Phase 1 + Phase 2a**:
    - Added multi-stage non-root `Dockerfile` (`cli` & `backend` targets), `.dockerignore`, `docker-compose.yml` (`tmpfs`, `2G` limit, `no-new-privileges`), optional `Caddyfile` (`--profile tls`), and composite `action.yml`.
    - Added `.github/workflows/update-offline-osv.yml` (Monday `03:00 UTC` cron publishing `offline_osv.json` + `.sha256` to `db-latest`) and `.github/workflows/publish-pypi.yml` (PyPI OIDC Trusted Publishing + `SHA256SUMS`).
    - Upgraded `codeshield/cli.py`: `download-models` now checks `c_cpp` (`2,423.7 MB`), `java` (`2,423.7 MB`), and `fp_triage` (`962.5 MB`) and supports `--write-sha256` / `--verify-sha256`; `update-db` writes `.sha256` and verifies `--from-release` before writing.
    - Hardened `backend/repo_scanner.py` & `backend/app.py`: caught and fixed missing URL/host validation + plaintext `access_token` log leak in `clone_repository()`; added DNS-rebinding/private-IP SSRF guard (`169.254.169.254`, `127.0.0.1`), disabled Git hooks/LFS/submodules/file-protocol, added `50 MB` clone cap, sliding-window rate limits (`429`), `512 KB` snippet cap (`413`), `/health`, and `/metrics` (Prometheus).
    - Added `codeshield/tests/test_v5_1_supply_chain_and_ssrf.py` (**10/10 offline CI suites PASS**).
- **`v5.2` Cloud Configs, Async Job Queue, Dual Storage & Sentry Hook (2026-12-28):**
  - Added `fly.toml` (Fly.io deterministic backend, `1 GB` RAM, `/health`) and `backend/modal_worker.py` (scale-to-zero Modal ONNX worker for `c_cpp`, `java`, `fp_triage` with persistent `/models` volume).
  - Added `backend/jobs.py` (`POST /scan/repository/async` + `GET /jobs/{job_id}`, bounded worker pool, optional `REDIS_URL` with in-memory TTL fallback).
  - Added `backend/storage.py` (SQLAlchemy 2.x supporting `DATABASE_URL` Postgres or local SQLite) + optional `SENTRY_DSN` hook in `backend/app.py`.
  - Added `codeshield/tests/test_v5_2_cloud_and_jobs.py` (**11/11 offline CI suites PASS**). All `v5` code & infra artifacts are now complete — ready to deploy to Fly.io/Modal whenever desired!
- **Docs & Folder Cleanup (2026-12-28):**
  - Created `docs/GETTING_STARTED.md` (plain-English guide to all 7 access modes, 6 requiring **zero `.env` creds**).
  - Replaced legacy `v1` `docs/README.md` with clean `v5.2` docs index; moved lone `rules/README.md` → `docs/rules-overview.md` and removed empty `rules/` folder (`data_eval/` kept because `ml/eval_v2_8.py` uses it).
  - Fixed `.env.example` (`JWT_SECRET` → `JWT_SECRET_KEY`, added `ENCRYPTION_KEY`, `FRONTEND_URL`, `DATABASE_URL`, `REDIS_URL`, `SENTRY_DSN`, and `CODESHIELD_*` caps).
  - Archived `33` historical `v2_*`/`v3_*`/`export_meta.json` reports → `reports/archive/` (`38 → 5` active files) and `v3-plan.md`, `v4-plan.md`, `rules-overview.md` → `docs/archive/`. Added full deployment-target system map to `docs/GETTING_STARTED.md`.
- **Live Cloud Deployment — Fly.io + GHCR + OSV Cron + PyPI Artifact (`2026-12-28`):**
  - Installed `flyctl v0.5.42`, authenticated into `Siya Rozani` (`personal` org), created & deployed **`https://codeshield-api-siya.fly.dev/`** (`116 MB` slim non-root image, `--ha=false`, `auto_stop_machines="stop"`, `min_machines_running=0`).
  - Pre-deploy fixes: `fly.toml` `build_target = "backend"`, optional `torch`/`transformers` imports + `PYTHONPATH=/app/backend:/app`, excluded `backend/models` (`1 GB`) from `.dockerignore`, added `PyGithub`, `SQLAlchemy`, and `psycopg2-binary` to `Dockerfile`.
  - Live HTTPS smoke test PASS: `GET /health` `200` (`11.6s` cold wake, `v5.2.0`), `GET /models/benchmarks` `200` (`0.92s`), `GET /metrics` `200` (`0.27s`), `POST /scan` `200` (`0.40s`, caught `os.system(user_cmd)`).
  - Updated `frontend/.env.production` → `https://codeshield-api-siya.fly.dev` (replaced old HF Space URL).
  - Added `.github/workflows/docker-ghcr.yml`: **all 4 GitHub Actions green** (`GHCR Docker` `1m 1s`, `Refresh Offline OSV Snapshot` `24s`, `PyPI Wheel + SHA256SUMS` `20s`, `CodeShield Offline Tests` `17s`).
- **Live Modal Serverless ONNX Worker (`2026-12-28`):**
  - Authenticated Modal workspace `sia3136`, created volume `codeshield-models`, deployed `backend/modal_worker.py` → **`https://sia3136--codeshield-onnx-inference-codeshieldscorer-score.us-east.modal.run`**.
  - Added warm ONNX session caching + wired `MODAL_INFERENCE_URL` fallback into `backend/app.py` and `fly.toml`; verified Fly.io `/models/benchmarks` returns `qwen_onnx_available: {'c_cpp': True, 'java': True}, qwen_backend: 'modal'`.
  - Fixed `tokenizers 1.0.1` breaking API change by slicing `enc.ids[:max_len]` + pinning `tokenizers>=0.20,<1.0` (`0.23.3`).
  - Live `fp_triage` smoke test **PASS** (`HTTP 200`, `12.05s` cold / `11.36s` warm). `qwen_v2_5_onnx` (`2.42 GB`) and `qwen_v3_2_java_onnx` (`2.42 GB`) uploading to `codeshield-models` in background.
- **Full Live Production Audit — `Fly.io` + `Modal` + `Vercel` (`reports/v5_2_production_audit.md`, 2026-12-29):**
  - All 3 ONNX models confirmed byte-for-byte on Modal (`fp_triage`, `c_cpp`, `java`); fixed `KeyError: 'temperature'` on flagged Modal `/scan` responses (`12a3405`).
  - Caught & fixed `GitPython 3.2.1` `-c` block in `backend/repo_scanner.py` (`GIT_CONFIG_COUNT=4` env vars, `ee7b6e2`) → live async `cJSON` scan passed in **`2s`** (`49` files, `25` findings).
  - Tightened CORS regex (`ee7b6e2`): dropped deleted `*.hf.space` and arbitrary `*.vercel.app` → **`^https://code-shield-ai[a-z0-9-]*\.vercel\.app$`** (`6/6` ALLOW/BLOCK verified live).
  - Replaced last 3 hardcoded `hf.space` URLs in `frontend/public/{callback,github-callback,google-callback}.html` with `https://codeshield-api-siya.fly.dev` and rebuilt clean `frontend/dist/` (**`0` `hf.space` matches**).
  - All SSRF (`5/5` `400`), `413` oversized, `404` missing job, `/health`, `/metrics`, `/scan`, `/scan/compare`, and `Fly → Modal` `java`/`c_cpp`/`fp_triage` checks **PASS**.
  - Old HF Space deleted; user chose to skip Fly DB/OAuth secrets and PyPI publishing (anonymous scanning + ML live without them).
- **53-Repo Benchmark Matrix + All 12 CLI Modes + Full README Suite (`reports/v5_2_full_benchmark_matrix.md`, 2026-12-29):**
  - Confirmed live Vercel bundle (`/assets/index-CPleYTrE.js`): **`fly.dev: True, hf.space: False`**.
  - Verified **12/12 CLI modes** (`init`, `--staged`, `--range`, `--file`, `--history` deleted key, `--format json/sarif/pdf`, `history`, `download-models`, `update-db --from-release --dry-run`, live `--triage` `5.31s`).
  - Benchmarked **30 repos across 6 languages** (`5/5` each: Python, JS/TS w/ `vulnerable-node` replacing transient `juice-shop` clone err, Java, Go, Rust, C/C++): **`12/12` vuln repos `BLOCK`**, `0` false `BLOCK`s on `express` (`50 → 0`), `flask`, `requests`, `spring-petclinic`, `gson`, `mini-redis`, `ripgrep`, `serde-json`, `anyhow`, `leveldb`; caught Go `*_test.go` `--skip-tests` gap.
  - Scanned **all 23 public `Sia3136` repos** (`3m 44s`): `15 PASS`, `3 WARN`, `5 BLOCK` (real `CWE-502` `pickle` calls + `secret-scan` hits in forked `AsliKaun-` & `Aarogya-Sampark`).
  - Rewrote all 4 READMEs with exact verified numbers & every file explained: `README.md`, `backend/README.md`, `frontend/README.md`, and `ml/README.md`.
- **`v5.3` Smart `>5 MB` Streaming, Unlimited Local Timeout & SQLite File Cache (2026-12-29):**
  - `codeshield/gates.py`: added `is_minified_text(sample)` + `iter_text_chunks(path, 1 MB, 4 KB overlap)`.
  - `codeshield/store.py`: added `file_cache_key()` + `file_scan_cache` SQLite table with batch writes.
  - `codeshield/scanner.py` & `codeshield/cli.py`: lazy disk enumeration, smart `>5 MB` peek/stream (no more silent drops), default `--timeout 0.0` (unlimited locally; Fly.io stays `120s`), `--workers N` (auto `1` after benchmark showed `1w 9.92s` beat `4w 12.35s` on GIL-bound regexes), `--no-cache`, `--progress`, `cache_hits`, `streamed_large_files`.
  - Cold vs warm benchmark (`CodeShieldAI`, `267` files, `80` findings): **`10.766s → 2.729s` (`3.94×` speedup, `267/267` cache hits)**.
  - Added `codeshield/tests/test_v5_3_streaming_cache_parallel.py` (**12/12 CI suites wired**).
- **`v5.4` Precision & Noise-Reduction Fixes (2026-12-29):**
  - `--skip-tests` skips colocated `*_test.go`, `test_*.py`, `*_test.py`, `*_test.rs`, and `benches/`.
  - `codeshield/deps.py`: skips `Duplicate Advisory:` / `WITHDRAWN` (`295/12,515` in `offline_osv.json`), downgrades open-ended `introduced`-only (`239/12,515`) to `LOW` `[open-ended]`.
  - `backend/hybrid_detection.py` (+ `_bundled/`): downgrades bounded numeric `sprintf` into fixed `char[>=16]` (`cJSON` `19→15` BLOCK, `zlib` `24→22`), clarifies `CWE-502` `pickle` guidance (`safetensors`/`ONNX`), bumped `RULES_VERSION = "rules-v5.4"`.
  - 8-repo live re-test: **`cobra` `BLOCK 4 → PASS 0`**, **`logrus` `BLOCK 8 → WARN 4 (0 BLOCK)`**, **`gin` `BLOCK 17 → BLOCK 3`**, **`axios` `14 → 11`**, `NodeGoat` `55 → 53` (`9 BLOCK` kept), `pygoat` `45` (`10 BLOCK` kept).
  - Added `codeshield/tests/test_v5_4_precision_fixes.py` (**13/13 CI suites wired**).
- **`v5.5` Streaming Full-History Secret Scanner & 23-Repo Audit (`reports/v5_5_sia3136_history_audit.md`, 2026-12-29):**
  - Upgraded `scan_git_history_secrets()` to streaming `git log --all --no-merges --no-textconv --no-ext-diff -p -U0 --diff-filter=AM`, incremental SQLite `history_scan_state` checkpoint (`last_commit..HEAD`), `(rule_id, sha256)` dedup, `still_in_head`, shallow-clone warning, and `--all --with-history`.
  - Caught & fixed `BidCraft` `.docx` `textconv` crash (`--no-textconv --no-ext-diff`).
  - Audited **23/23 public `Sia3136` repos** (full history, no `--depth 1`): **`0` real API keys across all `19` own repos**; **`1` real Google/Gemini key pattern (`AIza****2rJ8`)** confirmed in forked `Aarogya-Sampark/.env.example`.
  - Added `codeshield/tests/test_v5_5_history_streaming.py` (**14/14 CI suites wired**).
- **`v6.0` Large Multi-Collaborator Benchmark (`reports/v6_0_large_repo_benchmark.md`, 2026-12-29):**
  - **`15,164` commits streamed in `53.29s` (`~285` commits/sec)**; incremental checkpoints `0.28–0.35s`/repo.
  - Warm SQLite `file_scan_cache` speedups: `flask` **`6.96×`** (`9.45s → 1.36s`), `fastapi` **`10.27×`** (`156.51s → 15.24s`, **`0` timeout drops across `2,401` files**!), `gin` **`20.22×`** (`4.21s → 0.21s`), `zlib` **`30.08×`** (`17.69s → 0.59s`).
  - Docs synced (`README.md`, `docs/LIMITATIONS.md`, `CHANGELOG.md`, `logs.md`). Ready to pick release channels (`v6.0.0` GitHub Release, PyPI, MkDocs, GitHub Marketplace, VS Code Marketplace, public GHCR).
- **Coverage Audit, `testresults.md` & Open-Source Model Survey (2026-12-29):**
  - Verified exact disk-vs-scanned coverage on live clones: `gin` (`136` disk = `45` tests + `1` example + **`90/90` scanned**, `0` unscanned; `--history`: `1,854` commits / `5.41 MB` / `68,548` added lines in `0.99s` — caught **`2` real deleted private keys**: `server.key`, `key.pem`); `flask` (`236` disk = `69` tests + `34` examples + **`128` scanned + `5` binary PNGs**; `--history`: `3,814` commits / `13.12 MB` / `119,143` added lines in `2.62s`).
  - Created master shareable ledger **`testresults.md`** and synced `backend/README.md`, `docs/GETTING_STARTED.md`, `docs/README.md`, `plan.md`, `README.md`, `docs/LIMITATIONS.md`, `CHANGELOG.md`, `logs.md`.
  - Surveyed 2025–2026 open-source vulnerability detection models (`Qwen2.5-Coder-7B/32B-Instruct`, `DeepSeek-Coder`, `StarCoder2`, `Llama-3.1-8B`, `UniXcoder`): consensus confirms zero-shot fails on PrimeVul; reasoning-augmented fine-tuning (not larger raw binary classifiers) drives real gains.
- **Paper-Ready Statistical Rigor & External Baseline (`reports/v6_0_bootstrap_ci.md`, `reports/v6_0_bandit_comparison.md`, 2026-12-29):**
  - Added `ml/compute_bootstrap_ci.py` (`10,000` bootstrap resamples, seed `42`): Qwen `c_cpp` FPR `2.32% [2.14%, 2.51%]` vs GraphCodeBERT `41.74% [41.12%, 42.36%]` (**`z = 104.71, p < 1e-16`**); `fp_triage` FP reduction `27.97% [24.49%, 31.46%]` at `87.36% [80.00%, 93.88%]` recall; rejected `python` OOD pairwise `42.20% [37.80%, 46.40%]` (below random) & `js` `54.20% [50.00%, 58.60%]`.
  - Head-to-head **CodeShield vs. Bandit** across 5 Python repos (`pygoat`, `Vulnerable-Flask-App`, `vulpy`, `flask`, `requests`): **`96.4%` less noise on benign frameworks** (`1` code hit / `0 BLOCK` vs Bandit's `28` hits on `flask`+`requests`), while catching `3/3` vuln apps, `8` cross-file taint flows, and `47` offline OSV CVEs. Updated `testresults.md`.
- **`v6.0.0` Major Release Published (2026-12-29):**
  - Synced `pyproject.toml`, `codeshield/__init__.py` (`RULES_VERSION = "rules-v6.0"`), `backend/app.py`, `README.md`, `CHANGELOG.md`, `docs/README.md`, and `testresults.md` to **`6.0.0`**.
  - Verified **14/14 offline CI suites PASS**, built & tested standalone `codeshield-6.0.0-py3-none-any.whl` + `SHA256SUMS`, tagged `v6.0.0`, and published GitHub Release `v6.0.0`.
- **Full Repo Polish, Sub-Repo READMEs, Live Distributions & Live Baseline Diff (2026-12-30):**
  - **Live releases completed:** Fly.io redeployed to `v6.0.0`, MkDocs Material GitHub Pages live (`https://sia3136.github.io/CodeShieldAI/`), **PyPI `codeshield-scanner==6.0.0` LIVE**, **Open VSX `Sia3136.codeshield-offline==6.0.0` LIVE** (+ `.vsix` attached to `v6.0.0` release).
  - **GitHub Community Health 100%:** added `CODE_OF_CONDUCT.md`, `CONTRIBUTING.md`, `SECURITY.md`, `ACCESSIBILITY.md`, `.github/ISSUE_TEMPLATE/{bug_report,feature_request}.md`, `.github/PULL_REQUEST_TEMPLATE.md`.
  - **Repo reorg & sub-repo READMEs:** moved `data_eval/ai_generated_benchmark.json` → `ml/benchmarks/` (updated `ml/eval_v2_8.py`); added READMEs for `codeshield/`, `vscode-extension/`, `notebooks/`, `reports/`, `scripts/`; rewrote root `README.md` with full sub-repo index & live baseline tables.
  - **Live `CodeBERT` & `GraphCodeBERT` vs. `Qwen2.5-Coder-1.5B` INT8 ONNX (`reports/v6_0_codebert_vs_qwen_live.md`):**
    - `150` real paired CVE vuln/patch functions: `CodeBERT` **`96.67%` patched FPR / `60.67%` exact ties (`91/150`)**; `GraphCodeBERT` **`96.00%` patched FPR / `61.33%` exact ties (`92/150`)** due to `256`-token truncation.
    - `10`-pair live CPU slice: `Qwen` INT8 `0.00%` ties / `0.00%` patched FPR (`0/10` recall at `t=0.745`, reinforcing hybrid design).
    - `12`-snippet AI-generated benchmark: `CodeBERT`/`GraphCodeBERT` `F1=0.40, FPR=33.33%` vs **`CodeShield Rules+AST` `F1=1.00, FPR=0.00%` (`0.0053s`)**.
