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

## Next: v2.4 Remaining Experiments (GPU T4 x2)
- **Exp 2 (Recommended next):** **`1:5` safe:vuln ratio** (`data/primevul_v2_4/train_ratio_1_5.jsonl`, `29,172` rows) with `--length-grouped` batching (~2–3× faster epochs) and `--pos-weight 1.0`.
- **Exp 3:** **`1:1` safe:vuln ratio** (`tok_1_1` already tokenized in Kaggle! `12,102` windows) with `--length-grouped` for the full `1:1 vs 1:3 vs 1:5` curve.
- **After winner selected:** Re-run `v2_4_calibrate_v2_3.ipynb` on the winning adapter, confirm across **3 seeds**, and evaluate **`test.jsonl` once** for the final v2.4 report.
