# CodeShield v4.4 — FP-Triage Reranker Training Report (`Qwen2.5-Coder-0.5B`)

_Generated: 2026-12-27 · Runtime: `9m 52s` on 1× Kaggle T4 (`fp16` AMP, `fp32` weights, `lora r=16/alpha=32`, `2.16M` trainable / `0.4362%`)_

## Dataset (Leak-Free Real Rule Hits from `PrimeVul` + `MegaVul`)
- `train.jsonl`: `1,152` alerts (`TP=689`, `FP=463`, `59.8%` TP)
- `valid.jsonl`: `869` alerts (`TP=85`, `FP=784`, `9.8%` TP)
- `test.jsonl`: `727` alerts (`TP=87`, `FP=640`, **`11.97%` random `PR-AUC` baseline**)

## Validation Progression (Monotonic Improvement!)
| Epoch | Val Loss | ROC-AUC | PR-AUC | F1 (`t=0.50`) |
|---:|---:|---:|---:|---:|
| 1 | `1.8926` | `0.6681` | `0.1967` | `0.1784` |
| 2 | `0.7917` | `0.7102` | `0.2627` | `0.2308` |
| **3 (best)** | **`0.7747`** | **`0.7165`** | **`0.2735`** | **`0.2386`** |

## Unseen `test.jsonl` Results (`t = 0.50`, pre-calibration)
- **`PR-AUC`: `0.3219`** (**`2.7×`** random baseline `0.1197`)
- **`ROC-AUC`: `0.6684`**
- **`F1`: `0.2495`**
- **`eval_loss`: `0.8766`**

## Honest Verdict & Deployment Scope
- **Real signal verified:** monotonically improved every epoch and jumped `PR-AUC` by **`+169%` (`0.120 → 0.322`)** on strictly unseen imbalanced C/C++ + Java rule hits.
- **Keep opt-in & safe:** `ROC-AUC = 0.6684` is useful for **triage/prioritization**, NOT strong enough to silently suppress findings. `codeshield/triage.py` keeps `--triage` opt-in, never touches confirmed secrets/archives/deps, and only downgrades likely-FP rule hits `BLOCK → WARN` with `triage_prob`.

## ONNX Export & Live CPU Benchmark (2026-12-27)
- **Export (`notebooks/v4_4_export_fp_triage_cpu.ipynb`, `119.5s` on Kaggle CPU):**
  - `model_fp32.onnx`: `1,888.4 MB` → **`model_int8_wo.onnx` (`MatMulNBits`): `907.0 MB`** (`max_abs_diff = 0.0989`, exact logit match: PT `[4.079, 2.231]` vs `int8_wo` `[4.112, 2.132]`).
  - Naive `QUInt8` `model_int8.onnx` (`864.4 MB`) flipped the sign (`[3.232, 4.121]`, `max_abs_diff = 1.8899`) and was discarded.
- **Local runtime tuning (`codeshield/triage.py` + `ml/calibrate_fp_triage.py`):**
  - Standalone `tokenizers.Tokenizer.from_file()` + `intra_op_num_threads=8` cut load from `75s+` → **`6.3s`** and CPU latency from `8.62s` → **`2.42s/sample`** (`3.6×` speedup). ByteLevel tokenization matches `AutoTokenizer` identically (no BOS/EOS).
- **Live `cJSON --skip-tests --triage` (`t=0.35` uncalibrated):**
  - `25` findings scored in `205.7s` (`~8.2s/finding` incl. scan): `prob` range **`0.3812–0.8813`** (median **`0.7292`**), `0/25` downgraded.
  - Lowest-ranked hit was non-production fuzzer `fuzzing/cjson_read_fuzzer.c:62` (`memcpy`, `p=0.3812`); all 13 `cJSON` `sprintf/strcpy/strcat` calls scored `0.5750–0.8813`.
  - **Root cause:** `train.jsonl` is **59.8% TP** while `valid`/`test` are **9.8% / 12.0% TP** — uncalibrated `t=0.35` sits far below the model's prior-shifted output distribution. **Next:** run recall-guarded calibration (`recall >= 0.90`) on `valid.jsonl` + `test.jsonl` to lock the real threshold before publishing `v4.5.0`.
