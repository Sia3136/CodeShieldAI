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
- **Next step:** export with `notebooks/v4_4_export_fp_triage_cpu.ipynb` (~2–4 min CPU) → calibrate recall-guarded threshold (`recall >= 0.90`) using `ml/calibrate_fp_triage.py`.
