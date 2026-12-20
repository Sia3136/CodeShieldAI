# CodeShieldAI ML

Transformer-based vulnerability detection layer.

## Current Champion (`v2.4.0`)
- **Model:** `Qwen/Qwen2.5-Coder-1.5B` (base) + LoRA (`r=16, alpha=32, dropout=0.05` on `q/k/v/o_proj`, trainable `score` head)
- **Training data:** `primevul_clean_v2_1` (`1:5` safe:vuln ratio, `29,172` rows: `4,862` vuln + `24,310` safe, `2,048`-token windows with `256` overlap)
- **Calibration (`valid`):** Temperature `T = 1.3500`, default warn threshold `0.7450`, strict (`FPR ≤ 2%`) threshold `0.8200`
- **Unseen PrimeVul `test.jsonl` (`24,788` fn, `549` vuln):**

| Model | F1 | Precision | Recall | PR-AUC | ROC-AUC | FPR |
|---|---:|---:|---:|---:|---:|---:|
| CodeBERT (`v2.0` baseline) | 0.0849 | 0.0444 | 0.9672 | 0.1163 | — | 47.13% |
| GraphCodeBERT (`v2.0` baseline) | 0.0931 | 0.0490 | 0.9490 | 0.1141 | — | 41.74% |
| **Qwen `v2.4.2` (`FPR ≤ 2%` lock)** | **0.2461** | **0.2170** | 0.2842 | **0.1715** | **0.8662** | **2.32%** |

Full experiment log: [`../logs.md`](../logs.md) · Reports: [`../reports/`](../reports/)

## Key Scripts
- `audit_dataset.py` — v1 523k dataset audit (duplicates, conflicts, leakage, token lengths)
- `eval_primevul.py` / `run_v2_0_baseline.py` — v2.0 reproducible baseline runner
- `clean_primevul.py` — v2.1 whitespace-normalized deduplication & leak-free split manifest
- `parser_treesitter.py` / `windowing.py` / `eval_v2_2_long_context.py` — v2.2 AST parsing & sliding windows
- `tokenize_qwen.py` / `train_qwen_lora.py` — v2.3 & v2.4 tokenization + multi-GPU LoRA DDP trainer (`--length-grouped`)
- `prepare_v2_4_datasets.py` / `train_qwen_paired_lora.py` / `calibrate_threshold.py` / `eval_v2_4_final.py` — v2.4 experiments, calibration & final single test evaluation

---

# Legacy v1 Notes (GraphCodeBERT / CodeBERT)

This module contains the **Transformer Logic Layer**:
- model loading & selection (GraphCodeBERT vs CodeBERT)
- preprocessing & chunking
- inference and probability outputs
- (optional) vulnerability type classification head
- calibration/thresholding hooks

---

## Models

### GraphCodeBERT
- Strong at code semantics with structural bias from pretraining.
- Best used when you want deeper intent understanding.

### CodeBERT
- Strong general code-text semantic baseline.
- Useful for comparison and faster experimentation.

---

## ML Inference Architecture

```mermaid
flowchart TD
  A[Input code] --> B[Preprocessing<br/>normalize + chunk]
  B --> C[Tokenizer]
  C --> D[Transformer Encoder]
  D --> E[Classification Head]
  E --> F[p(vuln) + optional type logits]
  F --> G[Calibration/Threshold]
  G --> H[Aggregate: chunk→file→repo]
```

---

## Preprocessing (Recommended)
- Prefer **function-level** parsing if you have AST support.
- Fallback to **sliding windows** for large files.
- Track mapping: `chunk_id → file_path + start_line + end_line`.

**Why it matters:** remediation requires exact line ranges; analytics require correct file attribution.

---

## Outputs (Contract)
Return an ML result per chunk (then aggregated):
- `p_vuln` (0..1)
- `confidence` (can be derived from entropy/logits margin)
- `predicted_type` (optional)
- `explanations` (optional; main explanations usually composed after hybrid scoring)

---

## Training Dataset Summary
Merged dataset splits (50k samples):
- DiverseVul, Devign, ReVeal, BigVul, CrossVul, CVEfixes
- ~33k vulnerable / ~17k safe

---

## Notes on Calibration
Recommended approaches (choose one):
- temperature scaling on a validation split
- isotonic regression
- fixed thresholds tuned for high recall on critical classes

---

## Model Comparison Mode
When user selects “Compare models”:
- run inference with both models
- store side-by-side:
  - per-file risk score
  - confidence distribution
  - top findings overlap/diff
