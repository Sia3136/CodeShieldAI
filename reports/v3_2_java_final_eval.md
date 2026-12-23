# CodeShield v2.4 — Final Unbiased Evaluation (`1:5` Winner vs v2.0 Baseline)
_Generated: 2026-12-23T12:07:29.608788+00:00_

- **Locked Temperature `T` (fit on `valid`):** `1.1616`
- **`valid` (`6,088` fn, `347` vuln):** `PR-AUC = 0.4836` | `ROC-AUC = 0.9006` | `ECE: 0.0476 -> 0.0550`
- **`test` (`6,088` fn, `347` vuln):** **`PR-AUC = 0.4908`** | **`ROC-AUC = 0.9010`** | `ECE: 0.0470 -> 0.0555`

## Test Set Comparison (Locked Thresholds from `valid`)

| Model / Operating Point | Threshold | Precision | Recall | F1 | PR-AUC | FPR | TP | FP |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| CodeBERT (`v2.0` baseline) | 0.8500 | 0.0444 | 0.9672 | 0.0849 | 0.1163 | 0.4713 | — | — |
| GraphCodeBERT (`v2.0` baseline) | 0.8500 | 0.0490 | 0.9490 | 0.0931 | 0.1141 | 0.4174 | — | — |
| **Qwen v2.4.2 Raw (`t = 0.50`)** | 0.5000 | 0.4230 | 0.5620 | **0.4827** | 0.4908 | 0.0463 | 195 | 266 |
| **Qwen v2.4.2 Calibrated (Best-F1 lock)** | 0.5050 | 0.4258 | 0.5620 | **0.4845** | 0.4908 | 0.0458 | 195 | 263 |
| **Qwen v2.4.2 Calibrated (`FPR <= 5%` lock)** | 0.4950 | 0.4203 | 0.5620 | **0.4809** | 0.4908 | 0.0469 | 195 | 269 |
| **Qwen v2.4.2 Calibrated (`FPR <= 2%` lock)** | 0.7500 | 0.5587 | 0.3977 | **0.4646** | 0.4908 | 0.0190 | 138 | 109 |
| **Qwen v2.4.2 Calibrated (`FPR <= 1%` lock)** | 0.8450 | 0.6928 | 0.3314 | **0.4483** | 0.4908 | 0.0089 | 115 | 51 |
