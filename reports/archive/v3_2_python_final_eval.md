# CodeShield v2.4 — Final Unbiased Evaluation (`1:5` Winner vs v2.0 Baseline)
_Generated: 2026-12-23T16:15:44.306044+00:00_

- **Locked Temperature `T` (fit on `valid`):** `2.2310`
- **`valid` (`2,117` fn, `902` vuln):** `PR-AUC = 0.9987` | `ROC-AUC = 0.9991` | `ECE: 0.0101 -> 0.0041`
- **`test` (`3,558` fn, `1,597` vuln):** **`PR-AUC = 0.9977`** | **`ROC-AUC = 0.9983`** | `ECE: 0.0125 -> 0.0073`

## Test Set Comparison (Locked Thresholds from `valid`)

| Model / Operating Point | Threshold | Precision | Recall | F1 | PR-AUC | FPR | TP | FP |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| CodeBERT (`v2.0` baseline) | 0.8500 | 0.0444 | 0.9672 | 0.0849 | 0.1163 | 0.4713 | — | — |
| GraphCodeBERT (`v2.0` baseline) | 0.8500 | 0.0490 | 0.9490 | 0.0931 | 0.1141 | 0.4174 | — | — |
| **Qwen v2.4.2 Raw (`t = 0.50`)** | 0.5000 | 0.9813 | 0.9869 | **0.9841** | 0.9977 | 0.0153 | 1,576 | 30 |
| **Qwen v2.4.2 Calibrated (Best-F1 lock)** | 0.6750 | 0.9837 | 0.9850 | **0.9844** | 0.9977 | 0.0133 | 1,573 | 26 |
| **Qwen v2.4.2 Calibrated (`FPR <= 5%` lock)** | 0.0450 | 0.9419 | 0.9950 | **0.9677** | 0.9977 | 0.0500 | 1,589 | 98 |
| **Qwen v2.4.2 Calibrated (`FPR <= 2%` lock)** | 0.1650 | 0.9676 | 0.9925 | **0.9799** | 0.9977 | 0.0270 | 1,585 | 53 |
| **Qwen v2.4.2 Calibrated (`FPR <= 1%` lock)** | 0.5400 | 0.9819 | 0.9856 | **0.9838** | 0.9977 | 0.0148 | 1,574 | 29 |
