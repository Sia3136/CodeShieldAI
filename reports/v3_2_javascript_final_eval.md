# CodeShield v2.4 — Final Unbiased Evaluation (`1:5` Winner vs v2.0 Baseline)
_Generated: 2026-12-23T20:12:09.247515+00:00_

- **Locked Temperature `T` (fit on `valid`):** `2.4187`
- **`valid` (`2,437` fn, `1,019` vuln):** `PR-AUC = 0.9449` | `ROC-AUC = 0.9538` | `ECE: 0.0740 -> 0.0235`
- **`test` (`2,437` fn, `1,110` vuln):** **`PR-AUC = 0.9568`** | **`ROC-AUC = 0.9583`** | `ECE: 0.0675 -> 0.0178`

## Test Set Comparison (Locked Thresholds from `valid`)

| Model / Operating Point | Threshold | Precision | Recall | F1 | PR-AUC | FPR | TP | FP |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| CodeBERT (`v2.0` baseline) | 0.8500 | 0.0444 | 0.9672 | 0.0849 | 0.1163 | 0.4713 | — | — |
| GraphCodeBERT (`v2.0` baseline) | 0.8500 | 0.0490 | 0.9490 | 0.0931 | 0.1141 | 0.4174 | — | — |
| **Qwen v2.4.2 Raw (`t = 0.50`)** | 0.5000 | 0.8654 | 0.8748 | **0.8701** | 0.9568 | 0.1138 | 971 | 151 |
| **Qwen v2.4.2 Calibrated (Best-F1 lock)** | 0.4400 | 0.8495 | 0.9000 | **0.8740** | 0.9568 | 0.1334 | 999 | 177 |
| **Qwen v2.4.2 Calibrated (`FPR <= 5%` lock)** | 0.7150 | 0.9445 | 0.7667 | **0.8463** | 0.9568 | 0.0377 | 851 | 50 |
| **Qwen v2.4.2 Calibrated (`FPR <= 2%` lock)** | 0.8100 | 0.9743 | 0.6838 | **0.8036** | 0.9568 | 0.0151 | 759 | 20 |
| **Qwen v2.4.2 Calibrated (`FPR <= 1%` lock)** | 0.8650 | 0.9862 | 0.6459 | **0.7806** | 0.9568 | 0.0075 | 717 | 10 |
