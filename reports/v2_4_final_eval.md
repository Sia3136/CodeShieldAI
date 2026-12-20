# CodeShield v2.4 — Final Unbiased Evaluation (`1:5` Winner vs v2.0 Baseline)
_Generated: 2026-12-20T18:30:44.884495+00:00_

- **Locked Temperature `T` (fit on `valid`):** `1.3500`
- **`valid` (`23,948` fn, `593` vuln):** `PR-AUC = 0.1721` | `ROC-AUC = 0.8497` | `ECE: 0.0659 -> 0.0815`
- **`test` (`24,788` fn, `549` vuln):** **`PR-AUC = 0.1715`** | **`ROC-AUC = 0.8662`** | `ECE: 0.0722 -> 0.0862`

## Test Set Comparison (Locked Thresholds from `valid`)

| Model / Operating Point | Threshold | Precision | Recall | F1 | PR-AUC | FPR | TP | FP |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| CodeBERT (`v2.0` baseline) | 0.8500 | 0.0444 | 0.9672 | 0.0849 | 0.1163 | 0.4713 | — | — |
| GraphCodeBERT (`v2.0` baseline) | 0.8500 | 0.0490 | 0.9490 | 0.0931 | 0.1141 | 0.4174 | — | — |
| **Qwen v2.4.2 Raw (`t = 0.50`)** | 0.5000 | 0.1394 | 0.4863 | **0.2166** | 0.1715 | 0.0680 | 267 | 1,649 |
| **Qwen v2.4.2 Calibrated (Best-F1 lock)** | 0.7450 | 0.1877 | 0.3443 | **0.2429** | 0.1715 | 0.0337 | 189 | 818 |
| **Qwen v2.4.2 Calibrated (`FPR <= 5%` lock)** | 0.5800 | 0.1498 | 0.4353 | **0.2229** | 0.1715 | 0.0559 | 239 | 1,356 |
| **Qwen v2.4.2 Calibrated (`FPR <= 2%` lock)** | 0.8200 | 0.2170 | 0.2842 | **0.2461** | 0.1715 | 0.0232 | 156 | 563 |
| **Qwen v2.4.2 Calibrated (`FPR <= 1%` lock)** | 0.9000 | 0.2719 | 0.1694 | **0.2088** | 0.1715 | 0.0103 | 93 | 249 |
