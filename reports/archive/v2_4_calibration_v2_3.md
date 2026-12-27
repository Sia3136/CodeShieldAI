# CodeShield v2.4.0 — Temperature Scaling & Threshold Tuning (`v2.3` Adapter)
_Generated: 2026-12-19T12:37:26.614028+00:00_

- **Split:** `valid` (`23,948` functions, `593` vulnerable)
- **Temperature `T`:** `1.1533`
- **ECE (Calibration Error):** `0.1144` → **`0.1235`**
- **PR-AUC:** `0.1672` | **ROC-AUC:** `0.8522` | **Eval time:** `2590.0s`

| Operating Point | Threshold | Precision | Recall | F1 | FPR | TP | FP |
|---|---:|---:|---:|---:|---:|---:|---:|
| Raw (`t = 0.50`) | 0.5000 | 0.1346 | 0.5683 | **0.2176** | 0.0928 | 337 | 2,167 |
| Calibrated Best F1 | 0.7950 | 0.2214 | 0.3390 | **0.2678** | 0.0303 | 201 | 707 |
| Calibrated `FPR <= 5%` | 0.6950 | 0.1771 | 0.4216 | **0.2494** | 0.0498 | 250 | 1,162 |
| Calibrated `FPR <= 2%` | 0.8600 | 0.2492 | 0.2546 | **0.2519** | 0.0195 | 151 | 455 |
| Calibrated `FPR <= 1%` | 0.9100 | 0.2710 | 0.1467 | **0.1904** | 0.0100 | 87 | 234 |
