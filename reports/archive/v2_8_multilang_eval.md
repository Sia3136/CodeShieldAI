# CodeShield v2.8 — Multi-Language, AI-Generated Code & Multi-File Taint Results
_Generated: 2026-12-22T07:25:11.106560+00:00_

## 1. Manually Reviewed AI-Generated Code Set (12 samples, deterministic rules + redacted secrets)

| Language | TP | FP | TN | FN | Precision | Recall | F1 | FPR |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `c_cpp` | 2 | 0 | 2 | 0 | 1.0000 | 1.0000 | **1.0000** | 0.0000 |
| `javascript` | 2 | 0 | 2 | 0 | 1.0000 | 1.0000 | **1.0000** | 0.0000 |
| `python` | 2 | 0 | 2 | 0 | 1.0000 | 1.0000 | **1.0000** | 0.0000 |

## 2. Cross-File Python Call Graph & Taint Tracing

| Case | Expected | Detected | Pass | Call Edges | CWEs |
|---|---|---|---|---:|---|
| 2-file SQLi (routes.py -> db.py) | Vuln | Vuln | PASS | 1 | CWE-89 |
| 3-file Command Injection (api.py -> helpers.py -> runner.py) | Vuln | Vuln | PASS | 2 | CWE-78 |
| 2-file Safe Parameterized SQL (routes.py -> db.py) | Safe | Safe | PASS | 1 | none |

## 3. ML Model Coverage Status
- **`c_cpp`:** Trained & evaluated (`PrimeVul v0.1`, `PR-AUC = 0.1715`, `ROC-AUC = 0.8662`, `F1 = 0.2461`, `FPR = 2.32%`).
- **`python` / `javascript`:** Per-language threshold config ready (`config/thresholds.json`) and ingestion/audit script ready (`ml/prepare_multilang.py`) for **PyVul** / **JsVul** once downloaded.
