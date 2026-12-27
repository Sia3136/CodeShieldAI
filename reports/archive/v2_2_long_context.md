# CodeShield v2.2 — Longer Context Evaluation (Truncated 256 vs Sliding Windows 512/128)
_Generated: 2026-12-18T22:17:00.078510+00:00_

## Overall Comparison

| Model | Split | Mode | F1 | Precision | Recall | PR-AUC | FPR | Windows | Time (s) | ms/fn | Peak RAM (MB) |
|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| CodeBERT | valid | Truncated (256) | 0.0904 | 0.0475 | 0.9460 | 0.1260 | 0.4818 | 23,948 | 273.58 | 11.42 | 1906.7 |
| CodeBERT | valid | Windowed (512/128 max-pool) | 0.0893 | 0.0469 | 0.9477 | 0.1079 | 0.4894 | 47,305 | 1103.65 | 46.09 | 1906.7 |
| GraphCodeBERT | valid | Truncated (256) | 0.1015 | 0.0537 | 0.9460 | 0.1313 | 0.4237 | 23,948 | 273.19 | 11.41 | 1915.7 |
| GraphCodeBERT | valid | Windowed (512/128 max-pool) | 0.1007 | 0.0532 | 0.9376 | 0.1195 | 0.4238 | 47,305 | 1108.92 | 46.31 | 1915.7 |

## Breakdown by Function Token Length

### CodeBERT — `valid` (avg 1.98 windows/fn, 0 truncated tokens)

| Length Bucket | Samples | Vuln | Truncated F1 | Windowed F1 | Truncated PR-AUC | Windowed PR-AUC | Truncated FPR | Windowed FPR |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `<=256` | 12,946 | 97 | 0.0437 | 0.0437 | 0.0387 | 0.0388 | 0.2608 | 0.2606 |
| `257-512` | 4,804 | 103 | 0.0600 | 0.0628 | 0.0759 | 0.0635 | 0.6526 | 0.5882 |
| `513-2048` | 4,990 | 219 | 0.0987 | 0.0922 | 0.1431 | 0.1131 | 0.8141 | 0.9000 |
| `>2048` | 1,208 | 174 | 0.2668 | 0.2538 | 0.2633 | 0.2273 | 0.9188 | 0.9894 |

### GraphCodeBERT — `valid` (avg 1.98 windows/fn, 0 truncated tokens)

| Length Bucket | Samples | Vuln | Truncated F1 | Windowed F1 | Truncated PR-AUC | Windowed PR-AUC | Truncated FPR | Windowed FPR |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `<=256` | 12,946 | 97 | 0.0568 | 0.0568 | 0.0412 | 0.0412 | 0.1975 | 0.1974 |
| `257-512` | 4,804 | 103 | 0.0678 | 0.0740 | 0.0735 | 0.0633 | 0.5841 | 0.4710 |
| `513-2048` | 4,990 | 219 | 0.1036 | 0.0947 | 0.1408 | 0.1150 | 0.7711 | 0.8646 |
| `>2048` | 1,208 | 174 | 0.2678 | 0.2538 | 0.2758 | 0.2182 | 0.9014 | 0.9894 |
