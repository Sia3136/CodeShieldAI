# CodeShield v2.0 — Audit & Baseline Report
_Generated: 2026-12-18T20:39:27.944827+00:00_

## Dataset Audit (`data/v1_merged`)

- **Total rows across splits:** 523,956
- **Global unique (normalized):** 500,044
- **Global conflicting labels (same normalized code with 0 and 1):** 1,997

| Split | Rows | Vulnerable (1) | Safe (0) | Vuln % | Raw Dups | Norm Dups | Conflicts |
|---|---:|---:|---:|---:|---:|---:|---:|
| train | 419,404 | 33,099 | 386,305 | 7.89% | 0 | 15,718 | 1,389 |
| valid | 52,337 | 4,135 | 48,202 | 7.90% | 0 | 243 | 27 |
| test | 52,215 | 4,143 | 48,072 | 7.93% | 0 | 251 | 30 |

**Cross-split normalized overlap:** `train∩valid` = 3,608, `train∩test` = 3,636, `valid∩test` = 542

**Heuristic language breakdown:** C/C++: 403,341, Other/C-like: 117,122, JavaScript/TS: 3,476, Python: 15, Java: 2

**Top projects:** linux (86,115), Chrome (78,439), qemu (27,179), debian (18,000), FFmpeg (12,815), php-src (10,230), Android (9,951), server (7,989)

**Token lengths (n=50,000 train samples, RoBERTa BPE):** min=7, median=218, mean=607.3, p90=1233, p95=2073, p99=6090, max=278,203 | **>256 tokens:** 44.89% | **>512 tokens:** 25.69%

## PrimeVul Baseline Evaluation

| Model | Split | Samples | MaxLen | Thresh | Precision | Recall | F1 | PR-AUC | FPR | Time (s) | ms/fn | Peak RAM (MB) |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| CodeBERT | valid | 23,948 | 256 | 0.85 | 0.0475 | 0.9460 | 0.0904 | 0.1260 | 0.4818 | 324.41 | 13.55 | 2701.0 |
| GraphCodeBERT | valid | 23,948 | 256 | 0.85 | 0.0537 | 0.9460 | 0.1015 | 0.1313 | 0.4237 | 326.46 | 13.63 | 2701.9 |
| CodeBERT | test | 24,788 | 256 | 0.85 | 0.0444 | 0.9672 | 0.0849 | 0.1163 | 0.4713 | 339.11 | 13.68 | 2703.5 |
| GraphCodeBERT | test | 24,788 | 256 | 0.85 | 0.0490 | 0.9490 | 0.0931 | 0.1141 | 0.4174 | 339.60 | 13.70 | 2703.6 |
