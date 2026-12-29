# CodeShieldAI — 95% Bootstrap Confidence Intervals (`n = 10,000`, seed `42`)

_Computed directly from locked test-split confusion matrices (`TP, FP, TN, FN`) with zero retraining._

| Model & Split | N | Precision (95% CI) | Recall (95% CI) | F1 (95% CI) | FPR (95% CI) |
|---|---:|---|---|---|---|
| CodeBERT (`v2.0`, PrimeVul test, `t=0.85`) | 24,788 | 0.0444 [0.0407, 0.0481] | 0.9672 [0.9516, 0.9811] | 0.0849 [0.0782, 0.0916] | 47.13% [46.50%, 47.76%] |
| GraphCodeBERT (`v2.0`, PrimeVul test, `t=0.85`) | 24,788 | 0.0490 [0.0449, 0.0530] | 0.9490 [0.9296, 0.9664] | 0.0931 [0.0857, 0.1005] | 41.74% [41.12%, 42.36%] |
| Qwen2.5-Coder-1.5B `c_cpp` (PrimeVul test, `t=0.745` warn) | 24,788 | 0.1877 [0.1634, 0.2126] | 0.3443 [0.3040, 0.3837] | 0.2429 [0.2140, 0.2715] | 3.37% [3.15%, 3.60%] |
| Qwen2.5-Coder-1.5B `c_cpp` (PrimeVul test, `t=0.82` strict) | 24,788 | 0.2170 [0.1867, 0.2478] | 0.2842 [0.2457, 0.3225] | 0.2461 [0.2141, 0.2780] | 2.32% [2.14%, 2.51%] |
| Qwen2.5-Coder-1.5B `java` (MegaVul test, `t=0.505` warn) | 6,088 | 0.4258 [0.3811, 0.4719] | 0.5620 [0.5103, 0.6141] | 0.4845 [0.4415, 0.5268] | 4.58% [4.05%, 5.13%] |
| Qwen2.5-Coder-1.5B `java` (MegaVul test, `t=0.75` strict) | 6,088 | 0.5587 [0.4956, 0.6203] | 0.3977 [0.3456, 0.4484] | 0.4646 [0.4127, 0.5124] | 1.90% [1.55%, 2.26%] |
| Qwen2.5-Coder-0.5B `fp_triage` (Rule hits test, `t=0.425`) | 727 | 0.1415 [0.1128, 0.1711] | 0.8736 [0.8000, 0.9388] | 0.2436 [0.1990, 0.2875] | 72.03% [68.54%, 75.51%] |
| Rejected `python` (`v3.2`, Zenodo OOD 500 pairs) | 1,000 | 0.4083 [0.3433, 0.4757] | 0.1780 [0.1456, 0.2119] | 0.2479 [0.2060, 0.2897] | 25.80% [21.97%, 29.67%] |
| Rejected `javascript` (`v3.2`, Zenodo OOD 500 pairs) | 1,000 | 0.4984 [0.4666, 0.5307] | 0.9400 [0.9185, 0.9598] | 0.6514 [0.6224, 0.6793] | 94.60% [92.56%, 96.48%] |

## Additional Paper-Ready Confidence Intervals & Significance
- **FP-Triage (`0.5B`, `t=0.425`) FP Reduction on unseen test (`n=640` FPs):** **`27.97% [24.49%, 31.46%]`** while preserving **`87.36% [80.00%, 93.88%]`** TP recall.
- **OOD Pairwise Ranking Accuracy (`500` unseen Zenodo vuln/patch pairs, random = `50.0%`):**
  - Rejected `python`: **`42.20% [37.80%, 46.40%]`** (statistically *below* random `50%`!)
  - Rejected `javascript`: **`54.20% [50.00%, 58.60%]`** (confidence interval overlaps `50%` random guessing!)
- **FPR Reduction Significance (`Qwen2.5-Coder-1.5B` `2.32%` vs `GraphCodeBERT` `41.74%` on PrimeVul `n=24,239` negatives):** two-proportion `z = 104.71`, **`p < 1e-16`**.
