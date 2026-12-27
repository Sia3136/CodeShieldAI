# CodeShield v3.2 — Multi-Language Dataset Manifest
_Generated: 2026-12-23T10:22:40.325277+00:00_

All splits verified: **0 duplicates**, **0 conflicting labels**, **0 cross-split overlap**.
Each language also includes `valid_nocomments.jsonl` to measure comment-shortcut bias.

| Language | Split | Rows | Vuln (1) | Safe (0) | Vuln % | Safe:Vuln | Avg Chars | Overlap (tr∩va / tr∩te / va∩te) |
|---|---|---:|---:|---:|---:|---:|---:|---|
| `python` | `train` | 12,001 | 5,288 | 6,713 | 44.06% | 1:1.27 | 2426 | `0 / 0 / 0` |
| `python` | `valid` | 2,117 | 902 | 1,215 | 42.61% | 1:1.35 | 2414 | `0 / 0 / 0` |
| `python` | `test` | 3,558 | 1,597 | 1,961 | 44.88% | 1:1.23 | 2660 | `0 / 0 / 0` |
| `javascript` | `train` | 11,377 | 4,860 | 6,517 | 42.72% | 1:1.34 | 2417 | `0 / 0 / 0` |
| `javascript` | `valid` | 2,437 | 1,019 | 1,418 | 41.81% | 1:1.39 | 2432 | `0 / 0 / 0` |
| `javascript` | `test` | 2,437 | 1,110 | 1,327 | 45.55% | 1:1.20 | 2565 | `0 / 0 / 0` |
| `java` | `train` | 9,744 | 1,624 | 8,120 | 16.67% | 1:5.00 | 710 | `0 / 0 / 0` |
| `java` | `valid` | 6,088 | 347 | 5,741 | 5.70% | 1:16.54 | 604 | `0 / 0 / 0` |
| `java` | `test` | 6,088 | 347 | 5,741 | 5.70% | 1:16.54 | 602 | `0 / 0 / 0` |

## Dataset Notes
- **`python`**: S-AIR-L/PyCode-Vul (MIT). Official test held out unseen; train/valid carved 85/15 from train-set.csv. (raw=17,756, clean=17,676, dups_dropped=50, conflicts_dropped=0)
- **`javascript`**: Merged Kaggle 10-CWE JS dataset + sijjeel/js-vuln-dataset (deduplicated, conflict-free, 70/15/15 split). Note: ~50/50 balanced; monitor FPR on real JS repos. (raw=16,715, clean=16,251, dups_dropped=462, conflicts_dropped=1)
- **`java`**: MegaVul Java (megavul_simple.json). Real-world imbalance preserved in valid/test; train uses winning v2.4.2 1:5 safe:vuln ratio. (raw=41,949, clean=40,596, dups_dropped=1,325, conflicts_dropped=11)
