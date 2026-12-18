# CodeShield v2.1 — Cleaned PrimeVul Dataset Manifest
_Generated: 2026-12-18T20:48:54.003951+00:00_

- **Dataset version:** `primevul_clean_v2_1`
- **Seed:** `42` | **Train ratio:** `1:3` (vuln:safe)
- **Cross-split overlap:** `train∩valid = 0`, `train∩test = 0`, `valid∩test = 0`

| Split | Rows | Vulnerable (1) | Safe (0) | Vuln % | Safe:Vuln | SHA-256 (prefix) |
|---|---:|---:|---:|---:|---:|---|
| train | 19,448 | 4,862 | 14,586 | 25.00% | 3.00:1 | `501078303ee6fbd5...` |
| valid | 23,948 | 593 | 23,355 | 2.48% | 39.38:1 | `9985020edfe12233...` |
| test | 24,788 | 549 | 24,239 | 2.21% | 44.15:1 | `5e6b642245818f96...` |

## Cleaning Summary
- **Train:** 175,797 raw → dropped 0 conflict rows, 0 within-split dups, 0 overlap with valid/test → pool 4,862 vuln + 170,935 safe → sampled 19,448
- **Valid:** 23,948 raw → dropped 0 conflict rows, 0 within-split dups, 0 overlap with test → 23,948
- **Test:** 24,788 raw → dropped 0 conflict rows, 0 within-split dups → 24,788
