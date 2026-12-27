# CodeShield v4.4 — FP-Triage Reranker Evaluation (Calibrated)

_Generated: 2026-12-27 · Evaluated on full leak-free `valid.jsonl` (`869` alerts) + unseen `test.jsonl` (`727` alerts, `11.97%` TP baseline)_

## Locked Recall-Guarded Threshold (`valid` recall ≥ 90%)
- **Default threshold:** **`0.425`** (now locked in `codeshield/triage.py`, `scanner.py`, `cli.py`)
- **`valid.jsonl`:** `recall = 91.76%` · **`FP reduction = 34.31%`** · `precision = 0.1315`
- **Quantiles (`p10/p25/p50/p75/p90`):** `[0.2357, 0.3775, 0.5302, 0.6732, 0.7921]`

## Unseen `test.jsonl` (`t = 0.425`)
| Metric | Value | Notes |
|---|---:|---|
| **ROC-AUC** | `0.6684` | Exact match to training eval |
| **PR-AUC** | **`0.3202`** | **`2.7×` random baseline (`0.1197`)** |
| **Recall** | **`87.36%`** | `TP = 76`, `FN = 11` |
| **FP Reduction** | **`27.97%`** | `TN = 179` downgraded `BLOCK → WARN` (`FP = 461`) |
| **Precision / F1** | `0.1415 / 0.2436` | Opt-in triage/prioritization only |
| **Quantiles** | `[0.2859, 0.4177, 0.5564, 0.7276, 0.8453]` | Confirms `59.8% → 10%` class-prior shift |

## Safety Scope
- `--triage` remains **opt-in** and **never** downgrades confirmed secrets (`CWE-798`), archive escapes (`archive-gate`), or malicious/vulnerable dependencies (`dep-check`).
- Only `rule-engine` hits with `triage_prob < 0.425` are annotated `likely_fp` and downgraded `BLOCK → WARN`.
- On our live `cJSON --skip-tests --triage` probe (`min=0.3812`), the lowest-scoring alert (`fuzzing/cjson_read_fuzzer.c:62`) cleanly falls below `0.425`.

## Live Real-Repo Verification (`v4.5.0`, `t = 0.425`, 2026-12-27)
| Repo (Lang) | Base `--all` | Live `--triage` (`t=0.425`) | Protected Touched |
|---|---|---|---:|
| **`OWASP/NodeGoat` (JS)** | `BLOCK`, `90` (`77` OSV, `5` mal, `4` rule, `3` `js-taint`, `1` secret, `10.8s`) | `4` triaged, `2` `likely_fp` (`profile.js:59` ReDoS `0.2281`; `contributions.js:32` `eval` `0.4002` — *real vuln downgraded!*, `33/34` kept `BLOCK`), `62.7s` | **`0`** |
| **`adeyosemanputra/pygoat` (Py)** | `BLOCK`, `93` (`75` OSV, `11` rule, `5` `python-taint`, `2` secret, `26.7s`) | `11` triaged, `1` `likely_fp` (`docker-compose.yml:48` `:ro` mount `0.4127`; writable mounts & both `pickle.loads` kept `BLOCK`), `90.6s` | **`0`** |
| **`0c34/govwa` (Go)** | `BLOCK`, `19` (`12` rule incl. `CWE-942` CORS, `7` OSV via `go.mod`+`go.sum`, `7.6s`) | — | — |
| **`tokio-rs/mini-redis` (Rust)** | `WARN`, `11` (`11` `Cargo.lock` OSV, **`0` code/secret FPs**, `2.5s`) | — | — |
| **`DaveGamble/cJSON` (C, `--skip-tests`)** | `BLOCK`, `25` (`19 BLOCK`, `6 WARN`, `7.2s`) | `p = 0.3812–0.8813` (`fuzzing/cjson_read_fuzzer.c:62` lowest, `< 0.425`) | **`0`** |

**Honest domain caveat:** Because `fp_triage_v4_4` was trained only on `c_cpp` (`PrimeVul`) + `java` (`MegaVul`) rule hits, applying it to JS/Python/YAML can mis-score out-of-domain alerts (e.g., `NodeGoat` `eval` at `0.4002`). Keep `--triage` opt-in; future iteration should either restrict `--triage` to `c_cpp`/`java` by default or add JS/Python/IaC alerts to training.
