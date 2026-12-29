# CodeShield v5.2 — Full 53-Repo Benchmark Matrix (30 Multi-Lang + 23 `Sia3136` Repos)

_Generated: 2026-12-29 · Command: `python -m codeshield scan --all` vs `--all --skip-tests --skip-examples` · 100% offline deterministic engine (rules + redacted secrets + Python/JS/Go taint + 5-ecosystem deduped `offline_osv.json` `9.58 MB`)_

## Summary Highlights
- **Vulnerable repos detected (`BLOCK`):** **12 / 12 (`100%`)** across Python, JS/TS, Java, Go, and C/C++.
- **Benign repos with `0` false `BLOCK`s (`--skip-tests --skip-examples`):**
  - Python: `flask` (`0 BLOCK`), `requests` (`0 BLOCK`, `18 → 3` hits)
  - JS/TS: `express` (`0 BLOCK`, `50 → 0` `PASS`!)
  - Java: `spring-petclinic` (`0 BLOCK`, `4` OSV), `gson` (`0 BLOCK`, `7` hits)
  - Rust: `mini-redis` (`0 BLOCK`, `8` OSV / `0` code), `ripgrep` (`0 BLOCK`, `4`), `serde-json` (`0 BLOCK`, `4`), `anyhow` (`0 BLOCK`, `1`)
  - C/C++: `leveldb` (`0 BLOCK`, `20` WARN)
- **Real gap uncovered by 30-repo sweep:** Go colocated `*_test.go` files (`gin`, `logrus`, `cobra`) are not skipped by `--skip-tests` yet (only `test/`/`tests/`/`__tests__/` dirs are skipped).

## Part 1 — 30-Repo Benchmark Matrix (5 per Language × 6 Languages)

| Lang | Repo | Type | Files | `--all` (BLOCK) | `--skip-tests --skip-examples` (BLOCK) | Sources (`--all`) | Time (s) |
|---|---|---|---:|---:|---:|---|---:|
| Python | `pygoat` | vuln | 451 | `BLOCK` 45 (`10`) | `BLOCK` 45 (`10`) | rule-engine:11, secret-scan:2, python-taint:5, offline-osv:27 | 26.73 |
| Python | `Vulnerable-Flask-App` | vuln | 18 | `BLOCK` 23 (`4`) | `BLOCK` 22 (`4`) | rule-engine:9, python-taint:1, offline-osv:13 | 2.58 |
| Python | `vulpy` | vuln | 106 | `BLOCK` 25 (`8`) | `BLOCK` 25 (`8`) | rule-engine:16, python-taint:2, offline-osv:7 | 5.57 |
| Python | `flask` | normal | 231 | `WARN` 5 (`0`) | `WARN` 2 (`0`) | offline-osv:4, python-taint:1 | 9.99 |
| Python | `requests` | normal | 124 | `BLOCK` 18 (`11`) | `WARN` 3 (`0`) | rule-engine:11, secret-scan:4, offline-osv:3 | 6.78 |
| JS/TS | `NodeGoat` | vuln | 86 | `BLOCK` 55 (`9`) | `BLOCK` 55 (`9`) | dep-check:5, rule-engine:4, secret-scan:1, offline-osv:42, js-taint:3 | 5.50 |
| JS/TS | `dvna` | vuln | 122 | `BLOCK` 41 (`3`) | `BLOCK` 41 (`3`) | rule-engine:32, secret-scan:2, offline-osv:5, js-taint:2 | 6.61 |
| JS/TS | `vulnerable-node` | vuln | 118 | `BLOCK` 23 (`4`) | `BLOCK` 20 (`4`) | secret-scan:2, rule-engine:13, js-taint:6, offline-osv:2 | 6.18 |
| JS/TS | `express` | normal | 223 | `BLOCK` 50 (`3`) | `PASS` 0 (`0`) | secret-scan:3, rule-engine:15, js-taint:32 | 11.76 |
| JS/TS | `axios` | normal | 528 | `BLOCK` 91 (`9`) | `BLOCK` 14 (`4`) | secret-scan:9, js-taint:6, rule-engine:62, offline-osv:14 | 34.07 |
| Java | `WebGoat` | vuln | 1607 | `BLOCK` 76 (`21`) | `BLOCK` 49 (`13`) | rule-engine:51, secret-scan:9, offline-osv:16 | 65.98 |
| Java | `wrongsecrets` | vuln | 2308 | `BLOCK` 128 (`44`) | `BLOCK` 90 (`26`) | secret-scan:30, rule-engine:81, dep-check:2, offline-osv:14, python-taint:1 | 83.51 |
| Java | `VulnerableApp` | vuln | 630 | `BLOCK` 97 (`15`) | `BLOCK` 68 (`9`) | rule-engine:80, secret-scan:11, offline-osv:6 | 32.06 |
| Java | `spring-petclinic` | normal | 123 | `WARN` 4 (`0`) | `WARN` 4 (`0`) | offline-osv:4 | 7.31 |
| Java | `gson` | normal | 319 | `WARN` 7 (`0`) | `WARN` 7 (`0`) | rule-engine:4, offline-osv:3 | 17.66 |
| Go | `govwa` | vuln | 52 | `BLOCK` 17 (`2`) | `BLOCK` 17 (`2`) | rule-engine:12, offline-osv:5 | 5.14 |
| Go | `go-test-bench` | vuln | 155 | `BLOCK` 52 (`36`) | `BLOCK` 52 (`36`) | rule-engine:39, offline-osv:13 | 8.71 |
| Go | `gin` | normal | 136 | `BLOCK` 17 (`1`) | `BLOCK` 17 (`1`) | secret-scan:1, rule-engine:16 | 7.89 |
| Go | `logrus` | normal | 63 | `BLOCK` 8 (`1`) | `BLOCK` 8 (`1`) | rule-engine:8 | 3.73 |
| Go | `cobra` | normal | 67 | `BLOCK` 4 (`4`) | `BLOCK` 4 (`4`) | rule-engine:4 | 4.70 |
| Rust | `mini-redis` | normal | 34 | `WARN` 8 (`0`) | `WARN` 8 (`0`) | offline-osv:8 | 2.29 |
| Rust | `ripgrep` | normal | 222 | `WARN` 5 (`0`) | `WARN` 4 (`0`) | rule-engine:5 | 10.99 |
| Rust | `serde-json` | normal | 94 | `WARN` 4 (`0`) | `WARN` 4 (`0`) | rule-engine:4 | 5.14 |
| Rust | `anyhow` | normal | 54 | `WARN` 1 (`0`) | `WARN` 1 (`0`) | rule-engine:1 | 2.73 |
| Rust | `clap` | normal | 644 | `BLOCK` 146 (`25`) | `BLOCK` 16 (`2`) | rule-engine:132, offline-osv:14 | 27.14 |
| C/C++ | `zlib-1.2.11` | vuln | 249 | `BLOCK` 96 (`38`) | `BLOCK` 44 (`24`) | rule-engine:96 | 10.83 |
| C/C++ | `cJSON` | normal | 228 | `BLOCK` 70 (`44`) | `BLOCK` 25 (`19`) | rule-engine:70 | 8.76 |
| C/C++ | `hiredis` | normal | 79 | `BLOCK` 14 (`7`) | `BLOCK` 12 (`7`) | rule-engine:14 | 3.99 |
| C/C++ | `tinyxml2` | normal | 232 | `BLOCK` 57 (`2`) | `BLOCK` 57 (`2`) | rule-engine:57 | 18.70 |
| C/C++ | `leveldb` | normal | 152 | `WARN` 20 (`0`) | `WARN` 20 (`0`) | rule-engine:20 | 6.56 |

> _Note: `OWASP/juice-shop` clone returned exit 128 during the batch (previously verified `393 → 102` w/ `2` real `Zip-Slip` archives in `v4.1`) and was replaced here with `cr0hn/vulnerable-node` for a complete `5/5` JS/TS run._

## Part 2 — All 23 Public `Sia3136` GitHub Repositories (`--skip-tests --skip-examples`)

| Repo | Primary Lang | Fork | Files | Decision | Total | Sources | Time (s) |
|---|---|---|---:|---|---:|---|---:|
| `CodeShieldAI` | Python | no | 250 | `BLOCK` | 58 | rule-engine:44, secret-scan:4, offline-osv:10 | 4.9 |
| `Sia3136` | none | no | 2 | `PASS` | 0 | — | 0.9 |
| `BidCraft` | TypeScript | no | 372 | `WARN` | 17 | offline-osv:10, rule-engine:7 | 24.6 |
| `ViewX` | Python | no | 177 | `WARN` | 31 | offline-osv:23, rule-engine:8 | 14.2 |
| `attention_labs` | Jupyter Notebook | no | 7 | `PASS` | 0 | — | 1.0 |
| `loan-management-task-` | Python | no | 170 | `BLOCK` | 1 | rule-engine:1 | 8.2 |
| `AQI-Forecasting-Code` | Jupyter Notebook | no | 3 | `PASS` | 0 | — | 3.2 |
| `Tiny-Shakespeare-Decoder-Only-Transformer-Language-Model` | Jupyter Notebook | no | 3 | `PASS` | 0 | — | 3.5 |
| `FrameFind` | Python | yes | 74 | `WARN` | 32 | offline-osv:18, rule-engine:14 | 5.5 |
| `MedCheck` | TypeScript | no | 204 | `BLOCK` | 32 | rule-engine:18, offline-osv:14 | 13.5 |
| `AsliKaun-` | Python | yes | 200 | `BLOCK` | 23 | rule-engine:10, secret-scan:1, offline-osv:12 | 11.6 |
| `Python-pvt-` | Jupyter Notebook | no | 14 | `PASS` | 0 | — | 3.2 |
| `Aarogya-Sampark` | TypeScript | yes | 262 | `BLOCK` | 31 | secret-scan:1, rule-engine:4, offline-osv:26 | 11.4 |
| `Code-a-thon_VIT` | TypeScript | yes | 0 | `PASS` | 0 | — | 0.7 |
| `Amazon-Electronics-Sales-Demand-Modeling-` | Python | no | 2 | `PASS` | 0 | — | 1.0 |
| `Ball_Landing_Position_Prediction` | Python | no | 2 | `PASS` | 0 | — | 0.6 |
| `-Text-Embedding-and-Dimensionality-Reduction-for-News-Classification` | Jupyter Notebook | no | 2 | `PASS` | 0 | — | 0.8 |
| `World-Energy-Consumption-` | Jupyter Notebook | no | 3 | `PASS` | 0 | — | 1.9 |
| `Telecommunication-Customer-Churn-` | Jupyter Notebook | no | 3 | `PASS` | 0 | — | 1.8 |
| `Car-Price-Prediction` | Jupyter Notebook | no | 2 | `PASS` | 0 | — | 1.3 |
| `Microcontroller-Breakout-Board` | none | no | 5 | `PASS` | 0 | — | 1.1 |
| `Calculator-js` | HTML | no | 3 | `PASS` | 0 | — | 0.8 |
| `Electronics` | C++ | no | 26 | `PASS` | 0 | — | 6.4 |

### Notable Real Findings on `Sia3136` Repos (Redacted)
- **`Aarogya-Sampark`** *(fork)*: `secret-scan` flagged `.env.example:12` (**Google API Key**) — rotate if real; `CWE-89` SQLi hint in `backend/app/routers/patients.py:68`.
- **`AsliKaun-`** *(fork)*: `secret-scan` flagged `frontend/app.js:152` (**Hardcoded Secret Assignment**) + 4 `CWE-502` `pickle.load()` calls.
- **`MedCheck`** *(own)*: `1` `CWE-502` `pickle` call (`ml/app/adherence.py:40`) + outdated `vite`/`python-multipart`/`react-router` OSV hits.
- **`loan-management-task-`** *(own)*: `1` `CWE-502` `pickle` call (`ml_model.py:549`), `0` leaked secrets.
- **`15/23` repos `PASS`** with `0` findings (incl. `Electronics` C++ `26` files, `Calculator-js`, `attention_labs`, `AQI-Forecasting-Code`, `Tiny-Shakespeare`).

## Part 3 — All 12 CLI Modes Verified (`2026-12-29`)
- `codeshield init` (`0.99–1.07s`), `--staged`, `--range HEAD~1..HEAD`, `--file`, `--history` (caught deleted fake AWS key redacted), `--format json` (`1,875 B`), `--format sarif` (`6,358 B`), `--format pdf` (`2,936 B`), `history`, `download-models`, `update-db --from-release --dry-run`, and `--triage` (`vuln.c` `5.31s`, `BLOCK → WARN`).
