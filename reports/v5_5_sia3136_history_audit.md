# CodeShield v5.5 — Full-History Redacted Secret Audit (`Sia3136` Public Repos)

_Generated: 2026-12-29 · Command: `scan_git_history_secrets(..., max_commits=0, all_branches=True)` (NO `--depth 1` truncation; streaming `--no-merges --no-textconv --no-ext-diff -p -U0 --diff-filter=AM`)_

## Executive Summary
- **Repositories audited:** **23 / 23** public `Sia3136` GitHub repositories (**100% of commit history across all branches**).
- **Own repositories (19/23):** **0 real leaked API keys or cloud credentials** in full Git history.
  - `BidCraft` (`218` commits): `21` hits are all dummy test-user passwords (`Pass****123!`) inside `backend/tests/*.test.js` and deleted `backend/debug*.js`.
  - `CodeShieldAI` (`112` commits): `4` hits are intentional UI/test demo strings (`CodeViewer.tsx`, `SampleCodes.tsx`, `test_v4_2_lang_rules.py`).
  - `17` other own repos: **`0` hits**.
- **Forked repositories (4/23):**
  - **`Aarogya-Sampark`** *(fork, `32` commits)*: **`1` real `CS-SEC-GOOGLE` pattern (`VITE_GEMINI_API_KEY=AIza****2rJ8`, `.env.example @ 8cd66a040949`, `still_in_head=True`)** — recommend notifying upstream to revoke/rotate.
  - `AsliKaun-` *(fork, `91` commits)*: `2` hardcoded demo admin password hits (`admi****2026` in `frontend/app.js`, `still_in_head=True`).
  - `Code-a-thon_VIT` *(fork, `20` commits)*: `3` old CodeShieldAI demo fixtures (`still_in_head=False`, deleted in HEAD).
  - `FrameFind` *(fork, `44` commits)*: **`0` hits**.

## Full 23-Repo Table

| Repository | Fork | Commits Scanned | Unique Hits | Real Key Leak? | Time (s) |
|---|---|---:|---:|---|---:|
| `CodeShieldAI` | no | 112 | 4 | No (demo/test fixtures) | 1.74 |
| `Sia3136` | no | 25 | 0 | No | 0.41 |
| `BidCraft` | no | 218 | 21 | No (`Pass****123!` in test/debug) | 24.95 |
| `ViewX` | no | 80 | 0 | No | 8.28 |
| `attention_labs` | no | 6 | 0 | No | 0.62 |
| `loan-management-task-` | no | 8 | 0 | No | 0.70 |
| `AQI-Forecasting-Code` | no | 10 | 0 | No | 4.51 |
| `Tiny-Shakespeare-Decoder-Only-Transformer-Language-Model` | no | 5 | 0 | No | 0.55 |
| `FrameFind` | yes | 44 | 0 | No | 15.20 |
| `MedCheck` | no | 37 | 0 | No | 4.97 |
| `AsliKaun-` | yes | 91 | 2 | Demo admin password (`frontend/app.js`) | 2.87 |
| `Python-pvt-` | no | 8 | 0 | No | 4.13 |
| **`Aarogya-Sampark`** | yes | 32 | 1 | **Yes — `AIza****2rJ8` in `.env.example`** | 3.51 |
| `Code-a-thon_VIT` | yes | 20 | 3 | No (deleted demo fixtures) | 5.11 |
| `Amazon-Electronics-Sales-Demand-Modeling-` | no | 9 | 0 | No | 21.28 |
| `Ball_Landing_Position_Prediction` | no | 6 | 0 | No | 7.56 |
| `-Text-Embedding-and-Dimensionality-Reduction-for-News-Classification` | no | 2 | 0 | No | 1.72 |
| `World-Energy-Consumption-` | no | 6 | 0 | No | 0.91 |
| `Telecommunication-Customer-Churn-` | no | 5 | 0 | No | 1.58 |
| `Car-Price-Prediction` | no | 3 | 0 | No | 1.16 |
| `Microcontroller-Breakout-Board` | no | 3 | 0 | No | 0.47 |
| `Calculator-js` | no | 3 | 0 | No | 0.55 |
| `Electronics` | no | 2 | 0 | No | 0.74 |

## Real-World Bug Caught & Fixed During Audit
- On `BidCraft`, `git log -p` crashed with `exit 128` (`unsupported filetype ~$dCraft.docx`) because of a `textconv` filter. Added **`--no-textconv --no-ext-diff`** to `scan_git_history_secrets()`, fixing both `.docx` crashes and preventing untrusted repo diff drivers from executing.
