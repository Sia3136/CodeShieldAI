# CodeShieldAI — Master Test Results & Verification Log (`testresults.md`)

_Last updated: 2026-12-29 · HEAD: `v6.0` Ready (`14 / 14` offline CI test suites PASS, `0` failures)_

This file is the **single shareable ledger** of every automated test suite, ML evaluation (including rejected experiments!), real-repository benchmark, full-history secret audit, file-coverage proof, and live cloud production audit.

---

## 1. Automated Offline CI Suites (`14 / 14 PASS`)

Run command: `.github/workflows/codeshield-tests.yml` (Python 3.11 on Ubuntu in GitHub Actions; verified locally on Python 3.14 Windows PowerShell 5.1 — **`TOTAL FAILED: 0 / 14`**).

| # | Test Suite File | What It Verifies | Status |
|---:|---|---|---|
| 1 | `codeshield/tests/test_v2_6_offline.py` | Secret scan & redaction, binary magic + Zip-Slip/symlink gate, offline dep check, staged Git blob scanning & hook install, JSON/SARIF/PDF reports | **PASS** |
| 2 | `codeshield/tests/test_v2_7_pr_scan.py` | End-to-end simulated PR scan (`BLOCK` w/ 5 SARIF findings across 4 files) | **PASS** |
| 3 | `codeshield/tests/test_v3_1_rules.py` | `target/`/`.d`/`vendor/`/`*.min.*` gates, C/C++ FP clearing, `CWE-190/369/400/415/416/674/787` detection, fix templates | **PASS** |
| 4 | `codeshield/tests/test_v3_3_taint_js.py` | Multi-file JS/TS SQLi & CMDi taint, parameterized & sanitized safe paths ignored | **PASS** |
| 5 | `codeshield/tests/test_v4_1_regressions.py` | Nested OSV schema, TAR/GZ gate, inline `codeshield: ignore`, `--skip-tests/--skip-examples`, `express`/`DVWA`/`cJSON`/`flask` FP fixes, non-blocking `init`, Java AST, `_bundled/` wheel drift guard | **PASS** |
| 6 | `codeshield/tests/test_v4_2_lang_rules.py` | Go/Rust/Java SQLi rules, `-min.js`/`.adoc`/`src/it/`/`static/js/libs/` gates, `template.HTML` escapes, `--history` deleted leak check | **PASS** |
| 7 | `codeshield/tests/test_v4_3_ast_taint_rules.py` | `tree-sitter-go` & `tree-sitter-rust` AST parsing, cross-file Go taint, deep Python/JS SSRF taint, `CWE-942` CORS, `CWE-1321`, `CWE-1333` ReDoS | **PASS** |
| 8 | `codeshield/tests/test_v4_4_idor_and_orm.py` | Java Spring `@Query`/`JdbcTemplate` SQLi, IDOR/missing-auth hints (Spring, FastAPI/Flask, Express) | **PASS** |
| 9 | `codeshield/tests/test_v4_5_lockfiles_iac_triage.py` | `package-lock.json`/`poetry.lock`/`Cargo.lock`/`go.sum` parsers, deep Compose/IAM/Dockerfile IaC, `--file` taint, FP-triage in-domain gating & safety invariant, OSV dedup | **PASS** |
| 10 | `codeshield/tests/test_v5_1_supply_chain_and_ssrf.py` | `SHA256SUMS` verification & tamper rejection, `update-db --from-release` SHA-256 gate, SSRF/DNS-rebinding/Git-injection/token-redaction guards, Docker/Caddy/Action/CI files | **PASS** |
| 11 | `codeshield/tests/test_v5_2_cloud_and_jobs.py` | Async `JobManager` lifecycle, SQLAlchemy storage check *(skipped only in minimal CI without SQLAlchemy)*, `fly.toml` & `modal_worker.py` config checks | **PASS** |
| 12 | `codeshield/tests/test_v5_3_streaming_cache_parallel.py` | `>5 MB` source streaming (disk & in-memory) with exact line numbers, `>5 MB` minified skip, SQLite `file_scan_cache` hits & edit invalidation, `workers=4 == workers=1` | **PASS** |
| 13 | `codeshield/tests/test_v5_4_precision_fixes.py` | Colocated `*_test.go`/`test_*.py`/`*_test.py`/`*_test.rs`/`benches/` skip, OSV duplicate/open-ended cleanup, C89 bounded numeric `sprintf` (`CRITICAL→MEDIUM`), `pickle` guidance | **PASS** |
| 14 | `codeshield/tests/test_v5_5_history_streaming.py` | Full streaming `--history` (`--all --no-textconv --no-ext-diff`), `(rule_id, sha256)` dedup, `still_in_head`, incremental SQLite checkpoint, shallow-clone warning, CLI `--all --with-history` | **PASS** |

---

## 2. Exact File Coverage & History Speed Audit (`2026-12-29`)

Direct check proving we **do** scan every eligible working-tree file — and clarifying **exactly** why `--history` is fast:

| Repo | Disk Files | Gate Skip | `--skip-tests` | `--skip-examples` | Eligible | `files_scanned` | `unscanned` | History Commits | Diff Size | Added Lines | History Time |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| **`gin`** | 136 | 0 | 45 | 1 | 90 | **90** (`100%`) | 0 | 1,854 | 5.41 MB | 68,548 | **0.99–2.90s** |
| **`flask`** | 236 | 0 | 69 | 34 | 133 | **128** (`100%` text) | 5 (`.png` binaries) | 3,814 | 13.12 MB | 119,143 | **2.62–10.67s** |

- **Why `--history` is fast:** It streams *only newly added lines (`+`)* from `git log --no-merges --no-textconv --no-ext-diff -p -U0 --diff-filter=AM` through compiled secret regexes (~`45,000–70,000` added lines/sec). It does **not** run ML, Tree-sitter AST, taint, or OSV on every historical commit — those run on the current working tree (`HEAD`).
- **Proof it catches real historical secrets:** On `gin`, `--history` caught **2 real deleted private-key test files**:
  - `examples/http-pusher/testdata/server.key @ bf85b32c1d11` (`CS-SEC-PRIVKEY`, `still_in_head=False`, `occ=2`)
  - `fixtures/testdata/key.pem @ 1f377cb84797` (`CS-SEC-PRIVKEY`, `still_in_head=False`, `occ=1`)

---

## 3. Large Multi-Collaborator Benchmark (`v6.0` — [`reports/v6_0_large_repo_benchmark.md`](reports/v6_0_large_repo_benchmark.md))

| Repo | Files | Decision | Hits (`BLOCK`) | Cold (`--timeout 0`) | Warm (SQLite Cache) | Speedup | Full History Commits | History Cold | History Incremental | Leaks |
|---|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `pallets/flask` | 128 | `WARN` | 2 (`0`) | 9.45s | **1.36s** | **6.96×** | 3,814 | 10.67s | **0.28s** | 0 |
| `fastapi/fastapi` | **2,401** | `WARN` | 50 (`0`) | 156.51s | **15.24s** | **10.27×** | 8,236 | 33.29s | **0.35s** | 0 |
| `gin-gonic/gin` | 90 | `BLOCK` | 3 (`1`) | 4.21s | **0.21s** | **20.22×** | 1,854 | 2.90s | **0.29s** | 2 |
| `madler/zlib` | 213 | `BLOCK` | 57 (`19`) | 17.69s | **0.59s** | **30.08×** | 1,260 | 6.43s | **0.30s** | 0 |

---

## 4. `v5.4` Before → After Noise-Reduction Verification (`--skip-tests --skip-examples`)

| Repo | Type | Before (`v5.2`) | After (`v5.4`) | Change |
|---|---|---|---:|---|
| `spf13/cobra` | Safe Go | `BLOCK` 4 (`4 BLOCK`) | **`PASS` 0 (`0 BLOCK`)** | **-100%** |
| `sirupsen/logrus` | Safe Go | `BLOCK` 8 (`1 BLOCK`) | **`WARN` 4 (`0 BLOCK`, `4 LOW`)** | **-100% false BLOCKs** |
| `gin-gonic/gin` | Safe Go | `BLOCK` 17 (`1 BLOCK`) | **`BLOCK` 3 (`1 BLOCK`, `2 LOW`)** | **-82.4%** |
| `DaveGamble/cJSON` | Safe C89 | `BLOCK` 25 (`19 BLOCK`) | `BLOCK` 25 (**`15 BLOCK`**) | `-4` bounded `sprintf` BLOCKs |
| `madler/zlib v1.2.11` | Vuln C | `BLOCK` 44 (`24 BLOCK`) | `BLOCK` 44 (`22 BLOCK`) | Still `BLOCK` |
| `axios/axios` | Safe JS | `BLOCK` 14 (`4 BLOCK`) | **`BLOCK` 11 (`4 BLOCK`)** | `-3` dup/withdrawn OSV |
| `OWASP/NodeGoat` | Vuln JS | `BLOCK` 55 (`9 BLOCK`) | `BLOCK` 53 (**`9 BLOCK` kept**) | Still `BLOCK` |
| `pygoat` | Vuln Python | `BLOCK` 45 (`10 BLOCK`) | `BLOCK` 45 (**`10 BLOCK` kept**) | Still `BLOCK` |

---

## 5. 53-Repo Benchmark Matrix (`v5.2`) & 23-Repo Full-History Audit (`v5.5`)

- **30 Multi-Language Repos (5/language × 6 languages):** [`reports/v5_2_full_benchmark_matrix.md`](reports/v5_2_full_benchmark_matrix.md) — **`12 / 12` vulnerable repos `BLOCK` (`100%`)**, `0` false `BLOCK`s on `express` (`50 → 0`), `flask`, `requests`, `spring-petclinic`, `gson`, `mini-redis`, `ripgrep`, `serde-json`, `anyhow`, `leveldb`.
- **All 23 Public `Sia3136` Repos (Full History, No `--depth 1`):** [`reports/v5_5_sia3136_history_audit.md`](reports/v5_5_sia3136_history_audit.md) — **`19 / 19` own repos: `0` real API keys/credentials leaked** (`BidCraft` `21` dummy test passwords, `CodeShieldAI` `4` demo fixtures). Forked `Aarogya-Sampark`: **`1` real `CS-SEC-GOOGLE` pattern (`AIza****2rJ8`, `.env.example`, `still_in_head=True`)**.
- **All 12 CLI Execution Modes:** `PASS` (`init`, `--staged`, `--range`, `--file`, `--history`, `--format json/sarif/pdf`, `history`, `download-models`, `update-db --from-release --dry-run`, `--triage`).

---

## 6. ML Model Evaluations (Shipped vs Rejected)

| Model | Dataset (Test) | `ROC-AUC` | `PR-AUC` | `F1` | `FPR` | OOD Gate (500 Unseen Pairs) | Verdict |
|---|---|---:|---:|---:|---:|---|---|
| CodeBERT (`v2.0`) | PrimeVul (`24,788` C/C++) | — | `0.1163` | `0.0849` | `47.13%` | — | Baseline |
| GraphCodeBERT (`v2.0`) | PrimeVul (`24,788` C/C++) | — | `0.1141` | `0.0931` | `41.74%` | — | Baseline |
| **`Qwen2.5-Coder-1.5B` (`c_cpp`)** | PrimeVul (`24,788`, `t=0.82`) | **`0.8662`** | **`0.1715`** | **`0.2461`** | **`2.32%`** | Real-repo verified | **✅ SHIPPED** (`2.41 GB`) |
| **`Qwen2.5-Coder-1.5B` (`java`)** | MegaVul (`6,088`, `t=0.505`) | **`0.9010`** | **`0.4908`** | **`0.4845`** | **`4.58%`** | Live `WebGoat`/`petclinic` | **✅ SHIPPED** (`2.41 GB`) |
| **`Qwen2.5-Coder-0.5B` (`fp_triage`)** | Real rule hits (`727`, `t=0.425`) | **`0.6684`** | **`0.3202`** (`2.7×`) | `0.2436` | **`-28.0%` FPs** | `87.4%` recall (`76/87`) | **✅ SHIPPED** (`0.91 GB`, opt-in) |
| `Qwen2.5-Coder-1.5B` (`python`) | `PyCode-Vul` (`3,558` in-dist) | `0.9983` | `0.9977` | `0.9844` | `1.33%` | **`ROC-AUC=0.4364` (`42.2%` pair acc)** | **❌ REJECTED** |
| `Qwen2.5-Coder-1.5B` (`js`) | Kaggle + `sijjeel` (`2,437` in-dist) | `0.9583` | `0.9568` | `0.8740` | `13.34%` | **`ROC-AUC=0.5750`, `FPR=94.6%`** | **❌ REJECTED** |

- **ONNX Quantization Check (`v2.5`):** `MatMulNBits` INT8 WO (`2.30 GB`) achieved **`Spearman r = 0.9991`** vs FP32 (`5.89 GB`), whereas naive `QInt8` collapsed to `r = 0.1814`.
- **SQLite `file_scan_cache` (`v5.3`):** `CodeShieldAI` (`267` files) `10.77s → 2.73s` (`3.94×`); `zlib` **`30.08×`**; `gin` **`20.22×`**; `fastapi` **`10.27×`**.

---

## 7. Live Cloud Production Audit ([`reports/v5_2_production_audit.md`](reports/v5_2_production_audit.md))

- **Vercel (`https://code-shield-ai-brown.vercel.app`):** live bundle `/assets/index-CPleYTrE.js` verified `fly.dev: True, hf.space: False`.
- **Fly.io (`https://codeshield-api-siya.fly.dev`, `116 MB` slim non-root):** `/health`, `/metrics`, `/models/benchmarks`, `/scan`, `/scan/compare`, async `cJSON` scan (`2s`, `49` files, `25` hits) all `HTTP 200`; `5/5` SSRF `HTTP 400`; `>512 KB` `HTTP 413`; missing job `HTTP 404`; strict CORS `6/6`.
- **Modal (`codeshield-onnx-inference`, `5.81 GB` volume):** `c_cpp`, `java`, `fp_triage` all `HTTP 200`.
