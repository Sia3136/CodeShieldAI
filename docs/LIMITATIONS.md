# CodeShieldAI — Verified Limitations & Real-World Testing Report

_Last updated: 2026-12-29 (`v5.3`–`v6.0` — 53-repo matrix + 23-repo full-history audit + 4 iconic large-repo benchmarks)_

This document records **every real limitation, false positive, false negative, dataset flaw, and OOD failure** observed while benchmarking CodeShield across **19 real-world repositories** and multiple offline ML evaluations. Nothing is hidden or cherry-picked.

---

## 1. Real-World Repository Benchmark Results (`v4.1`, 100% Offline)

| Repository | Language / Type | Decision | Files | Findings | Time | Honest Verdict |
|---|---|---|---:|---:|---:|---|
| **`hardik05/Damn_Vulnerable_C_Program`** | Vuln C | `BLOCK` | 54 | `103` (`dvcp.c`: `11` real; `dvcp_patched.c`: `1` real residual `CWE-190`) | `3.69s` | Strong; `0` FPs on `target/`/`.d` |
| **`stephenbradshaw/vulnserver`** | Vuln C (Windows TCP) | `BLOCK` | 5 | `9` (`9/9` real `strcpy`) | `0.25s` | Spotless (`0` FPs) |
| **`lirantal/vulnerable-c-and-cpp`** | Vuln C/C++ | `BLOCK` | 13 | `6` (all real: `CWE-120/190/415/416`) | `0.30s` | Spotless (`0` FPs) |
| **`madler/zlib` `v1.2.11`** | Real older C lib | `BLOCK` | 249 | **`649 → 96` (`-85.2%`)** (`CWE-22: 555 → 2`) | **`3.09s`** | Clean after skipping VS XML (`.vcxproj`/`.vcproj`/`.filters`); keeps `59` `CWE-120`, `20` `CWE-190`, `7` `CWE-415`, `6` `CWE-416`, `1` `CWE-134`, `1` `CWE-787` |
| **`antirez/sds`** | **Safe C library** | **`PASS`** | 9 | **`0`** | `0.46s` | Spotless (`0` FPs) |
| **`DaveGamble/cJSON`** | **Safe C89 library** | `BLOCK` | 228 | `70` (`BLOCK=44, WARN=26`) | `9.92s` | `26` literal-source `strcpy` downgraded `CRITICAL → MEDIUM`; **`44` variable-source `strcpy`/`sprintf` still `BLOCK`** (regex can't prove C89 pre-sized buffer math) |
| **`adeyosemanputra/pygoat`** | Vuln Python | `BLOCK` | 451 | `18` (`-62%` noise vs v2.6) | `5.50s` | All critical + 4 `python-taint` flows preserved |
| **`we45/Vulnerable-Flask-App`** | Vuln Python | **`BLOCK`** | 18 | **`19`** (`BLOCK=4, WARN=15`) | **`0.72s`** | Spotless: JWT `CWE-347`, `eval` `CWE-94`×2, **`python-taint` SQLi `CWE-89`**, `CWE-312`, SSRF `CWE-918`, **`13` live `offline-osv`** |
| **`pallets/flask`** | **Safe Python framework** | **`WARN`** | 231 | **`1` `LOW`** (`src/flask/cli.py:1021`) | `10.87s` | **99.6% clean** (`0` false `BLOCK`s; downgraded `HIGH → LOW`) |
| **`fastapi/fastapi`** | **Safe Python (`--skip-tests --skip-examples`)** | **`WARN`** | 2,035 | **`4`** (`BLOCK=0, WARN=4`) | `60.26s` | **99.8% clean** (`557` unscanned cleanly under `60s` timeout cap) |
| **`OWASP/NodeGoat`** | Vuln JS/Express | `BLOCK` | 86 | `8` (`-81%` noise vs v2.6) | `6.02s` | Spotless (all real/redacted) |
| **`cr0hn/vulnerable-node`** | Vuln JS/Express | `BLOCK` | 118 | **`24 → 23`** (`BLOCK=4, WARN=19`) | `6.74s` | `DOMParser` `text/html` FP fixed; AWS keys, `eval`, SQLi, & 3 `js-taint` flows kept |
| **`OWASP/juice-shop`** | Vuln JS/TS | **`BLOCK`** | 948 / 795* | **`393 → 102`** (`-74%` w/ `--skip-tests`) | `27.43s` | Caught **`2` real `Zip-Slip` archives**, `11` live `offline-osv`, `72` secrets (`5` prod), `1` `js-taint` |
| **`expressjs/express`** | **Safe Node/JS** | **`PASS`*** | 216 / 22* | **`60 → 50`** all / **`0`*** | `0.66s`* | Clean (`0` FPs) w/ `--skip-tests --skip-examples`; literal `eval` & static `.ejs` fixed |
| **`axios/axios`** | **Safe JS HTTP client** | `BLOCK` | 521 / 292* | **`92 → 11`** (`-88%` w/ skip flags) | `5.90s`* | Prod hits: `4` `CWE-798`, `4` `CWE-22`, `3` live `offline-osv` |
| **`digininja/DVWA`** | Vuln PHP | `BLOCK` | 240 | **`94 → 47` (`-50%`)** | `12.20s` | **`0` static DDL `CWE-89` FPs**; `CWE-312` noise reduced (`4 → 3`) |
| **`spring-projects/spring-petclinic`** | **Safe Java Spring Boot** | **`WARN`** (OSV) | 123 | **`0`** rules / **`13` live `offline-osv`** | `4.18s` | Spotless on code rules (`0` FPs); live Java ONNX: `3.9%` warn / `2.0%` strict across `203` methods (`6/8` warns in `src/test/`) |
| **`OWASP/wrongsecrets`** | Vuln Java + IaC | **`BLOCK`** | 2,308 | `143` (`BLOCK=42, WARN=101`) | `44.09s` | `30` secrets (`CWE-798`), `97` rules, **`15` live `offline-osv`**, `1` `python-taint` |
| **`WebGoat/WebGoat`** | Vuln Java | **`BLOCK`** | 1,301* | **`334 → 58` (`-82.6%`)** (`BLOCK=13, WARN=45`) | `32.35s`* | **`CWE-312: 258 → 4` (`-98.4%`)**, `31` live `offline-osv`, `8` `CWE-22`, `6` `CWE-798`, `4` `CWE-78`, **`Java CWE-89: 0 → 2`** |
| **`0c34/govwa`** | **Vuln Go** | **`BLOCK`** | 52 | **`1 → 13` real hits** (`BLOCK=2, WARN=11`) | `4.37s` | `2` `CWE-89` (`0` FP on `Prepare`), **`6` `CWE-79` (`8 → 6`)**, `3` `CWE-327`, **`2` live `Go` `offline-osv`**, `0` `-min.js` FPs |
| **`tokio-rs/mini-redis`** | **Safe Rust** | **`WARN`** (OSV) | 34 | **`0`** rules / **`6` live `crates.io` OSV** | `1.04s` | Clean on Rust code rules (`0` FPs) + catches real Cargo CVEs |

_(`*` = `--skip-tests` / `--skip-examples` used. `logicalhacking/DVJA` returned HTTP 404.)_

---

## 2. ML Model Evaluations, Live ONNX Tests & Honest OOD Rejections

### Production ML Scope (Both Verified Live Offline on CPU)
1. **`c_cpp` (`PrimeVul v0.1`, `2.21%` vuln — `models/qwen_v2_5_onnx/`, `2,412.3 MB`):**
   - Test metrics: `PR-AUC = 0.1715`, `ROC-AUC = 0.8662`, `F1 = 0.2461`, `FPR = 2.32%`.
   - `--smart-ml` funnel savings: `cJSON` **`91.6%` skipped** (`89/1,061`), `zlib v1.2.11` **`64.8%` skipped** (`184/522`).
2. **`java` (`MegaVul`, `5.70%` vuln — `models/qwen_v3_2_java_onnx/`, `2,412.3 MB`):**
   - Test metrics: `PR-AUC = 0.4908`, `ROC-AUC = 0.9010`, `Best-F1 = 0.4845`, `FPR<=2%` `F1 = 0.4646` (`P=0.5587`, `FPR=1.90%`), `FPR<=1%` `P = 0.6928`.
   - Calibration: `T = 1.1616`, `warn = 0.505`, `strict = 0.75`. Export agreement: `max_abs_diff = 0.0745` vs PyTorch.
   - Load time: `24–65s` CPU; per-method latency: **`0.54s–5.18s`** (up to `12.5s` on very long methods).
   - **Live real-repo results (`--smart-ml` + `tree-sitter-java` method parsing):**
     - Sanity pair: `safe_java` (`getPetName`) **`0.0597` (`PASS`, `1.23s`)** vs `vuln_java` (`findUser` SQLi) **`0.8558` (`WARN`, `1.99s`)**.
     - `spring-petclinic` (safe Java, all `11/203` candidates = **`94.6%` skipped**): **`8/203` warned (`3.9%` FPR)**, **`4/203` strict (`2.0%` FPR)** — **6 of 8 warnings were in `src/test/`** (`MysqlTestApplication`, `PetClinicConcurrencyTests`, `OwnerControllerTests`, `VetControllerTests`); only `2/5` `src/main/` candidates warned (`registerHints: 0.8608`, `processFindForm: 0.7251`).
     - `WebGoat` `src/it/` test harnesses (`12` sampled): `11/12` warned, `10/12` strict (`0.7680`–`0.9926`).
     - `WebGoat` `src/main/` lesson controllers (`10` sampled, `jwt` lessons): **`10/10` warned (`100%`)**, **`9/10` strict (`90%`, `0.7442`–`0.9866`)** — **honest caveat:** `JWTQuiz.answer` (`0.9253`) and `JWTDecodeEndpoint.decode` (`0.8784`) also scored very high, indicating **auth/JWT/controller vocabulary sensitivity** can amplify scores on benign auth/quiz endpoints.
   - `--smart-ml` funnel savings: `spring-petclinic` **`94.6%` skipped** (`11/203`), `OWASP/wrongsecrets` **`85.0%` skipped** (`148/984`).

### Rejected Models (Do NOT Ship)
1. **Python (`S-AIR-L/PyCode-Vul`, MIT):** In-dist `PR-AUC=0.9977` was **repo memorization** (12–13 overlapping repos). **OOD Zenodo (`500` pairs):** `ROC-AUC = 0.4364`, **pair acc `42.20%`**, `FPR = 25.80%`.
2. **JavaScript (`Kaggle 10-CWE + sijjeel`):** Balanced ~46% + minified fragments. **OOD Zenodo (`500` pairs):** `ROC-AUC = 0.5750`, pair acc `54.20%`, **`FPR = 94.60%`**.
3. **Earlier rejected runs:** `v2.4.1` paired-only (`PR-AUC 0.0413`), `v2.4.3` `1:1` (`FPR 21.07%`), naive `QInt8` (`Spearman r=0.1814`), `QUInt8` Java (`max_abs_diff=2.2875`).

### Behavioral Limitations of Active ML Models
- **Length/complexity bias:** C/C++ Qwen scores `vulnserver.c:ConnectionHandler` `0.8543` vs 3-line `Function1()` `strcpy` `0.0110`; Java Qwen flags longer test/registration methods (`registerHints` `0.8608`, `PetClinicConcurrencyTests` `0.9182`).
- **Domain/keyword sensitivity (Java):** `JWTQuiz.answer` (`0.9253`) and test suites carrying auth/SQL payloads trigger high warnings.
- **Spoiler-comment sensitivity (C/C++):** Stripping comments dropped demo scores by `-0.0978` to `-0.1622`.
- **Prior-shift ECE drift:** Temperature scaling slightly raised ECE (`v2.3`: `0.1144 → 0.1235`; `v2.4.2`: `0.0659 → 0.0815`).
- **CPU latency when uncached:** Always prefer `--staged`/`--range`/`--smart-ml` + SQLite cache (`0.036 ms/fn` hit).
- **No auto-generated code patches:** ML warns at function/method level; fix suggestions come from CWE templates.

---

## 3. Remaining Gaps & False Positives (Post-`v4.2.1`)

### Still Open After `v4.2.1`
1. **Rust & Go AST parsing:** `_scan_rust` / `_scan_go` rules + live `crates.io` / `Go` OSV dumps (`9.58 MB`) are active, but `tree-sitter-rust` / `tree-sitter-go` function parsing is still queued.
2. **Go cross-file taint:** `_scan_go` handles intra-file tracked SQL vars, `template.HTML`, `exec.Command`, TLS, MD5/SHA-1, and path traversal, but does not trace taint across Go packages/files yet.
3. **Java `CWE-89` multi-file / ORM patterns:** Caught `2` real hits in `WebGoat`, but Hibernate/Spring `@Query` + helper-built SQL flows need deeper taint.
4. **Variable-source C89 pre-sized `strcpy`/`sprintf` (`cJSON`):** Still produces `44` `BLOCK` hits because line regex cannot prove `cJSON` pre-calculated buffer sizes.
5. **Test/example files scanned by default:** `--skip-tests --skip-examples` cuts `express` `60 → 0`, `axios` `92 → 11`, and `juice-shop` `393 → 102`; consider making `--skip-tests` default ON (or downgrading test hits to `WARN`).
6. **Past-push *vulnerability* (non-secret) auditing:** `codeshield scan --history` catches **leaked secrets** from earlier commits (even deleted ones), whereas older code vulnerabilities are found by `codeshield scan --all`.
7. **No multi-team developer alert-acceptance metric yet:** Because CodeShieldAI is local-first with zero telemetry, we do not yet measure aggregate "% of alerts developers agree with" across external engineering teams. Current signal quality relies on manual audits across 53+ real OSS repos plus per-team local SQLite suppression tracking (`codeshield suppress <fp> --reason "..."`).
8. **No per-repo business-logic tuning / calibration config yet:** Thresholds (`config/thresholds.json`) are globally calibrated on `PrimeVul` / `MegaVul` (`warn` vs `--strict`), not automatically tuned to each organization's specific business logic or risk tolerance beyond inline/SQLite suppressions.

### Missing Vulnerability Classes (Roadmap)
- **FP-triage reranker scope (`v4.4`–`v4.5`):** `models/fp_triage_v4_4_onnx/` (`907 MB` `MatMulNBits` INT8) is calibrated at **`t = 0.425`** (`valid` `recall=91.8% / FP red=34.3%`; unseen `test` `recall=87.4% / FP red=28.0%`, `PR-AUC=0.3202`). Kept opt-in (`--triage`), **restricted to in-domain `c_cpp`/`java` by default** (`--triage-all-langs` opt-in), and runs *after* suppression filtering so suppressed hits never waste CPU. `cJSON` pre-sized `sprintf/strcpy` still score high until trained with safe-pattern C negatives.
- **Frontend build-time `tar` advisory:** `frontend/` `npm audit` is down to **`1` high dev-only advisory** (`@tailwindcss/vite@4.1.12 → @tailwindcss/oxide@4.1.12 → tar@7.5.24`; not shipped in the browser bundle). Safe non-breaking `npm audit fix` does not bump `@tailwindcss/oxide`'s nested `tar` yet.
- **IDOR / Broken Access Control (`CWE-639`, `CWE-862`):** Route-level `CWE-862` hints shipped in `v4.4`, but full multi-file ownership/authz dataflow is not yet modeled.
- **CSRF (`CWE-352`)** & **Race Conditions / TOCTOU (`CWE-362`, `CWE-367`)**.
- **Deep Kubernetes/S3 IaC** (public S3 policies, privileged K8s pods) beyond current Compose/IAM/Dockerfile rules.
- **Go colocated `*_test.go` files (`v5.2` 30-repo sweep):** `--skip-tests` skips `test/`/`tests/`/`__tests__/` directories, not Go's colocated `*_test.go` files (`gin`, `logrus`, `cobra`).
- **Offline OSV open-ended ranges:** Some advisories in `data/offline_osv.json` (e.g., 5 `npm/axios` GHSAs matching `1.23.0`) carry `introduced` ranges with no `fixed` version, so conservative matching flags them even when `npm audit` reports `0`.

---

## 4. Resolved Limitations (No Longer Open as of `v6.0`)
- ~~Silent `>5 MB` file drop & `120s` local CLI timeout~~ → Smart 2-step peek (`binary`/`minified` → `unscanned`, real large text → `1 MB` overlapping chunk stream with `4 KB` overlap & exact lines), local default `--timeout 0` (unlimited), SQLite `file_scan_cache` (**`6.96×–30.08×`** warm speedup), `--workers`, `--no-cache`, `--progress` (`v5.3`).
- ~~Go colocated `*_test.go`, OSV duplicate/open-ended noise, C89 bounded numeric `sprintf`, and unclear `pickle` guidance~~ → `--skip-tests` now skips `*_test.go`/`test_*.py`/`*_test.py`/`*_test.rs`/`benches/` (`cobra: BLOCK 4 → PASS 0`, `logrus: BLOCK 8 → WARN 4 / 0 BLOCK`, `gin: 17 → 3`); `offline-osv` skips `295` duplicate/withdrawn & downgrades `239` open-ended `introduced`-only entries to `LOW`; bounded numeric `sprintf` downgraded `CRITICAL → MEDIUM` (`cJSON: 19 → 15 BLOCK`); `CWE-502` distinguishes untrusted input vs trusted `safetensors`/`ONNX` checkpoints (`v5.4`).
- ~~Buffered `-n100` `git log` history scan, missing incremental checkpoint & `.docx` `textconv` crash~~ → Streaming `git log --all --no-merges --no-textconv --no-ext-diff -p -U0 --diff-filter=AM`, SQLite `history_scan_state` (`last_commit..HEAD`, `0.28–0.35s` incremental on `flask`/`fastapi`/`gin`/`zlib`), `(rule_id, sha256)` dedup, `still_in_head`, shallow-clone warning, and `--all --with-history` (`v5.5`, `reports/v5_5_sia3136_history_audit.md`).
- ~~Sleeping Hugging Face Space, GitPython 3.2 `-c` clone error, overly broad CORS regex & hardcoded `hf.space` callback HTMLs~~ → Replaced HF Space with live **Fly.io** (`codeshield-api-siya.fly.dev`, `116 MB`) + **Modal** (all 3 ONNX models live), switched clone hardening to `GIT_CONFIG_COUNT=4`, tightened CORS to `^https://code-shield-ai[a-z0-9-]*\.vercel\.app$`, and rebuilt `frontend/dist/` with zero `hf.space` refs (`reports/v5_2_production_audit.md`).
- ~~Unvalidated `/scan/repository` Git URLs, token log leak & missing API caps~~ → Hardened `backend/repo_scanner.py` (HTTPS host allowlist, DNS/IP SSRF guard blocking `169.254.169.254`/loopback/private IPs, disabled Git hooks/LFS/submodules, `50 MB` clone cap, token redaction) + sliding-window rate limits, `512 KB` snippet cap, `/health` & `/metrics` in `backend/app.py`.
- ~~No Docker image, reusable `action.yml`, SHA256 verification, or automated OSV refresh~~ → Added multi-stage non-root `Dockerfile`, `docker-compose.yml` + `Caddyfile`, `action.yml`, `SHA256SUMS` verification in `cli.py`, weekly `update-offline-osv.yml` cron, and `publish-pypi.yml` (OIDC).
- ~~Manifest + lockfile duplicate `offline-osv` hits (`go.mod` + `go.sum`)~~ → Deduplicated by `(rule_id, title)` in `codeshield/scanner.py` (`test_offline_osv_dedup()`).
- ~~Out-of-domain `--triage` scoring & wasted CPU on suppressed hits~~ → Restricted `--triage` to `c_cpp`/`java` by default (`--triage-all-langs` opt-in) and moved `rerank_findings` after suppression filtering.
- ~~Transitive lockfiles, deep IaC, and single-file `--file` taint~~ → Added `package-lock.json` (v1/v2/v3), `poetry.lock`, `Cargo.lock`, `go.sum`, deep Compose/IAM/Dockerfile IaC rules, and intra-file taint in `--file` mode (`v4.5`).
- ~~Missing `CWE-918` SSRF taint, `CWE-942` CORS, `CWE-1321`, `CWE-1333`, Spring `@Query`/`JdbcTemplate` SQLi, and `CWE-862` hints~~ → Added across `v4.3`–`v4.4`.
- ~~Slow `AutoTokenizer` boot in `triage.py` (`75s+`)~~ → Switched to standalone `tokenizers` + `intra_op_num_threads=8` (`6.3s` load, `3.6×` faster CPU).
- ~~Missing Rust & Go AST function parsing~~ → Added `tree-sitter-go` (`80` fns in `govwa`) & `tree-sitter-rust` (`149` fns in `mini-redis`).
- ~~No cross-file Go taint~~ → Added `codeshield/taint_go.py` (`CWE-89/78/79/918/22`); live `govwa` test caught and fixed `stmt.QueryRow` prepared-statement FPs.
- ~~Shallow SSRF & missing CORS/ReDoS/Object.assign rules~~ → Added deep `CWE-918` sinks to `taint_python.py` & `taint_js.py`, plus `CWE-942` (CORS), `CWE-1321` (`Object.assign`), and `CWE-1333` (ReDoS).
- ~~No Git-history secret leak check~~ → Added `codeshield scan --history [--max-commits N]` (redacted, catches deleted leaks from earlier commits).
- ~~`WebGoat` JS `token` / Ace Editor `CWE-312` noise (`258` hits)~~ → Down to **`4` real hits (`-98.4%`)**; total `WebGoat` hits **`334 → 58` (`-82.6%`)**.
- ~~Go `template.HTML` escaped-quote literal FPs (`user.go:70,76`)~~ → Fixed (`CWE-79: 8 → 6`).
- ~~Missing `Go` & `crates.io` in live `offline_osv.json`~~ → Refreshed `data/offline_osv.json` (**`9.58 MB`** across `PyPI`, `npm`, `Maven`, `Go`, `crates.io`); live hits verified on `govwa` (`2`) and `mini-redis` (`6`).
- ~~Go blind spot (`govwa`)~~ → Fixed: `_scan_go` caught **`13` real hits** (`2` `CWE-89`, `6` `CWE-79`, `3` `CWE-327`, `2` live Go OSV) with `0` FP on `Prepare`.
- ~~Missing Rust rules (`mini-redis`)~~ → Added `_scan_rust` (`unsafe` high-risk ops, shell `Command::new`, `sqlx::query format!`, TLS bypass, MD5/SHA-1); `mini-redis` stays `0` FPs (`PASS`).
- ~~Zero Java `CWE-89` rule hits (`WebGoat`)~~ → Upgraded `_scan_java` with inline + tracked SQL var detection (`0 → 2` hits; `PreparedStatement` ignored).
- ~~`.adoc`, Maven `src/it/`, and `-min.js`/`-min.css` gate gaps~~ → All fixed & tested in `test_v4_2_lang_rules.py`.
- ~~Default `update-db` missing `Go` & `crates.io`~~ → Added both to default `--ecosystems` in `codeshield/cli.py`.
- ~~Offline OSV schema mismatch~~ → Fixed & live `data/offline_osv.json` (`6.79 MB`) verified across `PyPI`, `npm`, `Maven`.
- ~~Limited manifest parsing & no version ranges~~ → Expanded to `pyproject.toml`, `pom.xml`, `build.gradle(.kts)`, `go.mod`, `Cargo.toml`, `Gemfile`, `composer.json` + OSV `ranges`/`versions` matching + mtime cache.
- ~~Java ONNX missing locally & whole-file parsing~~ → `models/qwen_v3_2_java_onnx/` (`2,412.3 MB`) live & verified; `tree-sitter-java` method/constructor parsing active.
- ~~Hardcoded `v2.4` metadata in `merge_and_export_onnx.py`~~ → Fixed (`--language` / `--thresholds-json`) + fixed `--skip-fp32-after-quant` deletion bug (`fecb24b`).
- ~~ZIP-only archive gate~~ → Added `inspect_tar_safe()` for `.tar`/`.tgz`/`.gz`.
- ~~No inline ignore comments~~ → Added `# codeshield: ignore` / `// codeshield: ignore`.
- ~~Standalone wheel `sys.path` coupling~~ → Bundled under `codeshield/_bundled/` (drift-guarded in CI) + verified `.whl` outside repo + `download-models`/`update-db`.
- ~~VS build XML `CWE-22` flood (`zlib`: `555 → 2`)~~, ~~`express` literal `eval`/`.ejs`~~, ~~`vulnerable-node` `DOMParser`~~, ~~`DVWA` static PHP DDL (`94 → 48`)~~, ~~`cJSON` literal `strcpy`~~, ~~`flask` env-var open (`HIGH → LOW`)~~ → All fixed & regression-tested in CI.
- ~~Untested `WebGoat`, `wrongsecrets`, `juice-shop`, `zlib`, `fastapi`, `axios`~~ → All tested & logged above.

---

## 5. Remaining Operational Notes
- **Clean scan ≠ safe code:** Heuristic rules, taint, and ML cannot prove absence of bugs.
- **Local Git hooks are bypassable** (`--no-verify`) — keep CI PR gate (`codeshield-pr.yml`) enabled.
- **Offline advisory freshness:** Refresh `data/offline_osv.json` periodically via `codeshield update-db` (no live lookup when air-gapped).
- **File size & timeout caps:** `5 MB` max file size, `120s` default timeout (reported under `unscanned`).
- **Optional external tools:** `gitleaks`, `ClamAV`, and `YARA` are opt-in and only run if installed on `PATH`.
- **Hosted backend:** Free-tier HF Spaces sleeps when idle; CI runs offline rule/taint/wheel tests only (no 2.4 GB ONNX weights in GitHub Actions).
- **Dataset licensing:** Verify upstream redistribution terms for `MegaVul` (GPL-3.0 / Kaggle mirror) and Zenodo before commercial bundling; `PrimeVul` & `PyCode-Vul` are MIT.
