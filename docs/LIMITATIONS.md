# CodeShieldAI — Verified Limitations & Real-World Testing Report

_Last updated: 2026-12-25 (`v4.1` — 19 real-world repositories + live C/C++ & Java ONNX)_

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
| **`digininja/DVWA`** | Vuln PHP | `BLOCK` | 240 | **`94 → 48` (`-49%`)** | **`3.78s`** | **`0` static DDL `CWE-89` FPs** (`4.5×` faster) |
| **`spring-projects/spring-petclinic`** | **Safe Java Spring Boot** | **`PASS`** (rules) | 123 | **`0`** rules / **`8` warn, `4` strict** (ONNX*) | `7.64s` | Spotless on rules; live Java ONNX: `3.9%` warn / `2.0%` strict across `203` methods (`6/8` warns in `src/test/`) |
| **`OWASP/wrongsecrets`** | Vuln Java + IaC | **`BLOCK`** | 2,308 | `143` (`BLOCK=42, WARN=101`) | `44.09s` | `30` secrets (`CWE-798`), `97` rules, **`15` live `offline-osv`**, `1` `python-taint` |
| **`WebGoat/WebGoat`** | Vuln Java | **`BLOCK`** | 1,432* | `334` (`BLOCK=17, WARN=317`) | `18.75s`* | **`31` live `offline-osv`**, `16` `CWE-22`, `11` `CWE-611`, `6` `CWE-78`; **noise:** `245` `CWE-312` `token`/`Token` hits (239 `.js` + regexes) & **`0` Java `CWE-89` rule hits** |
| **`0c34/govwa`** | **Vuln Go** | `WARN` | 53 | **`1`** (`jquery-3.2.1-min.js` only!) | `2.69s` | **CRITICAL BLIND SPOT:** `0` Go vulns caught (no `_scan_go` rules / taint yet); `-min.js` bypassed `*.min.*` gate |
| **`tokio-rs/mini-redis`** | **Safe Rust** | `PASS` | 34 | **`0`** | `0.85s` | Clean scan, **BUT no Rust rules (`_scan_rust`) or `tree-sitter-rust` yet** |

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

## 3. Newly Discovered Gaps & False Positives (Queued for `v4.2`)

### Concrete Bugs / Noise Found in Wave 4 (`WebGoat`, `govwa`, `mini-redis`, `cJSON`)
1. **No Go rules or Go taint (`0c34/govwa`):** `0` Go vulnerabilities caught across an intentionally vulnerable Go web app. Need `_scan_go` + `tree-sitter-go` + Go taint (`database/sql`, `exec.Command`, `html/template`, `http.Get`).
2. **No Rust rules or `tree-sitter-rust` (`tokio-rs/mini-redis`):** `Cargo.toml` is parsed, but no `_scan_rust` rules (`unsafe`, `transmute`, `from_raw_parts`, `Command::new`, `sqlx::query` format strings, `danger_accept_invalid_certs`, `.unwrap()` in handlers) and `crates.io` isn't in the default `offline_osv.json` snapshot yet.
3. **No Java `CWE-89` SQLi rule (`WebGoat`):** Deterministic rules returned **`0` `CWE-89` hits** on `WebGoat`'s Java lessons (only Java ONNX caught them!). Add Java JDBC/JPA string-concat SQLi rules (`executeQuery`/`createStatement`/`createQuery`).
4. **Over-broad `Hardcoded Secret: token`/`Token` (`WebGoat`):** **`245` of `258` `CWE-312` hits** matched JS variables/regexes containing `token=` (e.g., `replace(/token=.*/, 'token=' + token)` in `JWTLessonUITest.java:325`). Tighten `CWE-312` regex to ignore regex literals, URL query keys, and very short/placeholder tokens.
5. **`.adoc` AsciiDoc docs leaked past code-rule skip list (`WebGoat`):** `3` `CWE-312` FPs inside `.adoc` documentation files. Add `.adoc`, `.tex`, `.txt` docs cleanly.
6. **`src/it/` not in `_TEST_DIRS` (`WebGoat`):** Maven's standard `src/it/java/` integration-test directory bypassed `--skip-tests` (causing both rule hits and ML scoring of attack-payload test harnesses). Add `"it"` (when under `src/it`).
7. **`-min.js` hyphenated minified JS bypassed `*.min.*` (`govwa`):** `public/js/jquery-3.2.1-min.js` triggered `CWE-338` because `gates.py` checks `.min.` instead of also checking `-min.js` / `-min.css`.
8. **Variable-source C89 pre-sized `strcpy`/`sprintf` (`cJSON`):** Still produces `44` `BLOCK` hits because line regex cannot prove `cJSON` pre-calculated buffer sizes.
9. **Test/example files scanned by default:** `--skip-tests --skip-examples` cuts `express` `60 → 0`, `axios` `92 → 11`, and `juice-shop` `393 → 102`; consider making `--skip-tests` default ON (or downgrading test hits to `WARN`).

### Missing Vulnerability Classes (Roadmap)
- **Broken Access Control / IDOR (`CWE-639`, `CWE-862`)** — needs route/middleware auth awareness.
- **Deep cross-file SSRF (`CWE-918`)** — not yet a taint sink in `taint_python.py` / `taint_js.py`.
- **CSRF / CORS misconfigs (`CWE-352`, `CWE-942`)** — framework config rules missing.
- **JS/TS Prototype Pollution (`CWE-1321`)** & **ReDoS (`CWE-1333`)**.
- **Race Conditions / TOCTOU (`CWE-362`, `CWE-367`)**.
- **Deep IaC / Cloud misconfigs** (public S3, wildcard IAM `*:*`, privileged K8s pods).
- **Transitive supply-chain lockfiles** (`package-lock.json`, `poetry.lock`, `Cargo.lock`, `go.sum`).
- **Single-file `--file` mode** (`30ms`) skips intra-file taint (`range`/`all` only).

---

## 4. Resolved Limitations (No Longer Open as of `v4.1`)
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
