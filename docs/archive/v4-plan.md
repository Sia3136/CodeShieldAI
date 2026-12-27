# CodeShield v4.1 — Bug Fixes, Precision Tuning & Packaging Plan

Targeted directly at the real issues verified in [LIMITATIONS.md](LIMITATIONS.md) across **12 real-world repositories** and our **`v3.2` OOD audits**.

---

## 4.1.1 — Fix Real Bugs & Schema Mismatches *(Code DONE; live OSV snapshot pending)*
1. **Unify Offline OSV schema** (`codeshield/deps.py` ↔ `scripts/update_offline_osv.py`):
   - ✅ Made `deps.py` read `{"ecosystems": {"pypi": {"pkg": [...]}}}` with backwards compatibility for `{"PyPI:pkg": [...]}`.
   - ✅ Generated real `data/offline_osv.json` snapshot (`6.79 MB`: `2,510` PyPI / `2,504` npm / `2,501` Maven links) and verified live hits & fixed-version filtering end-to-end (`open-webui` / `GHSA-226f-f24g-524w`).
2. **Fix `merge_and_export_onnx.py` calibration metadata:**
   - ✅ Added `--thresholds-json` + `--language` flags so `export_meta.json` writes the **actual language's** locked `T` and thresholds instead of hardcoded `v2.4` C/C++ defaults (writes both `calibration` and `calibration_v2_4` keys).
3. **Add TAR/GZ/TGZ archive inspection:**
   - ✅ Added `inspect_tar_safe()` in `codeshield/gates.py` (stdlib `tarfile`, no extraction) blocking path traversal (`..`, absolute, drive letters), symlinks/hardlinks, and entry/size limits on `.tar`/`.tgz`/`.gz` archives.
4. **Add inline suppression comments:**
   - ✅ Added `# codeshield: ignore` / `// codeshield: ignore` (same or preceding line) in `codeshield/scanner.py` alongside SQLite fingerprint suppressions.

## 4.1.2 — Kill Verified Real-Repo False Positives *(DONE — verified in [reports/v4_1_real_repo_eval.md](../reports/v4_1_real_repo_eval.md))*
1. ✅ **String-literal `eval()` & `test/` awareness (`express`):** strips quoted string literals before matching `\beval\s*\(` and adds `--skip-tests` / `--skip-examples` (`express`: `60 → 50` all; `0 PASS` when skipping tests+examples).
2. ✅ **Static `.ejs` template includes (`express`):** excludes static `.ejs` `include('../...')` from `CWE-22`.
3. ✅ **HTML `DOMParser` (`vulnerable-node`):** skips `DOMParser().parseFromString(..., "text/html")` in `CWE-611` (`vulnerable-node`: `24 → 23`).
4. ✅ **PHP static DDL queries (`DVWA`):** fixed `mysqli_query` operator-precedence bug so static DDL queries don't trigger `CWE-89` *(re-benchmark on live `DVWA` pending re-clone)*.
5. ✅ **C89 string-literal `strcpy` (`cJSON`):** variable-source `strcpy`/`wcscpy` stays `CRITICAL`/`BLOCK`; literal-source downgraded to `MEDIUM`/`WARN` (`26` hits downgraded in `cJSON`).
6. ✅ **CLI `os.environ.get` → `open()` (`flask`):** downgraded env-var opens to `LOW` (`flask`: `src/flask/cli.py:1021` `HIGH → LOW`).

## 4.1.3 — Java Method Parsing & Dependency Expansion *(Code & live OSV DONE; local Java ONNX pending Kaggle download)*
1. ✅ **Downloaded & verified `models/qwen_v3_2_java_onnx/`** locally (`2,412.3 MB` `MatMulNBits` INT8) on `spring-petclinic` (`3.9%` warn / `2.0%` strict) and `WebGoat` `src/main/` `jwt` controllers (`10/10` warn / `9/10` strict).
2. ✅ **Add `tree-sitter-java` support** to `ml/parser_treesitter.py` and method-level Java scoring in `codeshield/scanner.py` (exact line numbers).
3. ✅ **Expand `codeshield/deps.py`:** parses `pyproject.toml`, `pom.xml`, `build.gradle(.kts)`, `go.mod`, `Cargo.toml`, `Gemfile`, and `composer.json` + OSV `affected[].ranges`/`versions` matching + mtime JSON cache.

## 4.1.4 — Automation, 2-Stage Smart ML, Web App Parity & Packaging *(Automation + VS Code DONE; Web & Wheel pending)*
1. **Non-blocking developer automation (winning stack) — ✅ DONE:**
   - **`pre-commit` (default, `<1s`):** secrets + critical rules only on staged blobs (never slow ML).
   - **VS Code on-save (`vscode-extension/` + `codeshield scan --file <path>`):** fast inline squigglies + fix hover while coding in the editor (`30ms` on `extras.js`; single-file mode runs rules + secrets + inline ignores, not cross-file taint).
   - **2-stage whole-repo scan (`--all --smart-ml`):** Stage 1 sweeps 100% of the repo with rules + secrets + taint + deps; Stage 2 runs SQLite-cached Qwen INT8 **only** on error-prone candidate functions containing sink/input/memory keywords.
   - **`pre-push` ML opt-in (`codeshield init --with-push-ml`):** developers never wait on pushes by default.
   - **GitHub CI/CD PR & post-push (`codeshield-pr.yml`):** primary unbypassable enforcement gate (rules + cross-file taint + optional ML on PR diff + SARIF).
2. **Web app model integration & comparison (`backend/` + `frontend/`) — ✅ DONE:**
   - ✅ Wired `codeshield.scanner.run_scan` into `backend/app.py` (`/scan`, `/scan/compare`, `/models/benchmarks`, `/scan/repository`); **zero-stub runtime check PASS**.
   - ✅ Frontend `ModelSelector` + comparison table + `ModelComparisonChart`; **`vite build` PASS (`47.72s`, 0 errors)**.
3. **Standalone packaging — ✅ DONE:**
   - ✅ Bundled deterministic helpers + `thresholds.json` under `codeshield/_bundled/` (drift-guarded in CI); built `codeshield-4.5.0-py3-none-any.whl` and verified `run_scan()` outside the repo.
   - ✅ Added `codeshield download-models` & `codeshield update-db` CLI commands.

## 4.1.5 — Future ML Track *(Separate GPU Session, Optional)*
- Build **diverse, zero-repo-overlap, imbalanced (`1:5`+)** Python & JavaScript datasets (**500+ repos each**, filtered free of minified JS) before retrying Python/JS ML fine-tuning.
- Test **short-function augmentation + comment-stripping** for C/C++ to reduce PrimeVul's length bias (`Function1()` `0.0110` vs `ConnectionHandler` `0.8543`).
- Always gate every new model with **OOD Zenodo/CVE pair checks (`ROC-AUC >= 0.75`)** before exporting ONNX.
- Optional: benchmark **INT4 `MatMulNBits`** (`<3s/fn` CPU target, keep only if `Spearman r >= 0.95`).

## 4.1.6 — Expanded Real-World Testing Matrix *(DONE — 15 real repos)*
- ✅ **Vulnerable repos tested:** `digininja/DVWA` (`94→48`, `0` DDL FPs, `3.78s`), `OWASP/wrongsecrets` (`143` hits, `30` secrets, `15` live `offline-osv`), `OWASP/juice-shop` (`393→102` w/ `--skip-tests`, **`2` real `Zip-Slip` test zips**), `madler/zlib v1.2.11` (`649→96`, `CWE-22: 555→2`, `3.09s`).
- ✅ **Safe/benign repos tested:** `fastapi/fastapi` (`4` warnings, `0` false `BLOCK`s), `axios/axios` (`92→11` w/ skip flags), `spring-projects/spring-petclinic` (`0` rule/secret FPs; Java ONNX `3.9%` warn / `2.0%` strict).
- ✅ **2-stage `--smart-ml` skip rates:** `cJSON` `91.6%`, `zlib` `64.8%`, `spring-petclinic` `94.6%`, `OWASP/wrongsecrets` `85.0%`.
- ✅ **End-to-end tool tests:** live `data/offline_osv.json` lookup, `.tar.gz`/`.zip` Zip-Slip gate, inline `# codeshield: ignore`, Java/Go/Rust AST parsing, manifest/lockfile parsers, standalone wheel outside repo, and all **9 CI test suites**.

---

## Done When (`v4.1`–`v4.5`)
- `express`, `cJSON`, `DVWA`, `vulnerable-node`, `flask`, `spring-petclinic`, `wrongsecrets`, `fastapi`, `axios`, `NodeGoat`, `pygoat`, `govwa`, `mini-redis`, `WebGoat`, `juice-shop`, and `zlib` benchmarked and logged.
- Offline OSV schema unified (✅ done) and verified across 5 ecosystems (`9.58 MB`).
- `tree-sitter-java`/`go`/`rust` parsing verified (✅ done); local `models/qwen_v3_2_java_onnx/` & `models/fp_triage_v4_4_onnx/` verified offline.
- All **9** regression/offline test suites pass in CI.
