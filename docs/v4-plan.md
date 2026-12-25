# CodeShield v4.1 — Bug Fixes, Precision Tuning & Packaging Plan

Targeted directly at the real issues verified in [LIMITATIONS.md](LIMITATIONS.md) across **12 real-world repositories** and our **`v3.2` OOD audits**.

---

## 4.1.1 — Fix Real Bugs & Schema Mismatches *(Code DONE; live OSV snapshot pending)*
1. **Unify Offline OSV schema** (`codeshield/deps.py` ↔ `scripts/update_offline_osv.py`):
   - ✅ Made `deps.py` read `{"ecosystems": {"pypi": {"pkg": [...]}}}` with backwards compatibility for `{"PyPI:pkg": [...]}`.
   - ⏳ Generate a first real `data/offline_osv.json` snapshot (PyPI, npm, Maven) and verify an offline hit end-to-end.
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

## 4.1.3 — Java Method Parsing & Dependency Expansion *(~2–3 hrs)*
1. **Download exported `models/qwen_v3_2_java_onnx/`** locally and verify end-to-end Java `--use-model` scoring on a real Java repo (`spring-petclinic` + a vulnerable Java app like `OWASP/WebGoat` or `OWASP/wrongsecrets`).
2. **Add `tree-sitter-java` support** to `ml/parser_treesitter.py` so Java ONNX scores individual **methods** with exact line numbers instead of whole `.java` files.
3. **Expand `codeshield/deps.py`:** parse `pom.xml`, `build.gradle`, `go.mod`, `Cargo.toml`, `pyproject.toml`, `Gemfile`, and `composer.json` + add basic version-range matching against OSV `affected[].ranges`.

## 4.1.4 — Automation, 2-Stage Smart ML, Web App Parity & Packaging *(Automation + VS Code DONE; Web & Wheel pending)*
1. **Non-blocking developer automation (winning stack) — ✅ DONE:**
   - **`pre-commit` (default, `<1s`):** secrets + critical rules only on staged blobs (never slow ML).
   - **VS Code on-save (`vscode-extension/` + `codeshield scan --file <path>`):** fast inline squigglies + fix hover while coding in the editor (`30ms` on `extras.js`; single-file mode runs rules + secrets + inline ignores, not cross-file taint).
   - **2-stage whole-repo scan (`--all --smart-ml`):** Stage 1 sweeps 100% of the repo with rules + secrets + taint + deps; Stage 2 runs SQLite-cached Qwen INT8 **only** on error-prone candidate functions containing sink/input/memory keywords.
   - **`pre-push` ML opt-in (`codeshield init --with-push-ml`):** developers never wait on pushes by default.
   - **GitHub CI/CD PR & post-push (`codeshield-pr.yml`):** primary unbypassable enforcement gate (rules + cross-file taint + optional ML on PR diff + SARIF).
2. **Web app model integration & comparison (`backend/` + `frontend/`) — ⏳ Pending:**
   - Wire `codeshield.scanner.run_scan` (rules + redacted secrets + Python/JS taint + deps) into `backend/app.py` using the **same unified JSON output format** as existing CodeBERT/GraphCodeBERT endpoints.
   - Add **Qwen2.5-Coder-1.5B INT8 (`c_cpp` & `java`)** alongside CodeBERT/GraphCodeBERT for single-file/snippet comparison in the web UI (showing exact score, calibrated decision, latency, and PrimeVul/MegaVul FPR comparison), while keeping full-repo URL scans fast (rules + taint + secrets by default, ML opt-in).
3. **Standalone packaging — ⏳ Pending:**
   - Remove `sys.path` coupling by bundling deterministic rules & windowing helpers inside `codeshield/` so `pip install codeshield` works from **any** directory without cloning the full repo.
   - Add `codeshield download-models` & `codeshield update-db` commands for one-step initial offline setup.

## 4.1.5 — Future ML Track *(Separate GPU Session, Optional)*
- Build **diverse, zero-repo-overlap, imbalanced (`1:5`+)** Python & JavaScript datasets (**500+ repos each**, filtered free of minified JS) before retrying Python/JS ML fine-tuning.
- Test **short-function augmentation + comment-stripping** for C/C++ to reduce PrimeVul's length bias (`Function1()` `0.0110` vs `ConnectionHandler` `0.8543`).
- Always gate every new model with **OOD Zenodo/CVE pair checks (`ROC-AUC >= 0.75`)** before exporting ONNX.
- Optional: benchmark **INT4 `MatMulNBits`** (`<3s/fn` CPU target, keep only if `Spearman r >= 0.95`).

## 4.1.6 — Expanded Real-World Testing Matrix
- **Vulnerable repos to add:** `OWASP/WebGoat` or `OWASP/wrongsecrets` (Java — tests Java rules + `qwen_v3_2_java_onnx`), `OWASP Juice Shop` (JS/TS), and an older real-world C CVE tag (e.g., `zlib` / `libxml2`).
- **Safe/benign repos to add:** `tiangolo/fastapi` (Python), `axios/axios` (JS), and `spring-projects/spring-petclinic` (re-check with `qwen_v3_2_java_onnx`).
- **End-to-end tool tests:** live `data/offline_osv.json` lookup, `.tar.gz` Zip-Slip gate, inline `# codeshield: ignore`, and `codeshield/tests/test_v4_1_regressions.py` running in GitHub Actions CI.

---

## Done When (`v4.1`)
- `express`, `cJSON`, `vulnerable-node`, `flask`, and `spring-petclinic` re-scanned with quantified before→after FP reductions logged in `reports/v4_1_real_repo_eval.md` (✅ done; `DVWA` pending re-clone).
- Offline OSV schema unified (✅ done) and verified with a real `data/offline_osv.json` (⏳ pending).
- `java` ONNX verified locally on real Java methods via `tree-sitter-java` (⏳ pending).
- All 5 regression/offline test suites pass in GitHub Actions CI (✅ local pass; CI run on push).
