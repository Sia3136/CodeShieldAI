# CodeShield v4.1 — Bug Fixes, Precision Tuning & Packaging Plan

Targeted directly at the real issues verified in [LIMITATIONS.md](LIMITATIONS.md) across **12 real-world repositories** and our **`v3.2` OOD audits**.

---

## 4.1.1 — Fix Real Bugs & Schema Mismatches *(Quick Wins, ~1–2 hrs)*
1. **Unify Offline OSV schema** (`codeshield/deps.py` ↔ `scripts/update_offline_osv.py`):
   - Make `deps.py` read `{"ecosystems": {"pypi": {"pkg": [...]}}}` (and remain backwards-compatible with `{"PyPI:pkg": [...]}`).
   - Generate a first real `data/offline_osv.json` snapshot (PyPI, npm, Maven) and verify an offline hit end-to-end.
2. **Fix `merge_and_export_onnx.py` calibration metadata:**
   - Add `--thresholds-json` + `--language` flags so `export_meta.json` writes the **actual language's** locked `T` and thresholds instead of hardcoded `v2.4` C/C++ defaults.
3. **Add TAR/GZ/TGZ archive inspection** in `codeshield/gates.py` (using stdlib `tarfile` without extracting) to block path traversal (`..`) and symlink escapes in `.tar`/`.tgz`/`.gz` archives.
4. **Add inline suppression comments** (`# codeshield: ignore`, `// codeshield: ignore`) in `codeshield/scanner.py` alongside existing SQLite fingerprint suppressions.

## 4.1.2 — Kill Verified Real-Repo False Positives *(High Impact, ~2–3 hrs)*
1. **String-literal `eval()` & `test/` awareness (`express`):** ignore `eval(...)` appearing inside quoted string literals (`'javascript:eval(...)'`) and add an optional `--skip-tests` / `--skip-examples` flag.
2. **Static `.ejs` template includes (`express`):** exclude `<%- include('../...') -%>` from `CWE-22` path traversal.
3. **HTML `DOMParser` (`vulnerable-node`):** do not flag `new DOMParser().parseFromString(..., "text/html")` as `CWE-611` XXE.
4. **PHP static DDL queries (`DVWA`):** only flag `mysqli_query(...)` when the query string includes interpolation, concatenation, or tainted variables — not pure static `$create_db`/`$create_tb` setup.
5. **C89 string-literal `strcpy` (`cJSON`):** keep variable-source `strcpy(dst, src)` as **`CRITICAL` / `BLOCK`**, downgrade literal-source `strcpy(dst, "null")` to **`MEDIUM` / `WARN`**.
6. **CLI `os.environ.get` → `open()` (`flask`):** downgrade non-web env-var opens from `HIGH` to `LOW` (or opt-in `--strict`).

## 4.1.3 — Java Method Parsing & Dependency Expansion *(~2–3 hrs)*
1. **Download exported `models/qwen_v3_2_java_onnx/`** locally and verify end-to-end Java `--use-model` scoring on a real Java repo (`spring-petclinic` + a vulnerable Java app like `OWASP/WebGoat` or `OWASP/wrongsecrets`).
2. **Add `tree-sitter-java` support** to `ml/parser_treesitter.py` so Java ONNX scores individual **methods** with exact line numbers instead of whole `.java` files.
3. **Expand `codeshield/deps.py`:** parse `pom.xml`, `build.gradle`, `go.mod`, `Cargo.toml`, `pyproject.toml`, `Gemfile`, and `composer.json` + add basic version-range matching against OSV `affected[].ranges`.

## 4.1.4 — Standalone Packaging & DX *(~3–4 hrs)*
1. **Remove `sys.path` coupling** by bundling the deterministic rules & windowing helpers inside `codeshield/` so `pip install codeshield` works from **any** directory without cloning the full repo.
2. **Add `codeshield download-models` & `codeshield update-db`** commands for one-step initial offline setup.
3. **Add `codeshield/tests/test_v4_1_regressions.py`** covering every fix in `4.1.1`–`4.1.3` (including `express`, `cJSON`, `vulnerable-node`, `DVWA`, `flask`, OSV schema, and `.tar.gz` Zip-Slip).

## 4.1.5 — Future ML Track *(Separate GPU Session, Optional)*
- Build **diverse, zero-repo-overlap, imbalanced (`1:5`+)** Python & JavaScript datasets (**500+ repos each**, filtered free of minified JS) before retrying Python/JS ML fine-tuning.
- Test **short-function augmentation + comment-stripping** for C/C++ to reduce PrimeVul's length bias (`Function1()` `0.0110` vs `ConnectionHandler` `0.8543`).
- Always gate every new model with **OOD Zenodo/CVE pair checks (`ROC-AUC >= 0.75`)** before exporting ONNX.
- Optional: benchmark **INT4 `MatMulNBits`** (`<3s/fn` CPU target, keep only if `Spearman r >= 0.95`).

---

## Done When (`v4.1`)
- `express`, `cJSON`, `DVWA`, `vulnerable-node`, `flask`, and `spring-petclinic` re-scanned with quantified before→after FP reductions logged in `reports/`.
- Offline OSV schema unified and verified with a real `data/offline_osv.json`.
- `java` ONNX verified locally on real Java methods via `tree-sitter-java`.
- All regression tests pass in GitHub Actions CI.
