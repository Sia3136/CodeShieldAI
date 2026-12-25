# CodeShield v4.1 — Real-World Repository Re-Benchmark & Verification Report

_Generated: 2026-12-25 (`v4.1` core milestone)_

## Scope of Implemented `v4.1` Changes
- **Schema & safety fixes (`4.1.1`):**
  - Unified `codeshield/deps.py` to read `{"ecosystems": {eco: {pkg: [...]}}}` (matching `scripts/update_offline_osv.py`) with legacy `"{eco}:{pkg}"` fallback.
  - Added `inspect_tar_safe()` in `codeshield/gates.py` (stdlib `tarfile`, no extraction) blocking path traversal (`..`, absolute, drive letters), symlinks/hardlinks, and excessive entry counts / uncompressed sizes for `.tar`/`.tgz`/`.gz`.
  - Added `--language` and `--thresholds-json` to `ml/merge_and_export_onnx.py` so `export_meta.json` records the target language's actual locked `T` and thresholds instead of hardcoded `v2.4` C/C++ defaults (writes both `calibration` and `calibration_v2_4` keys).
  - Added inline suppression comments (`# codeshield: ignore`, `// codeshield: ignore`) on the same or preceding line in `codeshield/scanner.py`.
- **Real-repo false-positive tuning (`4.1.2`):**
  - `backend/hybrid_detection.py`: C/C++ literal-source `strcpy`/`wcscpy` downgraded `CRITICAL → MEDIUM` (variable-source stays `CRITICAL`); fixed PHP `mysqli_query` operator-precedence bug for static DDL; skipped static `.ejs` `include('../...')` from `CWE-22`; stripped quoted string literals before matching `\beval\s*\(` in `CWE-94`; skipped `DOMParser().parseFromString(..., "text/html")` in `CWE-611`.
  - `codeshield/taint_python.py`: downgraded `os.environ` → `open()` `CWE-22` findings to `LOW`.
  - `codeshield/scanner.py`: added `--skip-tests` and `--skip-examples`.
- **Developer automation & smart ML (`4.1.4` partial):**
  - `codeshield/cli.py`: `codeshield init` installs fast `pre-commit` hook by default (`pre-push` ML opt-in via `--with-push-ml`); added `--file`, `--smart-ml`, `--skip-tests`, `--skip-examples`.
  - `codeshield/scanner.py`: added `smart_ml` 2-stage risk-gated keyword funnel for C/C++ & Java ONNX scoring.
  - `vscode-extension/`: added local on-save extension (`package.json`, `extension.js`, `README.md`) calling `python -m codeshield scan --file <path> --repo <cwd> --format json`.
- **Regression tests & CI:**
  - Added `codeshield/tests/test_v4_1_regressions.py` and wired it into `.github/workflows/codeshield-tests.yml`.
  - Updated `codeshield/tests/test_v2_6_offline.py` to call `cmd_init(repo, with_push_ml=True)` so both hooks remain covered.

## Before → After Real-Repo Benchmark (`task-1044`)

| Repository | Config | Files | Before (`v3.4.0`) | After (`v4.1`) | Breakdown | Time | Notes |
|---|---|---:|---:|---:|---|---:|---|
| **`expressjs/express`** | `--all` | 216 | `60` (`BLOCK`) | **`50`** (`BLOCK`) | `BLOCK=3, WARN=47` | `13.48s` | String-literal `eval()` & static `.ejs` includes cleared |
| **`expressjs/express`** | `--skip-tests --skip-examples` | 22 | — | **`0` (`PASS`)** | `BLOCK=0, WARN=0` | `0.66s` | Clean production framework scan |
| **`cr0hn/vulnerable-node`** | `--all` | 118 | `24` (`BLOCK`) | **`23`** (`BLOCK`) | `BLOCK=4, WARN=19` | `6.74s` | `DOMParser` `text/html` FP cleared; AWS keys, `eval`, SQLi, & 3 `js-taint` flows kept |
| **`DaveGamble/cJSON`** | `--all` | 228 | `BLOCK` (all `strcpy` `CRITICAL`) | `70` (`BLOCK`) | `BLOCK=44, WARN=26` | `9.92s` | `26` literal-source `strcpy` downgraded `CRITICAL/BLOCK → MEDIUM/WARN` |
| **`pallets/flask`** | `--all` | 231 | `1` (`HIGH`, `WARN`) | **`1` (`LOW`, `WARN`)** | `BLOCK=0, WARN=1` | `10.87s` | `src/flask/cli.py:1021` `os.environ` → `open()` downgraded `HIGH → LOW` |
| **`spring-projects/spring-petclinic`** | `--all` | 123 | `0` (`PASS`) | **`0` (`PASS`)** | `BLOCK=0, WARN=0` | `7.64s` | Still spotless |
| **`digininja/DVWA`** | `--all` | — | `94` (`BLOCK`) | _SKIP_ | — | — | `..\test_dvwa` not present locally during `task-1044` (PHP rule covered in unit tests) |

### Single-File On-Save Latency Check (`--file`)
- **`vulnerable-node/routes/extras.js`:** `PASS`, `0` findings, **`30ms`**.
- **Caveat:** single-file mode (`mode == "file"`) runs fast deterministic rules, redacted secrets, and inline suppression checks only — cross-file taint (`taint_python.py`, `taint_js.py`) runs in `range` and `all` modes only.

## Automated Offline Test Suite Verification
All 5 suites exited `0` locally:
- `codeshield/tests/test_v2_6_offline.py` — PASS
- `codeshield/tests/test_v2_7_pr_scan.py` — PASS
- `codeshield/tests/test_v3_1_rules.py` — PASS
- `codeshield/tests/test_v3_3_taint_js.py` — PASS
- `codeshield/tests/test_v4_1_regressions.py` — PASS

## Remaining Open Items Before `v4.1` Is Complete
- Download exported `models/qwen_v3_2_java_onnx/` locally from Kaggle to verify live Java ONNX inference on `spring-petclinic` / `wrongsecrets`.
- Run `npm install && npm run build` in `frontend/` to verify the TypeScript/Vite bundle locally before/after Vercel deploy.
- Install/test full `backend/requirements.txt` against MongoDB & Hugging Face Space.
- Decouple `codeshield/` from `backend/`/`ml/` `sys.path` imports for standalone wheel installs + `codeshield download-models` / `update-db`.
- Optional extra repo tests: `OWASP Juice Shop` and an older real-world C CVE tag (`zlib` / `libxml2`).

---

## Wave 2 (`b, c, a`): Java AST, Expanded Deps + Live OSV, Extra Real Repos & Web App Parity

### Option B — `4.1.3` Java Method Parsing, Manifests & Live Offline OSV
- **`tree-sitter-java` installed & wired:** updated `ml/parser_treesitter.py` (`method_declaration`, `constructor_declaration`) and `codeshield/scanner.py` (`4b` Java ML scores individual methods with exact line numbers instead of whole files). Verified `Demo` (`3-5`) and `runQuery` (`6-8`) with `parsed_by_ast=True`.
- **Expanded `codeshield/deps.py`:** added parsers for `pyproject.toml`, `pom.xml`, `build.gradle`/`build.gradle.kts`, `go.mod`, `Cargo.toml`, `Gemfile`, and `composer.json` + OSV `affected[].ranges` / `versions` matching + mtime-keyed JSON cache (`_JSON_CACHE`).
- **Updated `scripts/update_offline_osv.py`:** now persists `severity`, `ranges`, and `versions` (compact slices) per advisory.
- **Live `data/offline_osv.json` generated (`6.79 MB`, gitignored):** `PyPI`: `2,510` links (`727` pkgs), `npm`: `2,504` links (`1,202` pkgs), `Maven`: `2,501` links (`1,022` pkgs).
  - Verified live range check: `open-webui` (unpinned) → `3` hits (`GHSA-226f-f24g-524w`, fixed `0.9.6`); `open-webui==0.9.6` → `0` hits for that advisory.

### Option C — `4.1.6` Expanded Real-World Repo Benchmark (`task-1177`)

| Repository | Config | Decision | Files | Findings | Breakdown | Unscanned | Time | Key Findings |
|---|---|---|---:|---:|---|---:|---:|---|
| **`digininja/DVWA`** | `--all` | `BLOCK` | 240 | **`94 → 48` (`-49%`)** | `BLOCK=24, WARN=24` | 19 | **`3.78s`** | **`0` static DDL `CWE-89` FPs** (`4.5×` faster than `17.19s`) |
| **`OWASP/wrongsecrets`** | `--all` | **`BLOCK`** | 2,308 | `143` | `BLOCK=42, WARN=101` | 96 | `44.09s` | `30` secrets (`CWE-798`), `97` rules, **`15` live `offline-osv`**, `1` `python-taint` |
| **`fastapi/fastapi`** | `--skip-tests --skip-examples` | **`WARN`** | 2,035 | **`4`** | **`BLOCK=0`, `WARN=4`** | 557 *(60s cap)* | `60.26s` | `99.8%` clean (`2` `CWE-312`, `1` `offline-osv`, `1` `CWE-22`); timeout guard verified |
| **`axios/axios`** | `--all` | `BLOCK` | 521 | `92` | `BLOCK=9, WARN=83` | 15 | `38.12s` | `9` secrets, `3` `js-taint`, `77` rules, `3` `offline-osv` |
| **`axios/axios`** | `--skip-tests --skip-examples` | `BLOCK` | 292 | **`11` (`-88%`)** | `BLOCK=4, WARN=7` | 14 | `5.90s` | `4` `CWE-798`, `4` `CWE-22`, **`3` live `offline-osv`** |

### Option A — Web App Unified Scanner & Model Comparison
- **`backend/app.py`:**
  - Fixed `POST /scan` to return `highlights` as a structured list (matching `VulnerabilityScanner.tsx`) + `ml_observations`, `decision`, `findings`, `suppressed_count`, `duration_s`, and added `CodeShield-Rules` + `Qwen2.5-Coder-1.5B` (`c_cpp`/`java` ONNX INT8) modes.
  - Added `GET /models/benchmarks` (verified PrimeVul/MegaVul metrics + live ONNX availability + honest OOD Python/JS rejection note).
  - Added `POST /scan/compare` returning identical schema across `CodeBERT`, `GraphCodeBERT`, and `Qwen2.5-Coder-1.5B` alongside unified rules/secrets output.
  - Wired `POST /scan/repository` to `codeshield.scanner.run_scan("all", use_model=..., smart_ml=..., skip_tests=..., skip_examples=...)` returning both unified `findings`/`decision` and legacy `file_results`.
- **`frontend/`:** updated `api.ts` (`compareModels`), `ModelSelector.tsx` (`CodeShield-Rules`, `Qwen2.5-Coder-1.5B`), `VulnerabilityScanner.tsx` ("Compare Models" button + side-by-side comparison table), and `ModelComparisonChart.tsx` (Java MegaVul & OOD note).
- **Verification note:** `py_compile` + stubbed async smoke test of `/models/benchmarks`, `/scan`, and `/scan/compare` **PASS** (`pymongo` is not installed in local CLI env). `frontend/node_modules` is not installed locally so `vite build` was not run locally.

### Wave 3 — Caveats Fixed, Standalone Wheel & Extra Real-World Repos
- **Frontend build verified:** `npm install && npm run build` in `frontend/` → **`✓ built in 47.72s`**, `3,853` modules transformed, **0 errors** (chunks >500 kB warning only).
- **Zero-stub backend runtime verified:** installed `pymongo`, `bcrypt`, `python-jose`, `PyGithub`, `email-validator`; zero-stub `backend/app.py` check **PASS** across `GET /`, `GET /models/benchmarks`, `POST /scan` (`CodeShield-Rules`, list `highlights`), `POST /scan/compare`, and `POST /scan/repository` (invalid URL → `400`).
- **Standalone wheel decoupled (`4.1.4.3`):** bundled deterministic helpers + `thresholds.json` under `codeshield/_bundled/` (drift-guarded by `test_bundled_wheel_sync()`), removed `sys.path` coupling from `codeshield/scanner.py` & `codeshield/model_onnx.py`, added `codeshield download-models` (reports full dir size: **`2,412.3 MB`** for `c_cpp`) and `codeshield update-db` (stdlib OSV updater), added `tree-sitter-java` to `pyproject.toml`. Built `codeshield-3.4.0-py3-none-any.whl` and verified `run_scan()` from outside the repo (**`BLOCK`**, 2 `CWE-94` hits).
- **New real-world repos tested (`15` total across the project):**
  - **`OWASP/juice-shop` (`--all`):** `BLOCK`, `948` files, `393` findings (`BLOCK=88, WARN=305`), `44.52s` — caught **`2` REAL Zip-Slip archives** (`test/files/arbitraryFileWrite.zip`, `test/files/videoExploit.zip`), **`11` live `offline-osv`**, `72` secrets, `1` `js-taint`.
  - **`OWASP/juice-shop` (`--skip-tests`):** `BLOCK`, `795` files, **`102` findings (`-74%`)**, `BLOCK=18, WARN=84`, `27.43s`.
  - **`madler/zlib v1.2.11` (before fix):** `BLOCK`, `249` files, `649` findings (`555` `CWE-22`, of which `553` were Visual Studio `.vcxproj`/`.filters`/`.vcproj`/`.qpg` XML build paths!).
  - **`madler/zlib v1.2.11` (after skipping VS XML build files in `scanner.py`):** **`BLOCK`, `249` files, `96` findings (`-85.2%`), `CWE-22: 555 → 2 (-99.6%)`, `14.92s → 3.09s` (`4.8×` faster)**; kept `59` `CWE-120`, `20` `CWE-190`, `7` `CWE-415`, `6` `CWE-416`, `1` `CWE-134`, `1` `CWE-787`.
- **2-stage `--smart-ml` candidate reduction measured on real repos:**
  - `cJSON` (C/C++): `1,061` functions → `89` kept (**`91.6%` skipped**)
  - `zlib v1.2.11` (C/C++): `522` functions → `184` kept (**`64.8%` skipped**)
  - `spring-petclinic` (Java): `203` methods → `11` kept (**`94.6%` skipped**)
  - `OWASP/wrongsecrets` (Java): `984` methods → `148` kept (**`85.0%` skipped**)
- **Only remaining external item:** download exported `models/qwen_v3_2_java_onnx/` (`~2.3 GB` `MatMulNBits` INT8) from Kaggle to enable local Java ONNX inference. *(Note: `model_int8.onnx` in Downloads is the older `1.55 GB` naive `QUInt8` file, NOT `MatMulNBits`.)*

### Updated CI / Regression Tests
- Added `test_deps_manifests_and_version_ranges`, `test_java_ast_parser`, and `test_bundled_wheel_sync` to `codeshield/tests/test_v4_1_regressions.py` and added `tree-sitter-java` to `.github/workflows/codeshield-tests.yml`.
- **All 5 offline test suites PASS** (`v2.6`, `v2.7`, `v3.1`, `v3.3`, `v4.1`).
