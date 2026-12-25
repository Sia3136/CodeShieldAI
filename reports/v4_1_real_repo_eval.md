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
- Generate and verify a real `data/offline_osv.json` snapshot via `scripts/update_offline_osv.py`.
- Download exported `models/qwen_v3_2_java_onnx/` locally and add `tree-sitter-java` method parsing (`ml/parser_treesitter.py`).
- Expand `codeshield/deps.py` (`pom.xml`, `build.gradle`, `go.mod`, `Cargo.toml`, `pyproject.toml`, `Gemfile`, `composer.json`) + version-range matching.
- Wire `codeshield.scanner.run_scan` + Qwen vs CodeBERT/GraphCodeBERT comparison endpoint into `backend/app.py` (and `frontend/`).
- Decouple `codeshield/` from `backend/`/`ml/` `sys.path` imports for standalone wheel installs + `codeshield download-models` / `update-db`.
- Expand repo tests: re-clone & re-scan `DVWA`, plus `OWASP/WebGoat` or `OWASP/wrongsecrets`, `OWASP Juice Shop`, `tiangolo/fastapi`, `axios/axios`, and an older C CVE tag.
