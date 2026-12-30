# Changelog & Release Notes

All notable releases of **CodeShieldAI** are documented here. GitHub Releases are published at each complete major version (`v1.0.0`, `v2.8.0`, `v3.4.0`, `v4.5.0`, `v6.0.0`).

---

## CodeShield v6.0.0 (Released — GitHub Release)
**Date:** 2026-12-29

- **Major Release Rollup (`v5.1` → `v5.5` → `v6.0.0`):**
  - **Version sync & standalone wheel:** bumped `pyproject.toml`, `codeshield/__init__.py` (`RULES_VERSION = "rules-v6.0"`), and `backend/app.py` to **`6.0.0`**; built & verified standalone `codeshield-6.0.0-py3-none-any.whl` + `SHA256SUMS`.
  - **Scale & Speed (`v5.3`):** smart `>5 MB` peek + `1 MB` overlapping chunk streaming (`4 KB` overlap, exact line numbers), unlimited local `--timeout 0`, SQLite `file_scan_cache` (**`6.96×–30.08×`** warm repeat speedup), `--workers`, `--no-cache`, `--progress`.
  - **Precision (`v5.4`):** colocated test skipping (`*_test.go`/`test_*.py`/`*_test.py`/`*_test.rs`/`benches/`), OSV duplicate/open-ended cleanup (`295` dup skipped, `239` open-ended → `LOW`), bounded C89 numeric `sprintf` downgrade, clearer `CWE-502` `pickle` guidance (`safetensors`/`ONNX`).
  - **Streaming Full-History Secrets (`v5.5`):** `git log --all --no-merges --no-textconv --no-ext-diff -p -U0 --diff-filter=AM`, incremental SQLite checkpoint (`0.28–0.35s`), `(rule_id, sha256)` dedup, `still_in_head`, shallow-clone warnings, `--all --with-history`, and full-history audit across all 23 public `Sia3136` repos.
  - **Cloud Split & Supply Chain (`v5.1`–`v5.2`):** live `Vercel → Fly.io (116 MB) → Modal (5.81 GB ONNX)`, GHCR images, weekly `db-latest` OSV cron + `.sha256`, SSRF/DNS-rebinding hardening, strict CORS, async jobs.
  - **Statistical Rigor & External Comparison (`v6.0.0`):** 10,000-resample 95% bootstrap CIs (`z=104.71, p<1e-16` FPR reduction vs GraphCodeBERT), **CodeShield vs. Bandit** (`96.4%` less noise on `flask`+`requests`), **`14/14` offline CI suites PASS**, and master ledger [`testresults.md`](testresults.md).
- **Large Multi-Collaborator Benchmark (`reports/v6_0_large_repo_benchmark.md`):**
  - `pallets/flask` (`128` files, `3,814` commits): `WARN 2 (0 BLOCK)`, cold `9.45s` → warm **`1.36s` (`6.96×`)**, full history **`10.67s`** (`0.28s` incr, `0` leaks).
  - `fastapi/fastapi` (`2,401` files, `8,236` commits): `WARN 50 (0 BLOCK)`, **`0` timeout drops**, cold `156.51s` → warm **`15.24s` (`10.27×`)**, full history **`33.29s`** (`0.35s` incr, `0` leaks).
  - `gin-gonic/gin` (`90` files, `1,854` commits): `BLOCK 3 (1 BLOCK)`, cold `4.21s` → warm **`0.21s` (`20.22×`)**, full history **`2.90s`** (`0.29s` incr, `2` hits).
  - `madler/zlib` (`213` files, `1,260` commits): `BLOCK 57 (19 BLOCK)`, cold `17.69s` → warm **`0.59s` (`30.08×`)**, full history **`6.43s`** (`0.30s` incr, `0` leaks).
- **Updated Docs:** `README.md`, `docs/LIMITATIONS.md`, `CHANGELOG.md`, `logs.md` synced to `v5.3`–`v6.0` (**14/14 offline CI suites**).

---

## CodeShield v5.5 (In Development — Unreleased)
**Date:** 2026-12-29

- **Streaming Full-History Secret Scanner (`codeshield/scanner.py`, `codeshield/store.py`, `codeshield/cli.py`):**
  - Replaced buffered `-n100` `git log` with line-by-line streaming `git log --all --no-merges --no-textconv --no-ext-diff -p -U0 --diff-filter=AM` (`max_commits=0` = **full history** by default, flat RAM).
  - Added `--no-textconv --no-ext-diff` (caught during live `BidCraft` audit where a `.docx` lockfile crashed `textconv`; also blocks untrusted diff drivers).
  - Added incremental SQLite checkpoint (`history_scan_state` table, `last_commit..HEAD` with ancestry check on rebase/force-push), `(rule_id, sha256)` dedup with `occurrences`, `still_in_head` tracking, shallow-clone warning, and `--all --with-history` / `--no-incremental-history`.
- **Full-History Audit of All 23 Public `Sia3136` Repos (`reports/v5_5_sia3136_history_audit.md`):**
  - `19/19` own repos: **0 real API keys/credentials leaked** across full history (`BidCraft` `21` dummy test passwords, `CodeShieldAI` `4` demo fixtures).
  - `1` real `CS-SEC-GOOGLE` key pattern (`AIza****2rJ8`, `still_in_head=True`) confirmed in forked `Aarogya-Sampark/.env.example`.
- **CI:** added `codeshield/tests/test_v5_5_history_streaming.py` (**14/14 offline suites PASS**).

---

## CodeShield v5.4 (In Development — Unreleased)
**Date:** 2026-12-29

- **Colocated Test Skipping (`codeshield/scanner.py`):**
  - `--skip-tests` now skips colocated `*_test.go`, `test_*.py`, `*_test.py`, `*_test.rs`, and Rust `benches/` directories.
  - Verified live: **`cobra` `BLOCK 4 → PASS 0`**, **`logrus` `BLOCK 8 → WARN 4 (0 BLOCK)`**, **`gin` `BLOCK 17 → BLOCK 3 (-82.4%)`**.
- **Offline OSV Cleanup (`codeshield/deps.py`):**
  - Skips `Duplicate Advisory:` / `WITHDRAWN` entries (`295` in `offline_osv.json`) and downgrades open-ended `introduced`-only ranges (`239` entries with no `fixed`/`last_affected` release) to `LOW` `[open-ended]`.
  - Verified live: **`axios` `14 → 11`**, **`NodeGoat` `55 → 53` (`9 BLOCK` kept)**, **`pygoat` `45` (`10 BLOCK` kept, `6 LOW`)**.
- **C89 Bounded Numeric `sprintf` & `CWE-502` Guidance (`backend/hybrid_detection.py` + `_bundled/`, `codeshield/fixes.py`):**
  - Downgrades `sprintf(buf, "<fixed-width numeric fmt>", ...)` into fixed `char[>=16]` arrays from `CRITICAL` to `MEDIUM` while keeping unbounded `%s`/`%[`/`%n` and dynamic formats `CRITICAL` (`cJSON` `BLOCK`s `19 → 15`, `zlib-1.2.11` `24 → 22`).
  - Clarified `CWE-502` `pickle`/`joblib`/`marshal` remediation text to distinguish untrusted input (RCE) vs trusted ML checkpoints (`safetensors`, `ONNX`, SHA-256/HMAC verification).
  - Bumped `RULES_VERSION = "rules-v5.4"` so SQLite `file_scan_cache` automatically invalidates pre-`v5.4` cached results.
- **CI:** added `codeshield/tests/test_v5_4_precision_fixes.py` (**13/13 offline suites PASS**).

---

## CodeShield v5.3 (In Development — Unreleased)
**Date:** 2026-12-29

- **Smart `>5 MB` Streaming Scan (`codeshield/gates.py`, `codeshield/scanner.py`):**
  - Replaced silent `>5 MB` drop with 2-step handling: peek first `8 KB` (skip `binary` or `minified` single-line generated dumps cleanly to `unscanned`), otherwise stream real large source/text files in `1 MB` chunks with `4 KB` overlap (`iter_text_chunks`) for flat RAM and exact line numbers (both disk and in-memory blobs).
- **Unlimited Local Scan Time Budget (`codeshield/cli.py`, `codeshield/scanner.py`):**
  - Local CLI `--timeout` now defaults to `0.0` (unlimited) so large repos finish completely. Public Fly.io API keeps bounded `time_limit_s=120.0`.
- **Content-Hash SQLite File Cache & Parallel Opt-In (`codeshield/store.py`, `codeshield/scanner.py`, `codeshield/cli.py`):**
  - Added `file_scan_cache` table keyed by `(rules_version, rel_path, sha256)`. Repeat scan on `CodeShieldAI` (`267` files): **`10.77s → 2.73s` (`3.94×` faster, `267/267` cache hits, identical findings)**.
  - Added `--workers N` (auto defaults to `1` to avoid CPython GIL contention on regex scans), `--no-cache`, `--progress` (stderr), and per-file error isolation.
  - Added `cache_hits` and `streamed_large_files` fields to scan result JSON.
- **CI:** added `codeshield/tests/test_v5_3_streaming_cache_parallel.py` (**12/12 offline suites PASS**).

---

## CodeShield v5.2 (In Development — Unreleased)
**Date:** 2026-12-28

- **Cloud Split Deployment (`fly.toml`, `backend/modal_worker.py`):**
  - `fly.toml`: Fly.io config for the lightweight deterministic backend (`Dockerfile` target `backend`, `1 GB` RAM, `/health` check, auto-stop).
  - `backend/modal_worker.py`: scale-to-zero Modal serverless worker for `c_cpp` (`2.41 GB`), `java` (`2.41 GB`), and `fp_triage` (`0.91 GB`) INT8 ONNX inference backed by a persistent `/models` volume (`score_local_onnx` testable offline).
- **Async Scan Jobs (`backend/jobs.py`, `backend/app.py`):**
  - Added `POST /scan/repository/async` and `GET /jobs/{job_id}` backed by a bounded `ThreadPoolExecutor` (`CODESHIELD_MAX_CONCURRENT_SCANS=2`) with optional `REDIS_URL` state sharing and clean in-memory TTL fallback.
- **Dual Storage & Sentry (`backend/storage.py`, `backend/app.py`):**
  - Added SQLAlchemy 2.x `ScanStorage` supporting **Postgres** (`DATABASE_URL` / `POSTGRES_DSN`) in production or local **SQLite** out of the box.
  - Added optional `SENTRY_DSN` error-monitoring hook (no-op when unset).
- **CI:** added `codeshield/tests/test_v5_2_cloud_and_jobs.py` (**11/11 offline suites PASS**).
- **Live Cloud Deployment & Production Audit (`reports/v5_2_production_audit.md`):**
  - Deployed **`https://codeshield-api-siya.fly.dev`** (`116 MB` slim non-root container) + Modal serverless ONNX worker (`c_cpp`, `java`, `fp_triage` — all 3 verified `HTTP 200`).
  - Added `.github/workflows/docker-ghcr.yml` (GHCR `cli` + `backend` images live), fixed `KeyError: 'temperature'` on flagged Modal responses, switched Git clone hardening to `GIT_CONFIG_COUNT=4` (for GitPython 3.2+), tightened CORS regex to drop deleted `*.hf.space` and stranger `*.vercel.app` origins (`6/6` verified), and removed last 3 hardcoded `hf.space` URLs in `frontend/public/*.html` + rebuilt `frontend/dist/`.
- **53-Repo Benchmark Matrix & Full Documentation Overhaul (`reports/v5_2_full_benchmark_matrix.md`):**
  - Verified **`12/12` vuln repos `BLOCK`**, **`12/12` CLI execution modes PASS**, live Vercel bundle clean (`fly.dev: True, hf.space: False`), and scanned all `23/23` public `Sia3136` repos.
  - Rewrote `README.md`, `backend/README.md`, `frontend/README.md`, and `ml/README.md` with exact numbers, file-by-file guides, manual testing, and publishing options.

---

## CodeShield v5.1 (In Development — Unreleased)
**Date:** 2026-12-27

- **Production Containers & Self-Hosting (`Dockerfile`, `.dockerignore`, `docker-compose.yml`, `Caddyfile`):**
  - Multi-stage non-root (`USER codeshield`) Docker image supporting both zero-setup CLI scanning (`--target cli`) and FastAPI hosting (`--target backend` with `HEALTHCHECK`, `tmpfs`, `no-new-privileges`).
  - Optional `Caddy` automatic-TLS reverse proxy profile (`docker compose --profile tls up -d`) for raw VPS deployments (skipped on Fly.io/Railway).
- **Distribution & Supply-Chain Integrity (`action.yml`, `cli.py`, GitHub Actions):**
  - Added reusable composite GitHub Action [`action.yml`](action.yml) (`uses: Sia3136/CodeShieldAI@main`).
  - Added `SHA256SUMS` manifest creation/verification (`codeshield download-models --write-sha256 / --verify-sha256`, tracking all 3 local ONNX models: `c_cpp`, `java`, `fp_triage`) and SHA256-gated `codeshield update-db --from-release`.
  - Added weekly `offline_osv.json` cron workflow ([`.github/workflows/update-offline-osv.yml`](.github/workflows/update-offline-osv.yml) → `db-latest` release asset + `.sha256`) and PyPI OIDC Trusted Publishing workflow ([`.github/workflows/publish-pypi.yml`](.github/workflows/publish-pypi.yml)).
- **Backend SSRF, Token-Redaction, Rate-Limit & Observability Hardening (`backend/repo_scanner.py`, `backend/app.py`):**
  - Fixed critical `/scan/repository` security gaps: strict `https://` host allowlist (`github.com`, `gitlab.com`), DNS-rebinding & private/loopback/metadata IP (`169.254.169.254`) blocking, Git option/hook/LFS/submodule disabling (`core.hooksPath=/dev/null`, `protocol.file.allow=never`), `50 MB` post-clone repo disk cap, and **eliminated plaintext `access_token` leakage in stdout/error logs**.
  - Added sliding-window per-IP rate limiting (`429`), `512 KB` snippet payload cap (`413`), `/health`, and `/metrics` (Prometheus text exposition for Grafana Cloud).
- **CI:** added `codeshield/tests/test_v5_1_supply_chain_and_ssrf.py` (**10/10 offline suites PASS**).

---

## CodeShield v4.5.0 (Released — GitHub Release)
**Date:** 2026-12-27

- **Version sync & standalone wheel:** bumped `pyproject.toml` & `codeshield/__init__.py` to **`4.5.0`** (`rules-v4.5`), added explicit `"tokenizers"` to `ml` extras, and built/verified **`codeshield-4.5.0-py3-none-any.whl`** (`98 KB`) outside the repo.
- **FP-triage polish & calibration (`codeshield/triage.py`, `scanner.py`, `cli.py`):**
  - Calibrated default threshold locked at **`0.425`** (`valid` recall `91.8%` / FP red `34.3%`; unseen `test` `ROC-AUC=0.6684`, `PR-AUC=0.3202` (`2.7×` random), recall `87.4%` / FP red `28.0%`).
  - Standalone `tokenizers` + `intra_op_num_threads=8` (`75s+ → 6.3s` load, `8.62s → 2.42s/sample` CPU).
  - Restricted `--triage` to **in-domain languages (`c_cpp`, `java`) by default** (opt-in `--triage-all-langs` override) and moved `rerank_findings` **after** SQLite/inline suppression filtering so suppressed hits never waste CPU.
- **Manifest + lockfile OSV dedup (`codeshield/scanner.py`):** deduplicates identical `(rule_id, title)` `offline-osv` advisories across paired files (e.g., `go.mod` + `go.sum`).
- **FP-triage calibration utility (`ml/calibrate_fp_triage.py`):** locks threshold on `valid.jsonl` preserving `recall >= 0.90` and reports unseen `test.jsonl` ROC-AUC / PR-AUC / FP reduction %.
- **Live `v4.5` real-repo verification:**
  - `OWASP/NodeGoat`: **`77` live transitive `offline-osv` CVEs** (`package-lock.json` + `package.json`), **`5` `CWE-506` malicious**, `3` `js-taint`, `1` `CWE-1333` ReDoS (`4.94s`).
  - `tokio-rs/mini-redis`: **`Cargo.lock` caught `5` extra hidden transitive Rust CVEs (`6 → 11`)**, `0` code/secret FPs (`0.95s`).
  - `adeyosemanputra/pygoat`: **`python-taint: 4 → 5`** (deep SSRF `CWE-918` sink) + **`75` live PyPI advisories**.
- **Transitive lockfile parsing (`codeshield/deps.py`):** added `package-lock.json` (v2/v3 + v1), `poetry.lock`, `Cargo.lock`, and `go.sum` (deduplicated) checked against `KNOWN_MALICIOUS` & live 5-eco `data/offline_osv.json`.
- **Deep IaC checks (`backend/hybrid_detection.py` + `_bundled/`):** added exposed DB/admin ports (`0.0.0.0:5432/3306/27017/6379/9200/22` in Compose/YAML), wildcard IAM `Action`/`Resource: "*"`, and Dockerfile `chmod 777` (`CWE-250`/`CWE-732` templates in `fixes.py`).
- **Single-file `--file` taint:** enabled intra-file Python/JS/Go taint in `--file` mode for VS Code on-save squigglies.
- **`--triage` reranker scaffold (`codeshield/triage.py`):** ready for the `v4.4` `0.5B` adapter/ONNX (never downgrades confirmed secrets, archive escapes, or malicious packages).
- **Notebook fix:** fixed `notebooks/v4_4_fp_triage_t4x2.ipynb` (`CUDA_VISIBLE_DEVICES=0`, `use_liger_kernel=False`, `dtype=torch.float32` w/ `fp16=True` AMP) to prevent the `nn.DataParallel` + Triton/`liger-kernels` crash on T4 x2.
- **CI:** added `codeshield/tests/test_v4_5_lockfiles_iac_triage.py` (**9/9 offline suites PASS**).

---

## CodeShield v4.4 (In Development — Unreleased)
**Date:** 2026-12-27

- **Java Spring ORM / JdbcTemplate SQLi (`CWE-89`):** catches string-concat/formatted `@Query(...)` and `jdbcTemplate.query*`/`update`/`execute` while ignoring parameterized `:param` / `?` queries.
- **IDOR / Broken Access Control hints (`CWE-862`, `LOW`):** flags mutating ID routes lacking nearby auth decorators/middleware across **Spring** (`@DeleteMapping`/`@PutMapping`/`@PatchMapping`), **FastAPI/Flask** (`@app`/`@router.delete|put|patch`), and **Express** (`app`/`router.delete|put|patch`). Added `CWE-639` & `CWE-862` remediation templates in `codeshield/fixes.py`.
- **FP-Triage Reranker Pipeline (ready for Kaggle GPU):**
  - `ml/build_fp_triage_dataset.py` generated leak-free **`data/fp_triage_v4_4/`** directly from real rule hits on `PrimeVul` + `MegaVul`: **`train=1,152`** (`TP=689`, `FP=463`, `59.8%` TP), **`valid=869`** (`TP=85`, `FP=784`, `9.8%` TP), **`test=727`** (`TP=87`, `FP=640`, `12.0%` TP).
  - `notebooks/v4_4_fp_triage_t4x2.ipynb`: trained in **`9m 52s`** on 1× T4, exported to `907 MB` `MatMulNBits` INT8 ONNX (`6.3s` load, `2.42s/sample` at 8 threads via standalone `tokenizers`), and **calibrated at default `t=0.425`** (`reports/v4_4_fp_triage_eval.md`): **`valid recall=91.8% / FP reduction=34.3%`**, unseen **`test ROC-AUC=0.6684, PR-AUC=0.3202 (2.7× random), recall=87.4% (76/87), FP reduction=28.0% (179/640)`**.
- **CI:** added `codeshield/tests/test_v4_4_idor_and_orm.py` (**8/8 offline suites PASS**).

---

## CodeShield v4.3 (In Development — Unreleased)
**Date:** 2026-12-27

- **Go & Rust AST parsing:** installed `tree-sitter-go` & `tree-sitter-rust` and extended `ml/parser_treesitter.py` (+ `_bundled/`, `pyproject.toml`, CI). Verified **`80`** Go functions in `govwa` and **`149`** Rust functions in `mini-redis`.
- **Cross-file Go taint (`codeshield/taint_go.py`):** wired into `codeshield/scanner.py` (`CWE-89`, `CWE-78`, `CWE-79`, `CWE-918`, `CWE-22`). Respects `strconv.Atoi`, `HTMLEscapeString`, `filepath.Clean`, and prepared `stmt.Query`/`stmt.QueryRow`/`stmt.Exec`.
- **Deep SSRF taint sinks (`CWE-918`):** added `requests.*`, `httpx.*`, `urllib.request.urlopen` to `taint_python.py`, and `fetch`, `axios.*`, `http.get`/`https.get` to `taint_js.py`.
- **New vulnerability rules & fix templates:** added **CORS wildcard + credentials (`CWE-942`)**, **Prototype Pollution (`CWE-1321` `Object.assign`)**, and **ReDoS nested quantifiers (`CWE-1333`)** in `hybrid_detection.py` (+ `_bundled/`), plus cleaned duplicate keys & added `CWE-242/295/327/942/1333` templates in `codeshield/fixes.py`.
- **CI:** added `codeshield/tests/test_v4_3_ast_taint_rules.py` (**7/7 offline suites PASS**).

---

## CodeShield v4.2 (In Development — Unreleased)
**Date:** 2026-12-26 · **Commits:** `2676aff` + `v4.2.1`

- **Go & Rust rules + Java SQLi (`backend/hybrid_detection.py`):**
  - Added `_scan_rust()` (`unsafe` high-risk ops, shell `Command::new`, `sqlx::query format!`, TLS bypass, MD5/SHA-1); `tokio-rs/mini-redis`: `0` code/secret FPs.
  - Upgraded `_scan_go()` (tracked `fmt.Sprintf`/concat SQLi, non-literal `template.HTML` w/ escaped-quote fix, TLS bypass, MD5/SHA-1, path traversal); `0c34/govwa`: `WARN (1 FP) → BLOCK (13 real hits: 2 CWE-89, 6 CWE-79, 3 CWE-327, 2 live Go OSV)`.
  - Upgraded `_scan_java()` (inline + tracked JDBC/JPA SQLi); `WebGoat` Java `CWE-89`: `0 → 2`.
- **Gate & noise fixes:**
  - Tightened `CWE-312` secret regex (regex literals, `URLSearchParams`, quoted `append("Token: ")`, Ace Editor token types) + skipped `static/js/libs/`, `.adoc`, `-min.js`/`-min.css`, and Maven `src/it/` under `--skip-tests`.
  - **`WebGoat/WebGoat` (`--skip-tests`):** **`334 → 58` (`-82.6%`)**, `CWE-312: 258 → 4` (`-98.4%`).
- **Git history secret scanning:** added `codeshield scan --history [--max-commits N]` to catch secrets leaked in previous commits (even if later deleted or bypassed with `--no-verify`), always redacted.
- **5-ecosystem offline OSV:** added `Go` and `crates.io` to default `codeshield update-db` ecosystems (`data/offline_osv.json`: `9.58 MB` across `PyPI`, `npm`, `Maven`, `Go`, `crates.io`).
- **CI:** added `codeshield/tests/test_v4_2_lang_rules.py` (**6/6 offline suites PASS**).

---

## CodeShield v4.1 (Completed Milestone — Unreleased)
**Date:** 2026-12-25 · **Commits:** `4c2a038`, `fa96019`, `1deb315`, `fecb24b`, `226461c`, `21b789d`, `1d1212f`, `ccb3c99`

- **Bug & schema fixes:** unified nested `ecosystems` offline OSV schema (`deps.py` ↔ `update_offline_osv.py`), added `.tar`/`.tgz`/`.gz` `inspect_tar_safe()`, fixed `merge_and_export_onnx.py` metadata + `--skip-fp32-after-quant` deletion bug, added inline `# codeshield: ignore` / `// codeshield: ignore`.
- **Real-repo FP tuning:** `express` (`60 → 0` w/ skip flags), `vulnerable-node` (`24 → 23`), `DVWA` (`94 → 47`), `cJSON` (`26` literal `strcpy` → `MEDIUM`), `flask` (`HIGH → LOW`), `zlib v1.2.11` (`649 → 96`, VS XML skipped), `OWASP/juice-shop` (`393 → 102`, `2` real Zip-Slip zips), `OWASP/wrongsecrets` (`143` hits, `15` live OSV), `fastapi` (`4` warnings, `0` false `BLOCK`s), `Vulnerable-Flask-App` (`19` hits, `0.72s`).
- **Java ONNX & AST live offline:** installed `tree-sitter-java` (method/constructor parsing), exported & verified `models/qwen_v3_2_java_onnx/` (`2,412.3 MB`, `safe=0.0597` vs `vuln=0.8558`, `petclinic` `3.9%` warn / `2.0%` strict, `WebGoat src/main/` `jwt` `10/10` warn / `9/10` strict), fixed relative import in `windowing.py`.
- **Automation, web app & standalone wheel:** non-blocking `codeshield init` (`pre-commit` default, `--with-push-ml` opt-in), `--file` (`30ms`), `--smart-ml` (`64.8%–94.6%` skipped), `vscode-extension/`, unified `backend/app.py` (`/scan`, `/scan/compare`, `/models/benchmarks`, `/scan/repository` — zero-stub PASS), `frontend/` comparison UI (`vite build` PASS), standalone wheel (`codeshield/_bundled/`, verified outside repo), `download-models`/`update-db`, and `~7.1 GB` repo/Downloads cleanup.

---

## CodeShield v3.4.0 — Complete CodeShield v3 Release
**Git tag:** [`v3.4.0`](https://github.com/Sia3136/CodeShieldAI/releases/tag/v3.4.0) · **Milestones included:** `v3.1.0` → `v3.4.0` · **Date:** 2026-12-24

> **Headline:** CodeShield v3 brings real-repo noise reduction across 8 open-source codebases, expanded C/C++ memory-safety rules & fix templates, a **production-grade `Qwen2.5-Coder-1.5B` Java model (`PR-AUC 0.4908`, `ROC-AUC 0.9010`, `69.3%` precision at `<1%` FPR)** exported to `MatMulNBits` INT8 ONNX, honest **OOD rejection** of shortcut-prone Python/JS adapters, **cross-file JS/TS taint tracing**, offline OSV updater, CI workflow, MIT `LICENSE`, and full version alignment (`3.4.0`).

### Version-by-Version Milestones
- **`v3.1.0` / `v3.1.1` — Real-Repo Benchmarks, C/C++ Rules, Tree-sitter & CI:**
  - **PyGoat:** `47 → 18` findings (**`-62%`**), `17.79s → 5.50s` (preserved `CWE-284`, redacted AWS key, `pickle.loads`, 4 `python-taint` flows).
  - **NodeGoat:** `43 → 8` findings (**`-81%`**), `6.85s → 6.02s` (8/8 real & redacted).
  - **DVCP:** `dvcp.c`: `0 → 11` real hits (`CWE-674`, `190` ×3, `787` ×3, `415`, `416`, `369`, `400`), `0` FPs on `target/`/`.d`, `44.22s → 3.69s` (**`12×` faster**); `dvcp_patched.c`: down to `1` genuine residual `CWE-190`.
  - **vulnserver:** `12 → 9` (`9/9` `strcpy`, **`0` FPs**), `0.25s`.
  - **vulnerable-c-and-cpp:** `3 → 6` (all real, **`0` FPs**), `0.30s`.
  - **antirez/sds** *(clean real-world C library)*: **`PASS`, `0` findings**, `0.46s`.
  - **DVWA** (PHP): `BLOCK`, `94` findings, `17.19s` (caught SQLi + `eval()`).
  - **Tree-sitter & comment-stripped ML ablation:** `dvcp.c:ProcessImage` jumped `0.4211 → 0.7658` raw (`0.6680` no-comments); `vulnserver.c:ConnectionHandler` held at **`0.8543`** both raw & no-comments.
  - Added `codeshield/tests/test_v3_1_rules.py`, `.github/workflows/codeshield-tests.yml`, C/C++ remediation templates (`CWE-120/190/369/400/401/415/416/476/674/787`), and explicit whole-file fallback warning.
- **`v3.2` — Multi-Language ML Training, OOD Check & Java INT8 ONNX Export:**
  - Built leak-free `data/multilang_v3_2/` (`0 / 0 / 0` cross-split overlap) for **Java (`MegaVul`)**, **Python (`PyCode-Vul`, MIT)**, and **JavaScript (`Kaggle 10-CWE + sijjeel`)**.
  - **Java (`MegaVul`, real `5.70%` imbalance) — SHIPPED:** `valid PR-AUC=0.4836`, **`test PR-AUC=0.4908`**, **`test ROC-AUC=0.9010`**, `Best-F1=0.4845` (`t=0.505`), `FPR<=2%` `F1=0.4646` (`P=0.5587`, `FPR=1.90%`), `FPR<=1%` `P=0.6928` (`FPR=0.89%`). Exported to **`MatMulNBits` INT8 ONNX** (`2,300.6 MB`, `max_abs_diff=0.0745` vs PyTorch).
  - **Python & JavaScript — HONESTLY REJECTED AFTER OOD CHECK** (500 unseen Zenodo `(vul_code, patch)` pairs):
    - Python (`PyCode-Vul`, 13-repo overlap): `in-dist PR-AUC=0.9977` → **`OOD ROC-AUC=0.4364`, pair acc `42.20%`** (repo memorization).
    - JavaScript (`Kaggle + sijjeel`, balanced/minified): `in-dist PR-AUC=0.9568` → **`OOD ROC-AUC=0.5750`, pair acc `54.20%`, `FPR=94.60%`**.
    - Production Python & JS/TS protection uses deterministic rules + cross-file taint tracing + secret scanning instead of shipping broken ML models.
- **`v3.3` — JS/TS Cross-File Taint & Offline OSV Updater:**
  - Added `codeshield/taint_js.py` (`CWE-94/78/89/79`, parameterized SQL & `escapeHtml` sanitizer aware), wired into `codeshield/scanner.py` with `codeshield/tests/test_v3_3_taint_js.py` (4/4 PASS in CI).
  - Added `scripts/update_offline_osv.py` to refresh `data/offline_osv.json` for `PyPI`, `npm`, and `Maven`.
- **`v3.4.0` — Multi-Language ONNX Routing, Version Sync & Repo Hygiene:**
  - Wired language-specific threshold loading (`config/thresholds.json`) into `codeshield/model_onnx.py` and optional Java INT8 ONNX routing (`models/qwen_v3_2_java_onnx/`) into `codeshield/scanner.py`.
  - Synced `pyproject.toml`, `codeshield/__init__.py` (`3.4.0`, `rules-v3.4`), added root MIT `LICENSE`, and populated `.env.example`.

### Production Scope (Honest Summary)
- **ML (`Qwen2.5-Coder-1.5B` `MatMulNBits` INT8 ONNX):** **`c_cpp`** (`PrimeVul`, `PR-AUC=0.1715`, `ROC-AUC=0.8662`, `FPR=2.32%`) and **`java`** (`MegaVul`, `PR-AUC=0.4908`, `ROC-AUC=0.9010`, `FPR=1.90%`).
- **Python & JS/TS:** deterministic rules + cross-file AST/regex taint tracing + redacted secrets + dependency checks.

### Known Follow-Ups (Future v4)
- Clean, diverse, imbalanced Python & JS/TS CVE datasets (500+ repos, zero repo overlap) for future ML retraining.
- Standalone wheel decoupling (`sys.path` removal), VS Code/LSP extension, and optional INT4 `MatMulNBits` CPU benchmark.
- PHP static DDL `mysqli_query` tuning (`DVWA`) and `OWASP Juice Shop` benchmark.

---

## CodeShield v3.1.1 — C/C++ Fixes, Clean-C Validation, Tree-sitter & CI
**Git tag:** [`v3.1.1`](https://github.com/Sia3136/CodeShieldAI/releases/new?tag=v3.1.1) · **Date:** 2026-12-22

### Highlights
- **GitHub Releases published** for [`v1.0.0`](https://github.com/Sia3136/CodeShieldAI/releases/tag/v1.0.0) and [`v2.8.0`](https://github.com/Sia3136/CodeShieldAI/releases/tag/v2.8.0) (Complete CodeShield v2 Release).
- **C/C++ false positives cleared:**
  - `codeshield/gates.py`: skipped `target/` and `.d` depfiles (**`6 → 0`** DVCP FPs, `44.22s → 3.69s`, **`12×` faster**).
  - `backend/hybrid_detection.py`: ignored `const char[]` literal `printf(fmt, ...)`, safe `= NULL` pointer init, constant / numeric-`#define` `malloc(...)`, and `if (ptr == NULL) ... return` guarded `CWE-416` (`vulnserver`: **`3 → 0` FPs**; `vulnerable-c-and-cpp`: **`1 → 0` FPs**; `dvcp_patched.c`: **`11 → 1` genuine residual `CWE-190`**).
- **C/C++ detection & fix-template expansion (`_scan_cpp`, `ml/scan_cache.py`, `codeshield/fixes.py`):**
  - Added `CWE-190` (`malloc`/`realloc` overflow/underflow), `CWE-787` (unbounded `memcpy`/`memmove`), `CWE-415` (double-free), `CWE-416` (post-free access), `CWE-369` (unchecked struct/ptr division), `CWE-674` (unconditional self-recursion), and `CWE-400` (unbounded `do { malloc } while(ptr)` loop).
  - Added matching remediation templates for `CWE-190/369/400/401/415/416/476/674/787` and expanded `CWE-120`.
- **Clean C, PHP & ML ablation validation:**
  - `antirez/sds` (clean real-world C library): **`PASS`, `0` findings**, `0.46s`.
  - `DVWA` (PHP): **`BLOCK`, `94` findings**, `17.19s` (caught SQLi + `eval()`, flagged noisy static DDL `mysqli_query` as future tuning item).
  - Tree-sitter function-level & comment-stripped ML ablation (`T=1.35`): `dvcp.c:ProcessImage` jumped `0.4211 → 0.7658` raw (`0.6680` no-comments); `dvcp_patched.c:ProcessImage` `0.7899` raw (`0.6745` no-comments); `vulnserver.c:ConnectionHandler` held at **`0.8543`** both; `program3.c:main` `0.8451` raw (`0.6829` no-comments).
- **Tree-sitter, CI & repo hygiene:**
  - Installed `tree-sitter`, `tree-sitter-c`, `tree-sitter-cpp`; added explicit whole-file fallback warning in `codeshield/scanner.py`.
  - Added `codeshield/tests/test_v3_1_rules.py`, `.github/workflows/codeshield-tests.yml`, and unchanged-results timestamp guard in `ml/eval_v2_8.py`.
  - Moved `guidelines/Guidelines.md` → `docs/Guidelines.md` and `pygoat_report.pdf` → gitignored `reports/samples/`.

---

## CodeShield v3.1.0 — Real-Repo Benchmarks & Rule Tuning
**Git tag:** [`v3.1.0`](https://github.com/Sia3136/CodeShieldAI/releases/new?tag=v3.1.0) · **Commit:** `6e671f4` · **Date:** 2026-12-22

### Highlights
- **Real-repo noise reduction (100% offline):**
  - **PyGoat** (`451` files): `47 → 18` findings (**`-62%`**), `17.79s → 3.01s` (**`5.9×` faster**). Preserved Docker socket mounts (`CWE-284`), redacted AWS key (`AKIA****CDEF`), `pickle.loads` (`CWE-502`), and 4 `python-taint` flows.
  - **NodeGoat** (`97 → 86` files): `43 → 8` findings (**`-81%`**), `6.85s → 1.30s` (**`5.3×` faster**). All 8 remaining hits are real and redacted (`eval(req.body.*)`, `server.key`, `cookieSecret`, `zapApiKey`, test password).
- **Fixes shipped:**
  - Skipped `vendor/` and `*.min.{js,css,map}` assets in `codeshield/gates.py`.
  - Excluded prose/markup/CSS/notebooks (`.md`, `.rst`, `.html`, `.htm`, `.css`, `.ipynb`) from code rules while keeping secret scanning active on all files.
  - Excluded static `require("../...")` / CSS `url("../...")` / `import` from `CWE-22`, and SQL/Jinja placeholders from `CWE-312` and `CS-SEC-ASSIGN`.
  - Redacted `RULE-CWE-312` snippets so plaintext secrets are never printed.
  - Fail-closed `--repo` validation (`996e83c`) — exits with code `2` instead of reporting `PASS` with `0` files when a path does not exist.
- **Pre-fix C/C++ baselines logged** (`Damn_Vulnerable_C_Program`, `vulnserver`, `vulnerable-c-and-cpp`) — remaining C/C++ rule, fix-template, FP, Tree-sitter, and ML length-bias items are scheduled in [plan.md](plan.md#codeshield-v3-next-roadmap-planned).

---

## CodeShield v2.8.0 — Complete CodeShield v2 Release
**Git tag:** [`v2.8.0`](https://github.com/Sia3136/CodeShieldAI/releases/new?tag=v2.8.0) · **Commit:** `345b523` · **Milestones included:** `v2.0.0` → `v2.8.0` · **Date:** 2026-12-22

> **Headline:** Complete transformation from a balanced-split academic web demo (`v1.0.0`) into a **leak-free, calibrated, offline-first developer security scanner** powered by a quantized fine-tuned `Qwen2.5-Coder-1.5B` (`MatMulNBits` INT8 ONNX), deterministic multi-language rules, Git hooks, SARIF/PDF reporting, PR-gating GitHub Action, and Python cross-file taint tracing.

### Version-by-Version Milestones
- **`v2.0.0` (`ee2a11d`) — Audit & PrimeVul Baseline:** Audited `data/v1_merged` (`523,956` rows), uncovered `15,718` train duplicates, `1,997` global label conflicts, cross-split leakage (`train∩valid=3,608`, `train∩test=3,636`, `valid∩test=542`), and `44.89%` of samples exceeding `256` tokens. Re-evaluated v1 CodeBERT & GraphCodeBERT on official imbalanced PrimeVul splits (`FPR 41.7%–48.2%`, `PR-AUC 0.114–0.131`).
- **`v2.1.0` (`087434b`) — Clean Versioned Dataset:** Built `data/primevul_clean_v2_1/` (`train`: `19,448` [1:3], `valid`: `23,948` [2.48% vuln], `test`: `24,788` [2.21% vuln]) with `0` duplicates, `0` conflicts, and `0` cross-split overlap.
- **`v2.2.0` (`9ec029d`) — Longer Context:** Added Tree-sitter function parsing (`ml/parser_treesitter.py`) and sliding-window chunking (`ml/windowing.py`, zero silent truncation). Showed single-window full context cuts FPR sharply (`257–512` tok: `-11.3` pts on GraphCodeBERT) while max-pooling noisy models amplifies FPs on long functions.
- **`v2.3.0` (`7b6d807`–`53e4899`) — First Qwen Fine-Tune:** Fine-tuned `Qwen/Qwen2.5-Coder-1.5B` (base) with LoRA (`r=16, alpha=32, dropout=0.05`, `q/k/v/o_proj`, trainable `score` head = `4.36M` params) on Kaggle **GPU T4 x2** (`2,048`-token windows, `256` overlap). Cut `valid` FPR `4.6×` (`42.37% → 9.27%`) and raised `PR-AUC` `+27%` (`0.1313 → 0.1671`).
- **`v2.4.0` (`17efef0`) — Calibration, Ratio Sweep & Final Unbiased Test:** Swept `1:1`, `1:3`, `1:5` ratios + paired-only ranking loss. Winner **`v2.4.2` (`1:5`, `pos_weight=1.0`, `--length-grouped`)** calibrated on `valid` (`T=1.3500`, default warn `t=0.7450`, strict `t=0.8200`) and evaluated **once** on unseen `test.jsonl`.
- **`v2.5.0` (`c49ecbd`) — Quantization & Speed:** Exported winning adapter to **`MatMulNBits` INT8 weight-only ONNX** (`2,300.6 MB` disk, `2,584.2 MB` peak RAM, `11.57s` Kaggle CPU load, **`Spearman r = 0.9991`**, mean prob diff `0.0030`). Added SQLite hash cache (`0.036 ms/fn` lookup) and keyword-gated rules (skipping `98.2%` of rule categories).
- **`v2.6.0` (`dbf4857`) — Offline CLI & Git Hooks:** Shipped `codeshield/` package (`init`, `scan --staged | --range | --all`, `suppress`, `history`) reading staged Git blobs (`git show :path`), redacted secret scanning (+ optional `gitleaks`), binary/Zip-Slip/symlink gates, offline dependency checks, SQLite local store, and terminal/JSON/SARIF 2.1.0/PDF 1.4 reports. All 5 offline test suites PASS.
- **`v2.7.0` (`0a0f8b2`) — CI/CD & Web App:** Added `.github/workflows/codeshield-pr.yml` (PR diff gate, optional SARIF upload, self-hosted runner support), updated dashboard comparison chart with real PrimeVul `test.jsonl` metrics, added `docs/self-hosting.md`, and passed simulated PR test (`codeshield/tests/test_v2_7_pr_scan.py`).
- **`v2.8.0` (`345b523`) — Multi-Language & Multi-File Taint:** Added AST cross-file Python call-graph + taint tracer (`codeshield/taint_python.py`, 3/3 scenarios PASS), `ml/prepare_multilang.py`, `config/thresholds.json`, manually reviewed 12-snippet AI-generated benchmark (`F1 = 1.0000` across C/C++, Python, JS after fixing `jwt.verify` `algorithms: ['none']` regex).

### Key Benchmark Results (Unseen PrimeVul `test.jsonl` — `24,788` fn, `549` vuln)

| Model | Threshold | Precision | Recall | F1 | PR-AUC | ROC-AUC | FPR |
|---|---:|---:|---:|---:|---:|---:|---:|
| CodeBERT (`v2.0` baseline) | 0.8500 | 0.0444 | 0.9672 | 0.0849 | 0.1163 | — | 47.13% |
| GraphCodeBERT (`v2.0` baseline) | 0.8500 | 0.0490 | 0.9490 | 0.0931 | 0.1141 | — | 41.74% |
| Qwen2.5-Coder-1.5B (`v2.4.2`, Best-F1 lock) | 0.7450 | 0.1877 | 0.3443 | 0.2429 | **0.1715** | **0.8662** | 3.37% |
| **Qwen2.5-Coder-1.5B (`v2.4.2`, FPR≤2% lock)** | **0.8200** | **0.2170** | 0.2842 | **0.2461** | **0.1715** | **0.8662** | **2.32%** |

### Rejected Experiments (Kept Transparently)
- **`v2.4.1` paired-only ranking loss:** catastrophic forgetting of ordinary safe code (`PR-AUC 0.1672 → 0.0413`, `FPR 42.39%`).
- **`v2.4.3` `1:1` safe:vuln ratio:** too few safe functions (`PR-AUC = 0.1173`, `FPR = 21.07%` at Epoch 1).
- **`v2.5` naive dynamic `QInt8`:** accuracy collapsed (`Spearman r = 0.1814`).

### Quickstart
```bash
pip install -e .
codeshield init
python -m codeshield scan --repo . --staged
python -m codeshield scan --repo . --all --use-model --strict --format sarif
```

### Known Limitations (at v2.8.0)
- Fine-tuned ML model covers **C/C++ only** (Python/JS use rules + Python cross-file taint until `v3.2`).
- Offline `1.5B` CPU inference is slow on large full-repo scans (`~10s/fn` uncached on 512 tok); prefer `--staged`/`--range` with SQLite caching.
- No auto-patch generation (remediation uses CWE templates), local hooks can be bypassed, and a clean scan does not guarantee zero vulnerabilities.
- Large weights (`models/`) and datasets (`data/`) are excluded from Git by design.

---

## CodeShield v1.0.0 — Initial Web Platform & Hybrid ML Baseline
**Git tag:** [`v1.0.0`](https://github.com/Sia3136/CodeShieldAI/releases/new?tag=v1.0.0) · **Commit:** `8178193` · **Date:** 2026-05-14 *(tagged 2026-12-18 before v2.0)*

### Highlights
- **Full-stack vulnerability scanner web application:**
  - **Backend (`backend/`):** FastAPI service combining fine-tuned `microsoft/codebert-base` and `microsoft/graphcodebert-base` (`max_length=256`, `threshold=0.85`, hosted on Hugging Face Spaces `Sia3136/codeshield-backend`) with a rule-based hybrid detection engine (`backend/hybrid_detection.py`), repository URL scanning (`backend/repo_scanner.py`), OAuth/JWT auth (`GitHub` + `Google`), and MongoDB-backed user-isolated scan history.
  - **Frontend (`frontend/`):** React dashboard with file upload, repo URL scanning, findings breakdown, scan history (IST timezone display), and model comparison view.
- **Initial self-reported evaluation** *(pre-audit, balanced/leaky 10k splits — superseded by `v2.0.0` PrimeVul benchmark)*:
  - CodeBERT: val F1 `0.7155`, precision `0.5791`, recall `0.9362`, FPR `47.98%`
  - GraphCodeBERT: val F1 `0.7288`, precision `0.6001`, recall `0.9279`, FPR `43.60%`
- **Known v1 limitations (resolved in v2):**
  - Training/validation/test splits contained duplicates, label conflicts, and cross-split leakage (discovered in `v2.0.0`).
  - `256`-token hard truncation silently dropped tail code on `44.89%` of samples.
  - Cloud-only architecture (Hugging Face Spaces + MongoDB Atlas), no offline CLI, no Git hooks, and no SARIF/PR gate.
