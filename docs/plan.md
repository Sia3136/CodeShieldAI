# CodeShield v2: version-wise plan

> **Current Status:** `v1.0.0` ✅ · `v2.0.0`–`v2.8.0` ✅ · `v3.1.0`–`v3.4.0` ✅ · `v4.5.0` ✅ (Release live) · **`v5.1`–`v5.2` ✅ All Code Complete (11/11 CI suites: Docker/Caddy, `fly.toml`, Modal worker, `action.yml`, SHA256SUMS, weekly OSV cron, PyPI OIDC, SSRF/rate-limit, async `JobManager`, Postgres/SQLite storage, Sentry hook, `/metrics`).** See [logs.md](logs.md), [CHANGELOG.md](CHANGELOG.md), [docs/LIMITATIONS.md](docs/LIMITATIONS.md), and `reports/`.

## The product

**Goal:** an offline scanner that finds secrets and vulnerable code before it leaves a developer's machine, built around a model you fine-tuned and measured.

**How it works**
1. **File gate:** skips unsafe paths and flags binaries.
2. **Secret scan:** checks known key patterns and high-entropy strings.
3. **Parser:** splits changed files into functions with line numbers.
4. **Rules:** flag exact risky lines.
5. **Model:** scores each function.
6. **Dependency check:** looks up packages in offline lists.
7. **Decision:** block, warn or pass.
8. **Report:** file, lines, severity, reason and suggested fix.

**Decision policy:** block on confirmed secret patterns and critical rule hits. Model-only findings warn until their false-positive rate is acceptable. A low model score never cancels a critical rule hit.

## 2.0: Audit and baseline
**Do**
- Freeze the current code with a Git tag.
- Count duplicates, conflicting labels, languages, class balance and token lengths in your 50k samples.
- Evaluate CodeBERT and GraphCodeBERT on PrimeVul, downloaded from its official repository.
- Record precision, recall, F1, PR-AUC, false-positive rate, scan time and memory.

**Done when:** one script reproduces the results table.

## 2.1: Clean data
**Do**
- Normalize whitespace, hash every function and remove duplicates.
- Remove training samples that also appear in validation or test.
- Keep PrimeVul's chronological splits.
- Train on all 5,574 vulnerable functions and three times as many safe ones.
- Leave validation and test imbalanced, as real code is.

**Done when:** there is no exact overlap between splits, and the dataset is versioned.

## 2.2: Longer context
**Do**
- Parse functions with Tree-sitter.
- For CodeBERT models, use 512-token windows with 128 overlap.
- For Qwen, use 2,048-token windows with 256 overlap, then try 4,096.
- Combine window scores with max pooling.
- Map every window back to its file and lines.

**Done when:** no code is silently truncated, and results are compared by function length.

## 2.3: First fine-tune
**Model:** Qwen2.5-Coder-1.5B (base, not Instruct) with a two-class head. It is code-trained, handles long input and is small enough for a T4.

**Setup on Kaggle**
1. Create a notebook, choose **GPU T4 x2** and turn internet on for downloads.
2. Run `pip install -U transformers peft accelerate datasets scikit-learn`.
3. Attach your cleaned data as a private dataset.
4. Tokenize in a CPU session and save the result.
5. Train with `accelerate launch --multi_gpu --num_processes 2 --mixed_precision fp16 train.py` (you write `train.py` in this step).

**Settings to start with**

| Setting | Value |
|---|---|
| LoRA rank / alpha / dropout | 16 / 32 / 0.05 |
| Target modules | `q_proj`, `k_proj`, `v_proj`, `o_proj` |
| Learning rate | 2e-4 |
| Batch per GPU / accumulation | 2 / 4 (16 in total) |
| Memory and loss | Gradient checkpointing, weighted cross-entropy |
| Epochs | Up to 3, with early stopping |

Set the padding token. If class weights and downsampling together cause too many alarms, reduce the weight.

**Order:** overfit 50 samples, then train on 5,000, then about 22,300.

**Checkpoints:** save the adapter, classification head, optimizer, scheduler and step. Save the notebook version or upload the checkpoint privately so the next session can resume.

**Done when:** it beats the 2.2 baseline on validation.

## 2.4: Better accuracy
Run one experiment at a time:
1. Safe-to-vulnerable ratios of 1:1, 1:3 and 1:5.
2. Ranking loss on vulnerable and patched pairs.
3. Hard safe examples that the model wrongly flags in training data.
4. Extra cleaned data.
5. CWE type as a second head.
6. A 4B model, only if GPU quota allows.

Then calibrate with temperature scaling and choose the threshold on validation data.

**Done when:** gains hold across three seeds. Use the test set only for the final comparison.

## 2.5: Quantize and speed up
**Do**
- Merge the LoRA adapter into the base model.
- Export to ONNX and try 8-bit on CPU. Treat 4-bit as experimental.
- Scan only changed functions.
- Cache results using a hash of the code, model version and rules version.
- Run rules only when their keywords appear.
- Set a time limit, and report anything left unscanned.

**Done when:** you have compared accuracy, time and RAM before and after on a real laptop.

## 2.6: Offline product and Git hooks
**Features**
- **Secrets:** Gitleaks, with values redacted in output.
- **Dependencies:** offline OSV data, plus package-name lists to catch invented packages.
- **Fixes:** templates by CWE, applied by the developer and then rescanned.
- **Binaries:** file signatures, ClamAV and YARA; never execute them.
- **Archives:** block path traversal and symlink escapes; limit size and depth.
- **Reports:** terminal, JSON, SARIF and PDF.
- **Feedback:** suppress a false alarm with a written reason.

**Target commands** (to be built; these don't exist yet)
- `codeshield init` installs the hooks.
- `codeshield scan --staged` checks before commit.
- `codeshield scan --range <base>..<head>` checks before push.
- `codeshield scan --all` runs a full repo scan.

The commit hook must read the **staged** content, not just the file on disk. Run secrets there, and the slower model before push.

**Privacy:** download models and databases in advance, send no telemetry, and delete temporary files. Offline reports and history stay in SQLite rather than MongoDB Atlas.

**Done when:** every command works with the network disconnected.

## 2.7: CI/CD and web app
- A GitHub Action scans pull request changes and publishes SARIF, where the repository supports code scanning.
- Give it read access to contents, plus `security-events: write` only for SARIF upload.
- Private companies can use a self-hosted runner. Uploaded reports still go to GitHub, so make upload optional.
- Keep your dashboard, repo URL scan, file upload and model comparison. Self-host them for private code.

**Done when:** a test pull request with planted flaws is correctly reported.

## 2.8: Python, JavaScript and multi-file bugs
- Add Python using PyVul, then JavaScript using JsVul, after checking labels and licenses.
- Give each language its own test set and threshold.
- Test on a small, manually reviewed set of AI-generated code.
- Add call graphs and source-to-sink tracing, starting with one language.

**Done when:** each supported language and multi-file case has reported results.

## Limitations
- A clean scan does not prove code is safe.
- Until `3.2`, model accuracy claims cover **C/C++ only** (Python/JS rely on deterministic rules + Python taint).
- A 1.5B model is slow on CPU even when quantized (`10s/fn` on 512 tok in Kaggle CPU benchmark; `24–95s` load and `61.2s` for 2-window `vulnserver.c` locally).
- Model scores don't identify exact lines or auto-generate code patches (remediation uses CWE templates only).
- Local Git hooks can be bypassed (`--no-verify`).
- Offline vulnerability and package data becomes stale without updates (and `data/offline_osv.json` isn't generated yet).
- Binary screening can miss new/unknown malware.
- Cross-file taint analysis misses some dynamic calls.
- Fine-tuning may fail to beat the baseline on new languages/datasets — report honestly.
- **ML length/complexity bias:** PrimeVul-trained Qwen catches complex multi-step C code (`vulnserver.c=0.8633`, `program3.c=0.8330`) but under-scores tiny unsafe wrappers (`Function1()=0.0001`, `program4.c=0.0694`).
- **ML recall vs FPR trade-off:** At locked `t=0.7450`/`0.8200` (PrimeVul FPR ~2–3%), complex buggy files like `dvcp.c` (`0.4211`) and `imgRead_socket.c` (`0.3686`) still pass.
- **Comment contamination in benchmarks:** Bug-describing or commented-out `// ✅` fix blocks in demo repos can shift ML scores.
- **Whole-file fallback without Tree-sitter:** Without `tree-sitter`/`tree-sitter-c`/`tree-sitter-cpp` installed locally, `--use-model` scores whole files instead of individual functions.
- **Single-line regex limits & mislabeled extensions:** Multi-line C patterns (e.g., `malloc` + `memcpy` across lines) and C++ code inside `.c` files (`program4.c`) challenge line-based regex scanners.
- **Dataset licenses unverified:** PrimeVul, PyVul, and JsVul licenses still need explicit verification before any commercial/public redistribution.

---

## Known Errors, Bugs & Engineering Guardrails

### Open Errors / Gaps Mapped to v3 Versions
1. **Rule false positives (`→ v3.1`):** `target/` + `.d` depfiles (`6` DVCP hits), `printf(const char[])` (`2` vulnserver hits), `struct addrinfo *result = NULL` init (`1` vulnserver hit), constant-only `malloc(10 * sizeof(int))` (`1` vuln_cpp hit).
2. **C/C++ rule blind spots (`→ v3.1`):** `memcpy`/`memmove` bounds, `malloc` add/sub/non-const overflow, double-free / free-without-NULL, use-after-free, divide-by-zero, OOB pointer/index access, unbounded recursion, and resource/memory leaks.
3. **Missing C/C++ fix templates (`→ v3.1`):** `CWE-190`, `CWE-369`, `CWE-415`, `CWE-416`, `CWE-476`, `CWE-674`, `CWE-787` (plus `memcpy`/`memmove` in `CWE-120`).
4. **Silent whole-file fallback (`→ v3.1`):** `codeshield/scanner.py` silently falls back to `<full_snippet>` when `tree-sitter` is missing — should print an explicit warning.
5. **Timestamp-only diff churn (`→ v3.1`):** Re-running `ml/eval_v2_8.py` modifies `_Generated:` timestamps in `reports/v2_8_multilang_eval.{json,md}`.
6. **Prior shift / ECE drift & length bias (`→ v3.2`):** Temperature scaling raised ECE slightly (`v2.3`: `0.1144 → 0.1235`; `v2.4.2`: `0.0659 → 0.0815`) because train is 16.7%–25% vuln while valid/test is 2.2%–2.5%; PrimeVul-trained Qwen under-scores short unsafe C wrappers.
7. **Unverified dataset licenses (`→ v3.2`):** PrimeVul, PyVul, and JsVul licenses still need explicit verification before any commercial/public redistribution.
8. **Missing offline OSV snapshot (`→ v3.3`):** `data/offline_osv.json` isn't generated yet (need `scripts/update_offline_osv.py`).
9. **Version mismatch (`→ v3.4`):** `pyproject.toml` and `codeshield/__init__.py` still report `2.6.0` instead of `3.1.0` (and `RULES_VERSION` is still `rules-v2.6`).
10. **`sys.path` coupling (`→ v3.4`):** `codeshield/scanner.py` imports `backend/hybrid_detection.py` and `ml/` via `sys.path`, which breaks standalone wheel installation until extracted into the package.
11. **Remaining repo hygiene files (`→ v3.4`):** `.env.example` is `0` bytes and root `LICENSE` is missing. *(Done: `CHANGELOG.md` added; `guidelines/Guidelines.md` moved to `docs/Guidelines.md`; `pygoat_report.pdf` moved to gitignored `reports/samples/`.)*
12. **No automated CI unit-test workflow (`→ v3.1`):** add GitHub Actions workflow running `test_v2_6_offline.py`, `test_v2_7_pr_scan.py`, `test_v3_1_rules.py`, and `eval_v2_8.py` on push/PR.

### Solved v2 Pitfalls (Guardrails — Do Not Repeat in v3.2)
- **`fp16` AMP unscale error** (`ValueError: Attempting to unscale FP16 gradients`): keep trainable LoRA/`score` params in `fp32`, frozen base in `fp16`.
- **Read-only `/kaggle/input` crash** (`OSError: [Errno 30]`): always pass `keep_in_memory=True` on `.shuffle()`/`.select()`.
- **ONNX >2GB protobuf crash** (`EncodeError`): always use `use_external_data_format=True` and `--opset 18`.
- **Naive dynamic `QInt8` collapse** (`Spearman r=0.1814`): always export with `MatMulNBits` INT8 WO (`r=0.9991`).
- **Paired-only ranking loss forgetting** (`v2.4.1`: `PR-AUC 0.1672 → 0.0413`, `FPR 42.39%`): never train exclusively on balanced CVE pairs.
- **`1:1` class ratio FP flood** (`v2.4.3`: `FPR 21.07%`): start every new language from `1:5` (`pos_weight=1.0`).
- **Silent `PASS` on missing `--repo` path:** keep fail-closed check (`exit 2`, `996e83c`).

---

## CodeShield v3: Next Roadmap (Planned)

### 3.1: Real-Repo Benchmarks, C/C++ Fixes & Rule Tuning
- **Done (`v3.1.0` + `v3.1.1`):**
  - `PyGoat` (`47 → 18` hits) and `NodeGoat` (`43 → 8` hits); skipped `vendor/` & `*.min.*`; excluded docs/HTML/CSS/notebooks from code rules; redacted `RULE-CWE-312`; fail-closed `--repo` validation.
  - `codeshield/gates.py`: skipped `target/` and `.d` depfiles (`6 → 0` DVCP FPs, `44.22s → 3.69s`).
  - `backend/hybrid_detection.py` + `ml/scan_cache.py`: cleared `printf(const char[])`, `= NULL` init, and constant/numeric-macro `malloc(...)` FPs (`vulnserver`: `3 → 0` FPs; `vuln_cpp`: `1 → 0` FPs); added `CWE-190`, `CWE-787` (`memcpy`/`memmove`), `CWE-415`, `CWE-416`, `CWE-369`, `CWE-674`, and `CWE-400` (`dvcp.c`: `0 → 11` real hits; `antirez/sds` clean C lib: `0` FPs).
  - `codeshield/fixes.py`: added `CWE-190`, `369`, `400`, `401`, `415`, `416`, `476`, `674`, `787`, and expanded `CWE-120`.
  - Installed `tree-sitter`, `tree-sitter-c`, `tree-sitter-cpp` locally (verified AST function parsing) + added explicit whole-file fallback warning in `codeshield/scanner.py`.
  - Added `codeshield/tests/test_v3_1_rules.py`, `.github/workflows/codeshield-tests.yml`, and timestamp-churn guard in `ml/eval_v2_8.py`. All 4 offline test suites PASS.
  - Scanned `DVWA` (PHP, `94` hits, `BLOCK`, `17.19s`) and ran Tree-sitter function-level + comment-stripped ML ablation (`dvcp.c:ProcessImage` `0.4211 → 0.7658` raw / `0.6680` no-comments; `vulnserver.c:ConnectionHandler` `0.8543` both; `program3.c:main` `0.8451` raw / `0.6829` no-comments).
  - Refined `CWE-416` null-return guard (`dvcp_patched.c` down to `1` genuine residual `CWE-190` hit).
  - Published GitHub Releases for `v1.0.0` and `v2.8.0` (Complete v2 Release).
- **Deferred follow-ups (carry into `3.2`/`3.3`):**
  - Scan `OWASP Juice Shop` (JS/TS), an older real-world C/C++ CVE tag, tune static DDL `mysqli_query` PHP rule, and verify offline OSV + `gitleaks` end-to-end.

### 3.2: Multi-Language ML Models & Bias Fixes (C/C++, PyVul & JsVul)
- **Address C/C++ ML length/complexity bias:** keep deterministic rules guarding short unsafe calls, do not blindly lower the calibrated threshold, and test adding short vulnerable/patched C pairs in the next C/C++ retrain.
- Audit licenses and labels for **PyVul** (Python) and **JsVul** (JavaScript/TypeScript) — plus verify PrimeVul license status.
- Reuse `ml/prepare_multilang.py` and `ml/train_qwen_lora.py` (`1:5` ratio, `pos_weight=1.0`, `2,048` windows, `--length-grouped`, Kaggle T4 x2) with separate held-out test sets and calibrated thresholds in `config/thresholds.json`.
- Export winning adapters to `MatMulNBits` INT8 ONNX alongside the C/C++ model (`Spearman r >= 0.99`).

### 3.3: Expanded Cross-File Taint, Explainability & Offline DB Updater
- Extend AST call-graph + source-to-sink taint tracing from Python to **JavaScript/TypeScript** (using `tree-sitter-javascript` / `tree-sitter-typescript`) for Express/Fastify routes → controllers → sinks (`eval`, `child_process.exec`, raw SQL, `res.send` XSS).
- Add line-level explainability for ML-only warnings (`CWE-ML`): offline sliding-window peak lines + token attribution (Integrated Gradients / occlusion), plus strictly opt-in local Ollama / API patch explanation.
- Add `scripts/update_offline_osv.py` to refresh `data/offline_osv.json` cleanly for air-gapped teams.

### 3.4: Packaging, Hygiene & Developer Experience
- Sync version numbers (`pyproject.toml`, `codeshield/__init__.py`, `RULES_VERSION`) to the active release tag.
- Decouple `codeshield` from `backend/` & `ml/` `sys.path` imports so the wheel installs standalone (`python -m build`).
- Add `codeshield download-models` and `codeshield update-db` commands for one-step offline setup.
- Fill `.env.example` and add a root `LICENSE`. *(Done: `CHANGELOG.md` added for `v1.0.0`, `v2.8.0`, and `v3.1.0`.)*
- Add optional **VS Code extension / LSP wrapper** calling `codeshield scan` locally for inline editor diagnostics.
- Benchmark optional **INT4 (`MatMulNBits` 4-bit)** quantization vs INT8 (target `<3s/fn` CPU, keeping only if `Spearman r >= 0.95`).

---

## CodeShield v4.1 (Completed — `4.1.x`)
See the full actionable breakdown in [docs/archive/v4-plan.md](docs/archive/v4-plan.md) and benchmark results in [reports/v4_1_real_repo_eval.md](reports/v4_1_real_repo_eval.md):
- **`4.1.1` Bugs & schema (code DONE; OSV snapshot pending):** unified offline OSV schema (`deps.py` ↔ `update_offline_osv.py`), fixed `merge_and_export_onnx.py` metadata (`--language`/`--thresholds-json`), added `.tar`/`.tgz`/`.gz` archive gate (`inspect_tar_safe()`), inline `# codeshield: ignore` / `// codeshield: ignore` comments. *(Pending: generate real `data/offline_osv.json`.)*
- **`4.1.2` Real-repo FP tuning (DONE, verified in `task-1044`):** `express` (`60→50` all, `0 PASS` w/ `--skip-tests --skip-examples`), `vulnerable-node` (`24→23`), `DVWA` (PHP static DDL precedence fix in unit tests; re-clone pending), `cJSON` (`26` literal-source `strcpy` → `MEDIUM`/`WARN`), `flask` (CLI `os.environ` → `LOW`), `spring-petclinic` (`0 PASS`).
- **`4.1.3` Java & deps (DONE; local Java ONNX pending Kaggle download):** `tree-sitter-java` method/constructor parsing (`ml/parser_treesitter.py`, `scanner.py`); `deps.py` expanded (`pyproject.toml`, `pom.xml`, `build.gradle`, `go.mod`, `Cargo.toml`, `Gemfile`, `composer.json` + OSV `ranges`/`versions` + mtime cache); live `data/offline_osv.json` (`6.79 MB`) generated & verified. *(Pending: download `models/qwen_v3_2_java_onnx/` locally.)*
- **`4.1.4` Automation, Smart ML & Packaging (DONE):** non-blocking `pre-commit` default + opt-in `--with-push-ml`, local `vscode-extension/`, 2-stage `--smart-ml` (`64.8%–94.6%` skipped), unified `backend/app.py` (zero-stub PASS), `frontend/` (`vite build` PASS in `47.72s`), standalone wheel (`codeshield/_bundled/`, verified outside repo) + `download-models`/`update-db`.
- **`4.1.5` Future ML (Separate GPU Session):** diverse 500+ repo imbalanced Python/JS datasets + C/C++ short-function/comment-stripped retrain, gated by OOD `ROC-AUC >= 0.75`.
- **`4.1.6` Expanded Testing (DONE — 19 real repos):** `test_v4_1_regressions.py` + `test_v4_2_lang_rules.py` live in CI (6/6 suites PASS); verified across `DVWA`, `wrongsecrets`, `fastapi`, `axios`, `juice-shop`, `zlib v1.2.11`, `Vulnerable-Flask-App`, `WebGoat`, `govwa`, and `mini-redis`.

## CodeShield v4.2 (Completed — `v4.2.1`)
- **Done:** Go rules (`govwa`: `1 → 13` real hits, `0` FP on `Prepare`), Rust rules (`mini-redis`: `0` code/secret FPs + `6` live `crates.io` OSV), Java `CWE-89` SQLi (`WebGoat`: `0 → 2`), `CWE-312` + `static/js/libs/` cleanup (`WebGoat`: `334 → 58`, `CWE-312: 258 → 4`), `.adoc`/`src/it/`/`-min.js` gate fixes, `codeshield scan --history` (past-commit redacted secret audit), 5-ecosystem `offline_osv.json` (`9.58 MB`: `PyPI`/`npm`/`Maven`/`Go`/`crates.io`), synced `_bundled/`, all docs updated (`README.md`, `CHANGELOG.md`, `LIMITATIONS.md`, `logs.md`, `plan.md`), **6/6 CI suites PASS**.
- **Next optional (`v4.3` — DONE!):**
  - ✅ `tree-sitter-go` (`80` fns) & `tree-sitter-rust` (`149` fns) AST parsing (`parser_treesitter.py`, `_bundled/`, CI).
  - ✅ Cross-file Go taint (`codeshield/taint_go.py`, `stmt.QueryRow` prepared-statement fix).
  - ✅ Deep SSRF sinks (`taint_python.py`, `taint_js.py`) + `CWE-942` CORS, `CWE-1321` `Object.assign`, `CWE-1333` ReDoS + cleaned `fixes.py`.
  - ✅ `codeshield/tests/test_v4_3_ast_taint_rules.py` (**7/7 CI suites PASS**).
- **Next optional (`v4.4` — DONE!):**
  - ✅ Java Spring `@Query` & `JdbcTemplate` SQLi (`CWE-89`) + `CWE-862` IDOR/missing-auth route hints (Spring, FastAPI/Flask, Express) + `CWE-639`/`CWE-862` fix templates.
  - ✅ FP-triage reranker pipeline: `ml/build_fp_triage_dataset.py` generated leak-free `data/fp_triage_v4_4/` (`train=1,152`, `valid=869`, `test=727`, `9.8%–12.0%` TP on real imbalanced splits) + `notebooks/v4_4_fp_triage_t4x2.ipynb` (~15–25 min Kaggle T4 x2).
  - ✅ `codeshield/tests/test_v4_4_idor_and_orm.py` (**8/8 CI suites PASS**).
- **FP-Triage `0.5B` Reranker (TRAINED, EXPORTED & CALIBRATED!):** `9m 52s` on 1× T4 + `119.5s` CPU ONNX export (`907 MB` `MatMulNBits` INT8 in `models/fp_triage_v4_4_onnx/`, `6.3s` load, `2.42s/sample` at 8 threads). Calibrated default threshold **`0.425`** (`reports/v4_4_fp_triage_eval.md`): `valid recall=91.8% / FP red=34.3%`; unseen **`test ROC-AUC=0.6684, PR-AUC=0.3202 (2.7× random), recall=87.4% (76/87), FP red=28.0% (179/640)`**. Ready for **`v4.5.0`** GitHub Release!
- **`v4.5` (CPU-only upgrades — DONE!):**
  - ✅ Transitive lockfiles (`package-lock.json`, `poetry.lock`, `Cargo.lock`, `go.sum` in `deps.py`).
  - ✅ Deep IaC (exposed DB/admin ports, wildcard IAM `*`, Dockerfile `chmod 777`, `CWE-250`/`732` fixes).
  - ✅ Intra-file taint enabled in `--file` mode (VS Code on-save) + `--triage` reranker scaffold (`codeshield/triage.py`).
  - ✅ `codeshield/tests/test_v4_5_lockfiles_iac_triage.py` (**9/9 CI suites PASS**).
  - ✅ Version synced to **`4.5.0`** (`rules-v4.5`), standalone `.whl` verified outside repo, `ml/calibrate_fp_triage.py` added, live lockfile/SSRF verification passed (`NodeGoat` `77` transitive OSV + `5` malicious; `mini-redis` `Cargo.lock` `6 → 11` OSV; `pygoat` `5` `python-taint` + `75` OSV). **Published `v4.5.0` GitHub Release!**

---

## CodeShield v5.0 — Production Infrastructure, Distribution & Security Hardening Plan

> **Architecture principle:** Keep **offline local CLI / Git hooks / VS Code / CI** as the primary product for developers (zero data leaves the machine, SQLite local store), while running a **lean split-tier hosted backend** for web demos, model comparisons, and team dashboards without paying 24/7 for idle `5.7 GB` ONNX RAM.

### 5.1 — Hosting & Compute Split (`Fly.io` + `Modal` + Offline Install)
| Component | Use Case in CodeShield | Why We Use It Here | Leaner Alternative / Notes |
|---|---|---|---|
| **Offline Installation** (`pip` / `.whl` / `vscode-extension`) | Developers run `codeshield init` & `codeshield scan` 100% locally on laptops and private CI runners. | Security-conscious teams refuse to upload proprietary source code to third-party servers. | Primary distribution path; zero cloud cost. |
| **Fly.io** (`512 MB–1 GB` always-on FastAPI) | Hosts `backend/app.py` for instant deterministic scans (rules, secrets, 5-eco OSV, Python/JS/Go taint, auth, scan history). | Eliminates Hugging Face Spaces' 60–90s cold-start timeouts so the Vercel web app feels instant (`<500ms`). | **Railway** (simpler UI, slightly higher RAM cost) or **Hetzner VPS** (`$7–15/mo` if hosting all ONNX models on one box). |
| **Modal** (Serverless ML worker) | Runs heavy `Qwen2.5-Coder-1.5B` (`c_cpp` `2.41 GB`, `java` `2.41 GB`) and `0.5B` FP-triage (`0.91 GB`) inference on demand. | Scales to zero when idle (pay per second of scan) while mounting a persistent model volume so we don't pay `$40+/mo` for an 8 GB RAM container 24/7. | **RunPod Serverless** / **Beam**, or skip serverless and put everything on one **8–16 GB Hetzner VPS** if traffic is steady. |
| **Caddy** *(Self-hosted VPS only)* | Automatic HTTPS/TLS termination & reverse proxy in front of FastAPI (`docker-compose.yml`). | 5-line config with automatic Let's Encrypt certs for teams self-hosting CodeShield on an internal VM or raw VPS. | **Skip Caddy on Fly.io / Railway** — their edge proxy already terminates TLS automatically (adding Caddy inside Fly is redundant). |

### 5.2 — Packaging, Distribution & Supply-Chain Trust
| Component | Use Case in CodeShield | Why We Use It Here | Leaner Alternative / Notes |
|---|---|---|---|
| **PyPI Package** (`pip install codeshield-ai`) | One-command install of the `codeshield` CLI across Windows/macOS/Linux + `pipx run`. | Removes manual `.whl` downloads and makes pre-commit / CI setup 1 line. | Publish via GitHub Actions **Trusted Publishing (OIDC)** (no long-lived PyPI API tokens). |
| **Docker Image** (`ghcr.io/sia3136/codeshield`) | Containerized CLI (`docker run --rm -v $PWD:/repo ...`) and reproducible `backend` deploy image. | Zero local Python / `tree-sitter` / compiler issues on any CI system (GitLab, Jenkins, Bitbucket, GitHub). | Multi-stage `python:3.11-slim` image (`<250 MB` without ONNX weights; optional `-ml` tag or runtime `download-models`). |
| **GitHub Action Wrapper** (`action.yml`) | `uses: Sia3136/CodeShieldAI@v5` in any repo's `.github/workflows/`. | Cuts user CI integration to 3 lines of YAML with built-in SARIF upload to the GitHub Security tab. | High-ROI addition alongside Docker & PyPI. |
| **Pre-built `SHA256SUMS` (& Cosign)** | Cryptographic checksums verified by `codeshield download-models`, `update-db`, and release wheels. | A security scanner **must not** blindly load unverified `.onnx` / `.whl` / `offline_osv.json` binaries (prevents MITM / tampered mirror attacks). | Start with strict `SHA256SUMS` verification in `cli.py`; add `cosign` keyless signing later. |
| **Scheduled `offline_osv.json` Action** (weekly cron) | GitHub Action cron (`0 3 * * 1`) runs `scripts/update_offline_osv.py` across `PyPI`, `npm`, `Maven`, `Go`, `crates.io` and uploads the fresh snapshot + SHA256 to a `db-latest` release tag. | Keeps offline users protected against **newly disclosed CVEs** via `codeshield update-db` with zero manual maintenance. | Completely free on GitHub Actions public repos. |

### 5.3 — Abuse Prevention, Async Queues & Sandboxing (Web API Security)
| Component | Use Case in CodeShield | Why We Use It Here | Leaner Alternative / Notes |
|---|---|---|---|
| **Cloudflare + Rate Limits + Repo/File Caps** | Edge WAF/DDoS shield in front of the API + strict caps (`slowapi` per-IP/token rate limit, max payload `1 MB`, max repo clone size `50 MB`, `--depth 1`, file count & timeout caps). | **What it protects against:** (1) DDoS / bot floods racking up Modal/Fly bills, (2) **zip-bombs / 10 GB monorepo clones** exhausting disk & RAM, (3) regex/AST CPU exhaustion. | Cloudflare Free plan + `slowapi` (backed by Redis or in-memory) covers 99% of abuse at `$0`. |
| **SSRF & Git Clone Hardening** | Allowlist `https://github.com/` / `gitlab.com/`, disable Git hooks/LFS/submodules (`--no-recurse-submodules`, `GIT_TERMINAL_PROMPT=0`), block private/link-local IPs (`127.0.0.1`, `169.254.169.254`, `10.0.0.0/8`). | `/scan/repository` clones user-supplied URLs — without URL/IP validation and disabled Git hooks, an attacker can probe cloud metadata (SSRF) or trigger RCE via malicious Git smudge/submodule configs. | Mandatory before exposing `/scan/repository` publicly. |
| **Worker Sandboxing** | Run untrusted repo clones & scans inside isolated ephemeral containers/subprocesses (`--network=none` after clone, read-only rootfs, CPU/RAM `ulimit`, non-root user, auto-wiped `tmpfs`). | Even though CodeShield does static analysis (never executes target code), native parsers (`tree-sitter`, `onnxruntime`, `git`) parse untrusted bytes — containment prevents container escape or cross-tenant data leaks. | Modal sandboxes / Fly ephemeral Machines provide VM-level isolation out of the box. |
| **Task Queue (`Arq` / `Celery` + `Redis`)** | Decouples `/scan/repository` and `/scan/compare` into `POST → job_id` + `GET /jobs/{id}` polling/SSE instead of blocking an HTTP worker for 30–120s. | Synchronous HTTP threads time out at Cloudflare/proxies (`30–100s`) and crash under 5 concurrent repo scans. Queue workers cap concurrency (`1–2` scans at a time) so RAM stays predictable. | **Prefer `Arq` + Upstash/Fly Redis over `Celery`** — `Arq` is async-native for FastAPI and ~10× lighter to configure than Celery; upgrade to Celery only if multi-queue routing grows complex. |

### 5.4 — Dual Storage (`SQLite` + `Postgres`) & Observability
| Component | Use Case in CodeShield | Why We Use It Here | Leaner Alternative / Notes |
|---|---|---|---|
| **SQLite (Local CLI) + Postgres (Hosted Web)** | Keep **SQLite** (`.codeshield/history.sqlite` & `scan_cache.sqlite`) for offline CLI/VS Code; use **Postgres** (replacing or alongside MongoDB) for hosted users, orgs, scan jobs, and audit logs. | SQLite needs zero setup on developer laptops, while Postgres handles concurrent multi-user writes, relational job/finding queries, and row-level org isolation cleanly in production. | **Note:** `backend/` currently uses MongoDB (`pymongo`) for user/history auth — either migrate hosted state cleanly to **Neon/Supabase Postgres** (`SQLAlchemy`/`asyncpg`) so we don't run *three* DB engines, or keep Mongo until ready to consolidate. |
| **Sentry + Prometheus / Grafana Cloud** | **Sentry** captures unhandled Python/React exceptions & slow traces; **Prometheus metrics** (`/metrics`: scan duration, queue depth, OOM/timeouts, FP-triage latency, rule hit rates) visualize in **Grafana**. | Without metrics and crash alerts, silent scanner regressions, runaway queue backlogs, or broken OSV updates go unnoticed in production. | Use **Sentry Free + Grafana Cloud Free** (scrape `/metrics` or push OpenTelemetry) — **do not** self-host heavy Prometheus/Grafana containers on your small Fly.io app box. |

### 5.5 — Phased Rollout Status
1. **✅ Phase 1 (`v5.1` — DONE!):**
   - Multi-stage non-root `Dockerfile` (`cli` & `backend` targets) + `.dockerignore` + self-hosted `docker-compose.yml` & optional `Caddyfile` (`--profile tls`).
   - Reusable GitHub Action wrapper `action.yml` (`uses: Sia3136/CodeShieldAI@main`).
   - Supply-chain `SHA256SUMS` generation & strict verification in `codeshield download-models` (`--write-sha256` / `--verify-sha256`) and `codeshield update-db` (`--from-release` / `--expected-sha256`).
   - Weekly `offline_osv.json` GitHub Action cron (`.github/workflows/update-offline-osv.yml` → `db-latest` release asset + `.sha256`) & PyPI OIDC Trusted Publishing workflow (`.github/workflows/publish-pypi.yml`).
2. **✅ Phase 2a (`v5.1` API Security & Prometheus Metrics — DONE!):**
   - Fixed SSRF, DNS-rebinding, Git option/hook injection, oversized-clone disk exhaustion (`50 MB` cap), and **plaintext `access_token` log leak** in `backend/repo_scanner.py`.
   - Added sliding-window per-IP rate limiting (`429`), `512 KB` snippet cap (`413`), `/health`, and `/metrics` (Prometheus exposition for Grafana Cloud) in `backend/app.py`.
   - Added `codeshield/tests/test_v5_1_supply_chain_and_ssrf.py` (**10/10 offline CI suites PASS**).
3. **✅ Phase 2b & 3 (`v5.2` — DONE!):**
   - `fly.toml` (Fly.io deterministic backend, `1 GB` RAM, `/health` check) + `backend/modal_worker.py` (scale-to-zero Modal ONNX worker for `c_cpp`, `java`, `fp_triage` on persistent `/models` volume).
   - `backend/jobs.py` (`POST /scan/repository/async` + `GET /jobs/{job_id}`, bounded concurrency, optional `REDIS_URL` with in-memory TTL fallback).
   - `backend/storage.py` (SQLAlchemy 2.x supporting `DATABASE_URL` Postgres or local SQLite) + optional `SENTRY_DSN` hook in `backend/app.py`.
   - `codeshield/tests/test_v5_2_cloud_and_jobs.py` (**11/11 offline CI suites PASS**). *(Actual cloud account deploy `fly deploy` / `modal deploy` happens whenever you choose to publish live.)*

---

## CodeShield v5.3–v6.0 — Scale, Precision, Streaming History & Next Model Evaluation

- **✅ `v5.3` (DONE, `d58ae44`):** Smart `>5 MB` peek + `1 MB` overlapping chunk stream (`4 KB` overlap, exact lines), unlimited local `--timeout 0` (Fly.io stays `120s`), SQLite `file_scan_cache` (`6.96×–30.08×` warm speedup), `--workers`, `--no-cache`, `--progress` (**12/12 CI**).
- **✅ `v5.4` (DONE, `7f69862`):** `--skip-tests` skips colocated `*_test.go`/`test_*.py`/`*_test.py`/`*_test.rs`/`benches/` (`cobra: 4 → PASS 0`, `logrus: 8 → WARN 4 / 0 BLOCK`, `gin: 17 → 3`); `offline-osv` skips `295` dup/withdrawn & downgrades `239` open-ended ranges to `LOW`; bounded C89 numeric `sprintf` downgraded (`cJSON: 19 → 15 BLOCK`); `CWE-502` `pickle` guidance clarified (`safetensors`/`ONNX`); `RULES_VERSION = "rules-v5.4"` (**13/13 CI**).
- **✅ `v5.5` (DONE, `450e86a`):** Streaming `git log --all --no-merges --no-textconv --no-ext-diff -p -U0 --diff-filter=AM`, SQLite `history_scan_state` incremental checkpoint (`0.28–0.35s`), `(rule_id, sha256)` dedup, `still_in_head`, shallow-clone warning, `--all --with-history`, and **full-history audit of all 23 public `Sia3136` repos** (`reports/v5_5_sia3136_history_audit.md`) (**14/14 CI**).
- **✅ `v6.0` Benchmark & Master Ledger (DONE):** Full-history large-repo benchmark (`flask`, `fastapi` `2,401` files / `8,236` commits, `gin`, `zlib` — `reports/v6_0_large_repo_benchmark.md`) + exact disk-vs-scanned coverage audit (`gin`: `90/90`, `flask`: `128 + 5 binary PNGs`) + master [`testresults.md`](testresults.md).
- **Next Optional ML Track (GPU Required — Better Than Binary `1.5B` Classifiers):**
  - Evaluate **reasoning-augmented / instruct** open-source models (`Qwen2.5-Coder-7B-Instruct`, `DeepSeek-Coder-V2-Lite` / `DeepSeek-Coder-6.7B`, `Llama-3.1-8B`, `StarCoder2-7B`) *specifically* on **paired vuln-vs-patch** data + explanation traces (e.g., HeroCode-style reasoning) instead of raw binary `SEQ_CLS` heads.
  - Benchmark **encoder baseline `UniXcoder`** as a fast CPU-only comparison alongside `CodeBERT`/`GraphCodeBERT`.
  - Keep strict rule: **no model ships without passing the leak-free OOD `500`-pair gate (`ROC-AUC >= 0.75`).**

