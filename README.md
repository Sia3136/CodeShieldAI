# CodeShieldAI — Local-First Offline Security Scanner (`v5.2`)

**CodeShield** is a **100% offline-capable CLI, Git-hook, VS Code, and CI/CD security scanner** (with a self-hosted React + FastAPI web dashboard) that detects **secrets (including past Git history), vulnerable dependencies & transitive lockfiles across 5 ecosystems, unsafe ZIP/TAR archives & binaries, multi-language rules (Python, JS/TS, Java, Go, Rust, C/C++, PHP, C#, Ruby, IaC/K8s/Terraform/Docker), cross-file Python/JS/Go taint flows (including `--file` intra-file taint), Tree-sitter AST parsing (C/C++/Java/Go/Rust), and calibrated `Qwen2.5-Coder-1.5B` INT8 ONNX risk models for C/C++ and Java**.

- **Published GitHub Releases:** `v1.0.0` → `v2.8.0` → `v3.4.0` → **`v4.5.0`** *(releases published per completed major version)*
- **Docs:** [**GETTING_STARTED.md**](docs/GETTING_STARTED.md) *(no website required!)* · [docs/README.md](docs/README.md) · [logs.md](logs.md) · [plan.md](plan.md) · [CHANGELOG.md](CHANGELOG.md) · [docs/LIMITATIONS.md](docs/LIMITATIONS.md) · [docs/self-hosting.md](docs/self-hosting.md) · [`reports/`](reports/)

---

## Modes of Accessing CodeShield

| Mode | Command / Entry | What It Runs | Speed |
|---|---|---|---|
| **Pre-commit hook (default)** | `codeshield init` | Fast secrets + critical rules on **staged Git blobs** (`git show :path`) | `<1s` |
| **VS Code on-save** | [vscode-extension/](vscode-extension/README.md) (`--file`) | Inline squigglies + fix hover (rules, secrets, inline ignores) | `~30ms` |
| **Pre-push hook (opt-in ML)** | `codeshield init --with-push-ml` | Changed range + 2-stage `--smart-ml` cached ONNX | Fast (cached) |
| **Git history secret audit** | `codeshield scan --history` | Redacted secret scan over past commits (catches leaked/deleted keys!) | `~1–5s` |
| **GitHub CI/CD PR & post-push** | [`.github/workflows/codeshield-pr.yml`](.github/workflows/codeshield-pr.yml) | Unbypassable PR gate (rules + taint + deps + optional ML + SARIF) | `~5–20s` |
| **Full repo CLI audit** | `codeshield scan --all --smart-ml --skip-tests --skip-examples` | Full rules + cross-file taint + 5-eco OSV + 2-stage ML (`65–95%` skipped) | `5–45s` |
| **Web dashboard** | `backend/app.py` + `frontend/` | Unified `/scan`, `/scan/compare` (CodeBERT vs GraphCodeBERT vs Qwen), `/scan/repository` | Live / self-hosted |
| **Docker CLI / Backend** | `Dockerfile` / `docker-compose.yml` | Non-root `codeshield` container (`cli` & `backend` targets + optional `Caddy` TLS profile) | Zero local setup |
| **Reusable GitHub Action** | [`action.yml`](action.yml) | `uses: Sia3136/CodeShieldAI@main` (auto-fetches SHA256-verified `offline_osv.json` + SARIF) | `~5–20s` |
| **FP-triage reranker *(opt-in)*** | `codeshield scan --all --triage` | `0.5B` INT8 ONNX (`907 MB`, `t=0.425`) on rule hits only (`28%–34%` FP red, `87%–92%` recall) | `6.3s` load + `2.4s/hit` |

> **What about leaks in an *earlier* push?**
> `--staged` and `--range` only scan *new* changes. To catch a secret committed or pushed earlier (even if deleted in a later commit or bypassed with `--no-verify`), run **`python -m codeshield scan --history --max-commits 200`** — it flags the exact commit hash with redacted values so you can rotate the credential and clean history.

---

## Verified Highlights (`v4.5`, 19 Real-World Repos + Live ONNX)

### 1. Deterministic Real-Repo Benchmarks (100% Offline)
- **`expressjs/express`** (`--skip-tests --skip-examples`): **`PASS`, `0` hits** (`60 → 0`)
- **`pallets/flask`**: **`0` rule/secret FPs** (`1` `LOW` CLI env-var open + `9` live `offline-osv`)
- **`fastapi/fastapi`** (`--skip-tests --skip-examples`): **`0` false `BLOCK`s** (`4` warnings across `2,035` files)
- **`spring-projects/spring-petclinic`**: **`0` rule/secret FPs** (`13` live `offline-osv`)
- **`OWASP/NodeGoat` (lockfile check)**: **`77` live transitive `offline-osv` CVEs** (`package-lock.json` + `package.json`), **`5` malicious `CWE-506`**, `3` `js-taint`, `1` `CWE-1333` ReDoS
- **`tokio-rs/mini-redis` (Rust)**: **`0` code/secret FPs** + **`11` live `crates.io` `offline-osv`** (`Cargo.lock` added `5` hidden transitive CVEs)
- **`adeyosemanputra/pygoat`**: **`python-taint: 4 → 5`** (deep SSRF `CWE-918`) + **`75` live PyPI advisories**
- **`0c34/govwa` (vuln Go)**: **`BLOCK`, `13` real hits** (`2` `CWE-89`, `6` `CWE-79`, `3` `CWE-327`, `2` live `Go` `offline-osv`, `0` FP on `Prepare`)
- **`WebGoat/WebGoat` (vuln Java, `--skip-tests`)**: **`BLOCK`, `334 → 58` (`-82.6%`)**, `CWE-312: 258 → 4`, `Java CWE-89: 0 → 2`, `31` live `offline-osv`
- **`OWASP/juice-shop`**: **`BLOCK`, `393 → 102`** (`-74%` w/ `--skip-tests`), caught **`2` real `Zip-Slip` archives** & `11` live `offline-osv`
- **`OWASP/wrongsecrets`**: **`BLOCK`, `143` hits** (`30` secrets, `15` live `offline-osv`)
- **`we45/Vulnerable-Flask-App`**: **`BLOCK`, `19` hits** (`0.72s`, JWT `CWE-347`, `eval`, `python-taint` SQLi, `13` live `offline-osv`)
- **`digininja/DVWA` (PHP)**: **`BLOCK`, `94 → 47` (`-50%`)**, `0` static DDL `CWE-89` FPs
- **`madler/zlib v1.2.11`**: **`649 → 96` (`-85.2%`)**, `CWE-22: 555 → 2`, `3.09s`

Full honest matrix & limitations: [docs/LIMITATIONS.md](docs/LIMITATIONS.md).

### 2. Production ML Models (Both Live Offline ONNX `MatMulNBits` INT8, `2.41 GB` each)
- **`c_cpp` (`PrimeVul` test, `2.21%` vuln):** `PR-AUC = 0.1715`, `ROC-AUC = 0.8662`, `F1 = 0.2461`, `FPR = 2.32%` (`2.6×` F1 & `18×` lower FPR vs GraphCodeBERT).
- **`java` (`MegaVul` test, `5.70%` vuln):** `PR-AUC = 0.4908`, `ROC-AUC = 0.9010`, `F1 = 0.4845`, `FPR ≤ 2%` (`P = 55.9%`). Live offline: `spring-petclinic` `3.9%` warn / `2.0%` strict (`6/8` in `src/test/`); `WebGoat` `src/main/` `jwt` controllers `10/10` warn / `9/10` strict.
- **Honestly rejected (NOT shipped):** Python (`PyCode-Vul`, OOD `ROC-AUC = 0.4364`) and JS (`Kaggle + sijjeel`, OOD `ROC-AUC = 0.5750`, `FPR = 94.6%`). Python & JS/TS use rules + cross-file taint + secrets.

### 3. Offline Dependency Snapshot (`data/offline_osv.json`, `9.58 MB`)
Covers **5 ecosystems** with version-range matching (`affected[].ranges` / `versions`): `PyPI`, `npm`, `Maven`, `Go`, and `crates.io`. Refresh anytime with:
```bash
# Refresh directly from OSV buckets (writes .sha256) or fetch weekly SHA256-verified release snapshot:
python -m codeshield update-db
python -m codeshield update-db --from-release
```

---

## Quick Start

```bash
# Install standalone wheel or run directly from repo root
pip install -e .

# Or run via Docker (zero Python/Tree-sitter setup)
docker build --target cli -t codeshield .
docker run --rm -v "${PWD}:/repo:ro" codeshield scan --repo /repo --all --skip-tests --skip-examples

# Install non-blocking pre-commit hook (add --with-push-ml for opt-in pre-push ML)
python -m codeshield init

# Daily commands
python -m codeshield scan --staged
python -m codeshield scan --history --max-commits 200
python -m codeshield scan --all --skip-tests --skip-examples --smart-ml
python -m codeshield scan --all --format sarif --out codeshield.sarif
python -m codeshield download-models --verify-sha256 models/SHA256SUMS
python -m codeshield update-db --from-release
```

### Offline Verification Suite (`11/11` in GitHub Actions CI)
```bash
python codeshield/tests/test_v2_6_offline.py
python codeshield/tests/test_v2_7_pr_scan.py
python codeshield/tests/test_v3_1_rules.py
python codeshield/tests/test_v3_3_taint_js.py
python codeshield/tests/test_v4_1_regressions.py
python codeshield/tests/test_v4_2_lang_rules.py
python codeshield/tests/test_v4_3_ast_taint_rules.py
python codeshield/tests/test_v4_4_idor_and_orm.py
python codeshield/tests/test_v4_5_lockfiles_iac_triage.py
python codeshield/tests/test_v5_1_supply_chain_and_ssrf.py
python codeshield/tests/test_v5_2_cloud_and_jobs.py
```

---

## Repo Layout
- `codeshield/` — standalone CLI & scanner (`_bundled/`, `deps.py`, `gates.py`, `taint_python.py`, `taint_js.py`, `taint_go.py`, `triage.py`, `model_onnx.py`, `tests/`)
- `backend/` — SSRF-hardened FastAPI server (`/scan`, `/scan/compare`, `/models/benchmarks`, `/scan/repository`, `/scan/repository/async`, `/jobs/{id}`, `/health`, `/metrics`), `jobs.py`, `storage.py` (Postgres/SQLite), `modal_worker.py`
- `frontend/` — React + Vite dashboard (model comparison UI)
- `ml/` — training, eval, ONNX export, Tree-sitter C/C++/Java/Go/Rust parser
- `vscode-extension/` — local on-save inline diagnostics
- `Dockerfile`, `docker-compose.yml`, `Caddyfile`, `fly.toml`, `action.yml` — production container, Fly.io, self-hosted TLS stack & GitHub Action
- `docs/`, `reports/`, `notebooks/`, `scripts/`, `config/`
