# CodeShieldAI — Local-First Offline Security Scanner & Hybrid ML Platform (`v6.0.0`)

[![Offline CI](https://github.com/Sia3136/CodeShieldAI/actions/workflows/codeshield-tests.yml/badge.svg)](https://github.com/Sia3136/CodeShieldAI/actions/workflows/codeshield-tests.yml)
[![Release](https://img.shields.io/github/v/release/Sia3136/CodeShieldAI)](https://github.com/Sia3136/CodeShieldAI/releases/tag/v6.0.0)
[![Docker GHCR](https://img.shields.io/badge/ghcr.io-codeshield-blue?logo=docker)](https://github.com/Sia3136/CodeShieldAI/pkgs/container/codeshield)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

**CodeShieldAI** is a **100% offline-capable security scanner** (CLI, Git hooks, VS Code extension, Docker, and GitHub Action) paired with a **live cloud web platform** (`Vercel → Fly.io → Modal`). It catches **secrets (full streaming Git history across all branches, including deleted commits), >5 MB large source files via 1 MB overlapping chunk streaming, vulnerable transitive lockfiles across 5 ecosystems, unsafe ZIP/TAR archives, multi-language code & IaC bugs, cross-file Python/JS/Go taint flows, and calibrated `Qwen2.5-Coder` INT8 ONNX risk signals for C/C++ and Java.**

- **Live Web App:** https://code-shield-ai-brown.vercel.app
- **Live Docs (`MkDocs`):** https://sia3136.github.io/CodeShieldAI/
- **Live API (`Fly.io`, `116 MB`):** https://codeshield-api-siya.fly.dev/health
- **Component READMEs:** [**`backend/README.md`**](backend/README.md) · [**`frontend/README.md`**](frontend/README.md) · [**`ml/README.md`**](ml/README.md)
- **Guides & Reports:** [**Getting Started**](docs/GETTING_STARTED.md) · [**Self-Hosting**](docs/self-hosting.md) · [**Large-Repo Benchmark (`v6.0`)**](reports/v6_0_large_repo_benchmark.md) · [**23-Repo Full-History Audit (`v5.5`)**](reports/v5_5_sia3136_history_audit.md) · [**53-Repo Matrix (`v5.2`)**](reports/v5_2_full_benchmark_matrix.md) · [**Production Audit**](reports/v5_2_production_audit.md) · [**Limitations**](docs/LIMITATIONS.md) · [**Changelog**](CHANGELOG.md)

---

## 1. Architecture (How It Works)

```mermaid
flowchart LR
  subgraph Offline["100% Offline Developer & CI Path (0 .env creds)"]
    CLI["CLI / pre-commit / pre-push"] --> CORE["codeshield.scanner"]
    VSC["VS Code Extension (--file)"] --> CORE
    GHA["GitHub Action / Docker CLI"] --> CORE
    CORE --> GATES["1. File/Archive/Binary Gate"]
    GATES --> SEC["2. Redacted Secrets + --history"]
    SEC --> RULES["3. Rules + IaC + AST (C/C++/Java/Go/Rust)"]
    RULES --> TAINT["4. Cross-File Taint (Py / JS / Go)"]
    TAINT --> DEPS["5. 5-Eco OSV + Lockfiles (deduped)"]
    DEPS --> ML_OPT["6. Optional INT8 ONNX + FP-Triage (t=0.425)"]
    ML_OPT --> DEC["BLOCK / WARN / PASS (Terminal, JSON, SARIF, PDF)"]
  end

  subgraph Cloud["Live Split-Tier Web Platform (Zero HF Space)"]
    WEB["Vercel (React + Vite)"] -->|"Strict CORS"| API["Fly.io FastAPI (116 MB slim)"]
    API -->|"SSRF-hardened clone / async jobs"| CORE
    API -->|"POST /score (c_cpp, java)"| MODAL["Modal Serverless ONNX (5.81 GB vol)"]
  end
```

### Key Working Tech
- **Scanner (`codeshield/`):** pure Python (`>=3.10`) + `tree-sitter` (`c`, `cpp`, `java`, `go`, `rust`), stdlib `tarfile`/`zipfile` Zip-Slip inspection, SQLite scan history & content-addressed inference cache (`0.036 ms/fn`).
- **ML (`ml/`):** `Qwen2.5-Coder-1.5B` (`c_cpp`, `java`) + `Qwen2.5-Coder-0.5B` FP-triage reranker, LoRA fine-tuned on Kaggle T4, exported with `--opset 18` to **`MatMulNBits` INT8 ONNX** (`Spearman r = 0.9991` vs FP32).
- **Web API (`backend/`):** FastAPI (`116 MB` non-root Docker on Fly.io), SSRF/DNS-rebinding hardened Git cloner (`GIT_CONFIG_COUNT=4`), sliding-window rate limits (`429`), `512 KB` snippet cap (`413`), async `JobManager` (`REDIS_URL` optional), SQLAlchemy Postgres/SQLite adapter, Prometheus `/metrics`, optional `SENTRY_DSN`.
- **Frontend (`frontend/`):** React 18 + Vite `6.4.6` + TypeScript + Tailwind v4 on Vercel (`npm audit` `19 → 1`, `0` critical).
- **Supply Chain & CI:** `SHA256SUMS` verification (`download-models`, `update-db --from-release`), weekly Monday `offline_osv.json` GitHub Action cron (`db-latest`), GHCR Docker builds, PyPI OIDC workflow, and **14/14 offline CI test suites**.

---

## 2. Live Deployments & Systems Used

| Component | Hosted On | Status / URL | Cost Tier |
|---|---|---|---|
| **Frontend Dashboard** | **Vercel** | **LIVE** — https://code-shield-ai-brown.vercel.app (`fly.dev: True, hf.space: False`) | Free |
| **FastAPI Backend** (`116 MB`) | **Fly.io** (`Siya Rozani` / `personal`) | **LIVE** — https://codeshield-api-siya.fly.dev (`/health`, `/metrics`, `/scan*`) | Free / ~$0–5/mo |
| **ONNX ML Worker** (`5.81 GB`) | **Modal** (`sia3136`) | **LIVE** — `codeshield-onnx-inference` (`c_cpp`, `java`, `fp_triage` all `HTTP 200`) | Scale-to-zero |
| **Docker Images** | **GHCR** | **LIVE** — `ghcr.io/sia3136/codeshield:{cli,backend}-latest` | Free |
| **Weekly 5-Eco CVE DB** | **GitHub Releases (`db-latest`)** | **LIVE** — `.github/workflows/update-offline-osv.yml` + `.sha256` | Free |
| **PyPI CLI Package** | **PyPI** | **LIVE** — [`pip install codeshield-scanner`](https://pypi.org/project/codeshield-scanner/) (`6.0.0`) | Free |
| **IDE Extension** | **Open VSX / Release `.vsix`** | **LIVE** — [`Sia3136.codeshield-offline`](https://open-vsx.org/extension/Sia3136/codeshield-offline) (`6.0.0`) | Free |
| **CLI / Hooks / Action** | **GitHub Releases** | **LIVE** — [`v6.0.0` `.whl` + `.vsix`](https://github.com/Sia3136/CodeShieldAI/releases/tag/v6.0.0) + `action.yml` | Free |
| **Old Hugging Face Space** | — | **Deleted** (fully replaced by Fly.io + Modal) | — |

---

## 3. Exact ML Benchmarks & Why We Made Every Decision

Full methodology & every script explained: [**`ml/README.md`**](ml/README.md).

| Model | Test Split | `ROC-AUC` | `PR-AUC` | `F1` | `FPR` | OOD Gate (500 Unseen Pairs) | Decision |
|---|---|---:|---:|---:|---:|---|---|
| CodeBERT (`v2.0` baseline) | PrimeVul (`24,788` C/C++, `2.2%` vuln) | — | `0.1163` | `0.0849` | `47.13%` | — | Baseline only |
| GraphCodeBERT (`v2.0` baseline) | PrimeVul (`24,788` C/C++, `2.2%` vuln) | — | `0.1141` | `0.0931` | `41.74%` | — | Baseline only |
| **`Qwen2.5-Coder-1.5B` (`c_cpp`)** | PrimeVul (`24,788`, `2.2%` vuln, `t=0.82`) | **`0.8662`** | **`0.1715`** | **`0.2461`** | **`2.32%`** | Real-repo verified | **✅ SHIPPED** (`2.41 GB`) |
| **`Qwen2.5-Coder-1.5B` (`java`)** | MegaVul (`6,088`, `5.7%` vuln, `t=0.505`) | **`0.9010`** | **`0.4908`** | **`0.4845`** | **`4.58%`** | Live `WebGoat` / `petclinic` | **✅ SHIPPED** (`2.41 GB`) |
| **`Qwen2.5-Coder-0.5B` (`fp_triage`)** | Real rule hits (`727`, `12.0%` TP, `t=0.425`) | **`0.6684`** | **`0.3202`** (`2.7×`) | `0.2436` | **`-28.0%` FPs** | `87.4%` TP recall (`76/87`) | **✅ SHIPPED** (`0.91 GB`, opt-in) |
| `Qwen2.5-Coder-1.5B` (`python`) | `PyCode-Vul` (`3,558` in-dist) | `0.9983` | `0.9977` | `0.9844` | `1.33%` | **`ROC-AUC = 0.4364`** (`42.2%` pairwise) | **❌ REJECTED** |
| `Qwen2.5-Coder-1.5B` (`js`) | Kaggle + `sijjeel` (`2,437` in-dist) | `0.9583` | `0.9568` | `0.8740` | `13.34%` | **`ROC-AUC = 0.5750`**, **`94.6%` FPR** | **❌ REJECTED** |

**Why we did everything:**
1. **Cleaned `v1_merged` first:** found `1,997` conflicting labels and `3,636` `train ∩ test` duplicate leaks (`44.89%` > `256` tokens!).
2. **Used `2048`-token windows + `1:5` imbalance + temperature calibration:** beat GraphCodeBERT by **`2.6×` F1** and **`18×` lower FPR** on C/C++.
3. **Chose `MatMulNBits` INT8 WO:** naive `QInt8` destroyed ranking (`Spearman r = 0.1814`); `MatMulNBits` cut size `5.89 → 2.30 GB` with **`r = 0.9991`**.
4. **Honesty over hype:** Python and JS models looked incredible in-distribution (`F1 = 0.98 / 0.87`) but **collapsed on unseen Zenodo vuln/patch pairs** — so we intentionally excluded them. Python, JS/TS, Go, and Rust rely on fast, accurate deterministic rules + cross-file taint + 5-ecosystem OSV.

---

## 4. Real-Repo Benchmark Results (`53` Repos Tested: `30` Multi-Lang + `23` `Sia3136`)

Full per-repo table: [**`reports/v5_2_full_benchmark_matrix.md`**](reports/v5_2_full_benchmark_matrix.md).

- **Vulnerable repos detected (`BLOCK`):** **`12 / 12` (`100%`)** across Python, JS/TS, Java, Go, and C/C++:
  - Python: `pygoat` (`45`: `5` `python-taint`, `2` secrets, `27` OSV), `Vulnerable-Flask-App` (`23`), `vulpy` (`25`)
  - JS/TS: `NodeGoat` (`55`: `5` malicious `CWE-506`, `3` `js-taint`, `42` OSV), `dvna` (`41`), `vulnerable-node` (`23`: `6` `js-taint`)
  - Java: `WebGoat` (`76 → 49`), `wrongsecrets` (`128 → 90`, `30` secrets), `VulnerableApp` (`97 → 68`)
  - Go: `govwa` (`17`: `CWE-89/79/327/942` + deduped `go.mod`/`go.sum` OSV), `go-test-bench` (`52`, `36` `BLOCK`)
  - C/C++: `zlib v1.2.11` (`96 → 44`)
- **Benign repos with `0` false `BLOCK`s (`--skip-tests --skip-examples`):**
  - `express` (`50 → 0` `PASS`), `flask` (`2` WARN), `requests` (`18 → 3` WARN), `spring-petclinic` (`4` OSV), `gson` (`7` WARN), `mini-redis` (`8` OSV / `0` code), `ripgrep` (`4` WARN), `serde-json` (`4` WARN), `anyhow` (`1` WARN), `leveldb` (`20` WARN).
- **All `23/23` public `Sia3136` repos scanned (`3m 44s`):** `15 PASS`, `3 WARN` (`BidCraft`, `ViewX`, `FrameFind`), `5 BLOCK` (caught real `CWE-502` `pickle.load()` calls in `MedCheck`/`loan-management-task-`, plus `secret-scan` hits in forked `AsliKaun-` `frontend/app.js:152` and `Aarogya-Sampark` `.env.example:12`).

---

## 5. How to Use (7 Access Modes — `6` Need Zero `.env` Creds)

| Mode | Command / Entry | Verified Result |
|---|---|---|
| **CLI (`--all`)** | `python -m codeshield scan --all --skip-tests --skip-examples` | `0.6–27s` offline |
| **Git history secret audit** | `python -m codeshield scan --history --max-commits 200` | Caught deleted fake key (`1.19s`) |
| **Pre-commit / pre-push** | `python -m codeshield init` *(add `--with-push-ml` for opt-in ML)* | `<1s` staged blobs |
| **VS Code on-save** | [vscode-extension/](vscode-extension/README.md) (`--file <path>`) | `0.94s` cold / `~30ms` inline |
| **Docker CLI (`ghcr.io`)** | `docker run --rm -v "${PWD}:/repo:ro" ghcr.io/sia3136/codeshield:cli-latest scan --repo /repo --all --skip-tests` | Zero Python setup |
| **GitHub Action** | `uses: Sia3136/CodeShieldAI@main` ([`action.yml`](action.yml)) | Auto-fetches SHA256 OSV + SARIF |
| **Web Dashboard** | https://code-shield-ai-brown.vercel.app *(optional; anonymous scanning needs 0 secrets)* | `Fly.io → Modal` live |

### Manual Testing Guide (Try It Yourself in 2 Minutes)
```bash
# 1. Install locally in editable mode
pip install -e .

# 2. Run all 11 offline CI test suites
for f in codeshield/tests/test_*.py; do python "$f"; done

# 3. Export JSON, SARIF (GitHub Code Scanning), and PDF reports
python -m codeshield scan --all --skip-tests --format json --out report.json
python -m codeshield scan --all --skip-tests --format sarif --out report.sarif
python -m codeshield scan --all --skip-tests --format pdf --out report.pdf

# 4. Run optional FP-triage reranker on C/C++ or Java rule hits (calibrated t=0.425)
python -m codeshield scan --all --triage

# 5. Test the live cloud API directly
curl https://codeshield-api-siya.fly.dev/health
curl -X POST https://codeshield-api-siya.fly.dev/scan \
  -H "Content-Type: application/json" \
  -d '{"code":"import os\nos.system(user_cmd)","model":"CodeShield-Rules","filename":"demo.py"}'

# 6. Check local ONNX models & refresh weekly SHA256-verified CVE DB
python -m codeshield download-models
python -m codeshield update-db --from-release
```

---

## 6. Where Else You Can Publish / Release CodeShield
- **PyPI (`pip install codeshield-ai`):** workflow already built ([`publish-pypi.yml`](.github/workflows/publish-pypi.yml)) — just link once at `pypi.org/manage/account/publishing/` (OIDC, zero API tokens).
- **Documentation Site (`MkDocs Material` + GitHub Pages or Read the Docs):** turn `docs/` + all 4 `README.md`s into a searchable website for free in ~10 minutes.
- **GitHub Action Marketplace:** publish [`action.yml`](action.yml) directly from the repo's GitHub Release page (1 checkbox) so anyone can discover `uses: Sia3136/CodeShieldAI@v4.5.0`.
- **VS Code Marketplace:** package [`vscode-extension/`](vscode-extension/) with `vsce package && vsce publish` for 1-click inline squigglies.
- **Docker Hub / GHCR:** already live on GHCR (`ghcr.io/sia3136/codeshield`); make the package **Public** in GitHub Package Settings for unauthenticated `docker pull`.
- **Community / Portfolio:** Hugging Face model cards (for the `c_cpp`, `java`, `fp_triage` ONNX weights), `awesome-static-analysis` / `awesome-appsec` PRs, and a short write-up highlighting the **honest OOD rejection of Python/JS models**!

---

## 7. Known Limitations (Honest Summary)
See full details in [**`docs/LIMITATIONS.md`**](docs/LIMITATIONS.md):
- Go colocated `*_test.go` files are not skipped by `--skip-tests` yet (`gin`, `logrus`, `cobra`).
- Pre-sized C89 `sprintf`/`strcpy` (`cJSON`, `zlib`) still generate rule alerts; `--triage` is opt-in and scoped to `c_cpp`/`java`.
- `OWASP/juice-shop` hit a transient clone exit 128 in the latest batch (previously verified `393 → 102` with `2` `Zip-Slip` archives in `v4.1`).
- Offline OSV snapshots can flag packages with open-ended `introduced` ranges (no `fixed` version recorded yet).
- Local Git hooks can be bypassed with `--no-verify` — always keep the CI PR gate enabled.

---

## 8. Repository Layout
```text
CodeShieldAI/
├── codeshield/           # Standalone CLI & scanner (_bundled/, deps, gates, taint_{py,js,go}, triage, 11 CI tests)
├── backend/              # FastAPI (Fly.io), modal_worker.py, jobs.py, storage.py, SSRF-hardened repo_scanner.py → backend/README.md
├── frontend/             # React + Vite + TS dashboard (Vercel) → frontend/README.md
├── ml/                   # Training, OOD eval, ONNX export, Tree-sitter AST → ml/README.md
├── vscode-extension/     # Local on-save inline diagnostics (--file)
├── config/               # Locked temperature & thresholds (thresholds.json)
├── data_eval/            # Curated AI-generated code snippet benchmark
├── docs/                 # GETTING_STARTED, self-hosting, LIMITATIONS, archive/
├── reports/              # Active benchmarks & audits (historical v2/v3 in reports/archive/)
├── notebooks/            # Kaggle FP-triage training & CPU ONNX export (archive/ for older runs)
├── scripts/              # Standalone offline OSV snapshot builder
├── Dockerfile / docker-compose.yml / Caddyfile / fly.toml / action.yml
└── .github/workflows/    # tests (11/11), PR gate, GHCR Docker, weekly OSV cron, PyPI OIDC
```
