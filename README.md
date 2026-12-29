# CodeShieldAI — Local-First Offline Security Scanner & Hybrid ML Platform (`v6.0.0`)

[![Offline CI](https://github.com/Sia3136/CodeShieldAI/actions/workflows/codeshield-tests.yml/badge.svg)](https://github.com/Sia3136/CodeShieldAI/actions/workflows/codeshield-tests.yml)
[![Release](https://img.shields.io/github/v/release/Sia3136/CodeShieldAI)](https://github.com/Sia3136/CodeShieldAI/releases/tag/v6.0.0)
[![PyPI](https://img.shields.io/pypi/v/codeshield-scanner?label=PyPI)](https://pypi.org/project/codeshield-scanner/)
[![Open VSX](https://img.shields.io/open-vsx/v/Sia3136/codeshield-offline?label=Open%20VSX)](https://open-vsx.org/extension/Sia3136/codeshield-offline)
[![Docs](https://img.shields.io/badge/docs-MkDocs%20Pages-indigo)](https://sia3136.github.io/CodeShieldAI/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

**CodeShieldAI** is a **100% offline-capable security scanner** (CLI, PyPI package, Git hooks, VS Code / Open VSX extension, Docker, and GitHub Action) paired with a **live cloud web platform** (`Vercel → Fly.io → Modal`). It detects **leaked secrets (including full streaming Git history across all branches), `>5 MB` source files via `1 MB` overlapping chunk streaming, vulnerable transitive lockfiles across 5 ecosystems, unsafe ZIP/TAR archives, multi-language code & IaC bugs, cross-file Python/JS/Go taint flows, and calibrated `Qwen2.5-Coder` INT8 ONNX risk signals for C/C++ and Java.**

- **Live Web App:** https://code-shield-ai-brown.vercel.app
- **Live Docs (`MkDocs`):** https://sia3136.github.io/CodeShieldAI/
- **Live API (`Fly.io v6.0.0`, `116 MB`):** https://codeshield-api-siya.fly.dev/health
- **Install CLI:** `pip install codeshield-scanner` · **Extension:** [`Sia3136.codeshield-offline`](https://open-vsx.org/extension/Sia3136/codeshield-offline)
- **Master Ledger:** [**`testresults.md`**](testresults.md) · **Changelog:** [**`CHANGELOG.md`**](CHANGELOG.md) · **Limitations:** [**`docs/LIMITATIONS.md`**](docs/LIMITATIONS.md)

---

## 1. Sub-Repositories & Component Guides

Every module in this monorepo is documented individually:

| Directory | Role | Guide |
|---|---|---|
| [`codeshield/`](codeshield/) | Standalone offline CLI & 8-stage scanner (`codeshield-scanner` on PyPI, `14/14` CI tests, `_bundled/`) | [**`codeshield/README.md`**](codeshield/README.md) |
| [`backend/`](backend/) | FastAPI server (`116 MB` slim Docker on Fly.io), SSRF-hardened cloner, async jobs, `modal_worker.py` | [**`backend/README.md`**](backend/README.md) |
| [`frontend/`](frontend/) | React 18 + Vite `6.4.6` + TypeScript + Tailwind v4 dashboard deployed on Vercel | [**`frontend/README.md`**](frontend/README.md) |
| [`ml/`](ml/) | Training, calibration, OOD gates, ONNX INT8 export, live baseline comparison & `ml/benchmarks/` | [**`ml/README.md`**](ml/README.md) |
| [`vscode-extension/`](vscode-extension/) | Live on-save offline editor diagnostics (`Open VSX` + Release `.vsix`) | [**`vscode-extension/README.md`**](vscode-extension/README.md) |
| [`notebooks/`](notebooks/) | Reproducible Kaggle GPU training & CPU ONNX export notebooks | [**`notebooks/README.md`**](notebooks/README.md) |
| [`reports/`](reports/) | All verified benchmark, statistical CI, Bandit, full-history & production audit reports | [**`reports/README.md`**](reports/README.md) |
| [`scripts/`](scripts/) | Weekly 5-ecosystem `offline_osv.json` snapshot builder | [**`scripts/README.md`**](scripts/README.md) |
| [`docs/`](docs/) | Getting Started, Self-Hosting, Verified Limitations, Guidelines & archive | [**`docs/README.md`**](docs/README.md) |

---

## 2. System Architecture

```mermaid
flowchart LR
  subgraph Offline["100% Offline Developer & CI Path (0 .env creds)"]
    CLI["CLI (pip install codeshield-scanner)"] --> CORE["codeshield.scanner"]
    HOOKS["pre-commit / pre-push"] --> CORE
    VSC["VS Code / Open VSX (--file)"] --> CORE
    GHA["GitHub Action / Docker CLI"] --> CORE
    CORE --> GATES["1. Gate + >5MB Chunk Stream + ZIP/TAR"]
    GATES --> SEC["2. Redacted Secrets + Full --history"]
    SEC --> RULES["3. Rules + IaC + AST (C/C++/Java/Go/Rust)"]
    RULES --> TAINT["4. Cross-File Taint (Py / JS / Go)"]
    TAINT --> DEPS["5. 5-Eco OSV + Lockfiles (deduped)"]
    DEPS --> ML_OPT["6. Optional INT8 ONNX + FP-Triage (t=0.425)"]
    ML_OPT --> DEC["BLOCK / WARN / PASS (Terminal, JSON, SARIF, PDF)"]
  end

  subgraph Cloud["Live Split-Tier Web Platform (Zero HF Space)"]
    WEB["Vercel (React + Vite)"] -->|"Strict CORS"| API["Fly.io FastAPI (v6.0.0, 116 MB)"]
    API -->|"SSRF-hardened clone / async jobs"| CORE
    API -->|"POST /score (c_cpp, java, fp_triage)"| MODAL["Modal Serverless ONNX (5.81 GB vol)"]
  end
```

---

## 3. Live Deployments & Distribution Channels

| Channel | Platform | Live Link / Artifact | Cost Tier |
|---|---|---|---|
| **Web Dashboard** | **Vercel** | https://code-shield-ai-brown.vercel.app (`fly.dev: True, hf.space: False`) | Free |
| **FastAPI Backend** | **Fly.io** (`116 MB`) | https://codeshield-api-siya.fly.dev/health (`version: 6.0.0`) | Free / ~$0–5/mo |
| **ONNX ML Worker** | **Modal** (`5.81 GB`) | `codeshield-onnx-inference` (`c_cpp`, `java`, `fp_triage` all `HTTP 200`) | Scale-to-zero |
| **Documentation Site** | **GitHub Pages (MkDocs)** | https://sia3136.github.io/CodeShieldAI/ | Free |
| **PyPI CLI Package** | **PyPI** | [`pip install codeshield-scanner`](https://pypi.org/project/codeshield-scanner/) (`6.0.0`) | Free |
| **IDE Extension** | **Open VSX + `.vsix`** | [`Sia3136.codeshield-offline`](https://open-vsx.org/extension/Sia3136/codeshield-offline) (`6.0.0`) | Free |
| **GitHub Release** | **GitHub Releases** | [`v6.0.0` (`.whl`, `.tar.gz`, `.vsix`, `SHA256SUMS`)](https://github.com/Sia3136/CodeShieldAI/releases/tag/v6.0.0) | Free |
| **Docker Images** | **GHCR** | `ghcr.io/sia3136/codeshield:{cli,backend}-latest` | Free |
| **Weekly CVE DB** | **GitHub Release (`db-latest`)** | Automated Monday `03:00 UTC` cron + `.sha256` | Free |

---

## 4. Baseline Comparison — `CodeBERT` & `GraphCodeBERT` vs. `Qwen2.5-Coder-1.5B` & Hybrid

Full reproducible report: [**`reports/v6_0_codebert_vs_qwen_live.md`**](reports/v6_0_codebert_vs_qwen_live.md) · Statistical 95% CIs: [**`reports/v6_0_bootstrap_ci.md`**](reports/v6_0_bootstrap_ci.md)

### A. Full Imbalanced Test (`primevul_test.jsonl`, `24,788` C/C++ Functions, `2.21%` Vuln)

| Model | Context | Threshold | Precision | Recall | **F1 (95% CI)** | PR-AUC | ROC-AUC | **FPR (95% CI)** |
|---|---:|---:|---:|---:|---|---:|---:|---|
| `CodeBERT` (`v1/v2.0` baseline) | `256` tok | `0.85` | `0.0444` | `0.9672` | `0.0849 [0.0782, 0.0916]` | `0.1163` | `0.8370` | **`47.13% [46.50%, 47.76%]`** |
| `GraphCodeBERT` (`v1/v2.0` baseline) | `256` tok | `0.85` | `0.0490` | `0.9490` | `0.0931 [0.0857, 0.1005]` | `0.1141` | `0.8451` | **`41.74% [41.12%, 42.36%]`** |
| **`Qwen2.5-Coder-1.5B` (`c_cpp` warn)** | **`2048` win** | `0.745` | **`0.1877`** | `0.3443` | **`0.2429 [0.2140, 0.2715]`** | **`0.1715`** | **`0.8662`** | **`3.37% [3.15%, 3.60%]`** |
| **`Qwen2.5-Coder-1.5B` (`c_cpp` strict)** | **`2048` win** | `0.820` | **`0.2170`** | `0.2842` | **`0.2461 [0.2141, 0.2780]`** | **`0.1715`** | **`0.8662`** | **`2.32% [2.14%, 2.51%]`** |

> **Statistically significant improvement:** `Qwen2.5-Coder-1.5B` cuts FPR by **`18×`** vs `GraphCodeBERT` (**`z = 104.71, p < 1e-16`**) and boosts F1 by **`2.64×`**.

### B. Live Paired CVE Truncation Test (`primevul_test_paired.jsonl`, `150` Real CVE Vuln/Patch Pairs)

| Model | Patched-Code **FPR** | Pairwise Acc (`vuln > patch`) | **Exact Tie Rate (`vuln == patch`)** | CPU Speed |
|---|---:|---:|---:|---:|
| `CodeBERT` (`256` tok) | **`96.67%`** | `22.67%` | **`60.67%`** (`91/150` pairs!) | `295.1 ms/fn` |
| `GraphCodeBERT` (`256` tok) | **`96.00%`** | `19.33%` | **`61.33%`** (`92/150` pairs!) | `272.8 ms/fn` |
| **`Qwen2.5-Coder-1.5B` INT8** *(10-pair live slice)* | **`0.00%`** | `50.00%` | **`0.00%`** | `8.3s/fn` (`0.036 ms` cached) |

### C. Live Multi-Language AI-Generated Snippet Benchmark (`ml/benchmarks/ai_generated_benchmark.json`, `12` Snippets)

| Model | Precision | Recall | **F1** | **FPR** | ROC-AUC | CPU Time |
|---|---:|---:|---:|---:|---:|---:|
| `CodeBERT` (`t=0.85`) | `0.5000` | `0.3333` | `0.4000` | `33.33%` | `0.3889` | `1.260s` |
| `GraphCodeBERT` (`t=0.85`) | `0.5000` | `0.3333` | `0.4000` | `33.33%` | `0.4444` | `1.082s` |
| **`CodeShield Rules+AST`** | **`1.0000`** | **`1.0000`** | **`1.0000`** | **`0.00%`** | **`1.0000`** | **`0.0053s`** |

### D. Multi-Language ML Suite (Shipped vs. Honestly Rejected)

| Model | Dataset (Test) | `ROC-AUC` | `PR-AUC` | `F1` | `FPR` | OOD Gate (`500` Unseen Pairs) | Decision |
|---|---|---:|---:|---:|---:|---|---|
| **`Qwen2.5-Coder-1.5B` (`java`)** | MegaVul (`6,088`, `5.7%` vuln) | **`0.9010`** | **`0.4908`** | **`0.4845`** | **`4.58%`** | Live `WebGoat` / `petclinic` | **✅ SHIPPED** (`2.41 GB`) |
| **`Qwen2.5-Coder-0.5B` (`fp_triage`)** | Real rule hits (`727`, `t=0.425`) | **`0.6684`** | **`0.3202`** (`2.7×`) | `0.2436` | **`-28.0%` FPs** | `87.4%` TP recall (`76/87`) | **✅ SHIPPED** (`0.91 GB`, opt-in) |
| `Qwen2.5-Coder-1.5B` (`python`) | `PyCode-Vul` (`3,558` in-dist) | `0.9983` | `0.9977` | `0.9844` | `1.33%` | **`ROC-AUC = 0.4364`** (`42.2%` pair acc) | **❌ REJECTED** |
| `Qwen2.5-Coder-1.5B` (`js`) | Kaggle + `sijjeel` (`2,437` in-dist) | `0.9583` | `0.9568` | `0.8740` | `13.34%` | **`ROC-AUC = 0.5750`, `FPR = 94.6%`** | **❌ REJECTED** |

---

## 5. Real-World Benchmarks (`v5.2`–`v6.0`)

- **30 Multi-Language Repos (`5/5` × 6 langs):** **`12 / 12` vulnerable repos `BLOCK`** (`100%`). After `v5.4`: **`cobra` `4 → PASS 0`**, **`logrus` `8 → WARN 4 (0 BLOCK)`**, **`gin` `17 → 3`**, **`axios` `14 → 11`**, **`cJSON` `19 → 15 BLOCK`**.
- **CodeShield vs. Bandit (`5` Python repos):** **`96.4%` less noise on benign frameworks** (`flask` + `requests`: **`1` hit / `0 BLOCK`** vs Bandit's **`28` hits**), while catching `3/3` vuln apps, `8` cross-file taint flows, and `47` offline OSV CVEs ([`reports/v6_0_bandit_comparison.md`](reports/v6_0_bandit_comparison.md)).
- **Large Multi-Collaborator Repos ([`reports/v6_0_large_repo_benchmark.md`](reports/v6_0_large_repo_benchmark.md)):** **`15,164` commits streamed in `53.29s` (`~285` commits/sec)**; incremental checkpoints **`0.28–0.35s`**; warm SQLite cache **`6.96×` (`flask`) → `10.27×` (`fastapi`, `2,401` files, `0` timeout drops) → `20.22×` (`gin`) → `30.08×` (`zlib`)**.
- **All 23 Public `Sia3136` Repos (Full History, No `--depth 1`):** **`19/19` own repos: `0` real API keys leaked** ([`reports/v5_5_sia3136_history_audit.md`](reports/v5_5_sia3136_history_audit.md)).

---

## 6. Quick Start

```bash
# Install from PyPI (zero cloud creds, works 100% offline)
pip install codeshield-scanner

# Full repo + full streaming Git-history secret audit
codeshield scan --all --with-history --skip-tests --skip-examples

# Install <1s Git pre-commit hook
codeshield init

# Export SARIF (GitHub Code Scanning) or PDF report
codeshield scan --all --skip-tests --format sarif --out report.sarif
codeshield scan --all --skip-tests --format pdf --out report.pdf

# Refresh SHA-256-verified 5-ecosystem CVE database
codeshield update-db --from-release
```

---

## 7. Repository Layout

```text
CodeShieldAI/
├── codeshield/           # Core CLI & scanner (codeshield-scanner PyPI, _bundled/, 14 CI suites)
├── backend/              # FastAPI (Fly.io v6.0.0), modal_worker.py, jobs.py, storage.py, SSRF guard
├── frontend/             # React + Vite + TS dashboard (Vercel)
├── ml/                   # Training, OOD eval, ONNX export, baseline comparisons, benchmarks/
├── vscode-extension/     # Open VSX / VS Code on-save diagnostics (Sia3136.codeshield-offline)
├── notebooks/            # Kaggle GPU training & CPU ONNX export (archive/ for historical runs)
├── reports/              # Active benchmarks & audits (archive/ for historical v2/v3 reports)
├── scripts/              # Weekly 5-ecosystem offline OSV updater
├── config/               # Locked temperature & thresholds (thresholds.json)
├── docs/                 # GETTING_STARTED, self-hosting, LIMITATIONS, archive/
├── testresults.md        # Master shareable test & benchmark ledger
├── CODE_OF_CONDUCT.md / CONTRIBUTING.md / SECURITY.md / ACCESSIBILITY.md / LICENSE
├── Dockerfile / docker-compose.yml / Caddyfile / fly.toml / action.yml / mkdocs.yml
└── .github/              # 6 workflows (tests 14/14, PR gate, GHCR, Pages, OSV cron, PyPI) + templates
```

---

## 8. Community & Governance
- [`CONTRIBUTING.md`](CONTRIBUTING.md) · [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md) · [`SECURITY.md`](SECURITY.md) · [`ACCESSIBILITY.md`](ACCESSIBILITY.md) · [`LICENSE`](LICENSE)
