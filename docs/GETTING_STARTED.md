# Getting Started — Every Way to Use CodeShield (No Website Required)

**Short answer:** For **6 out of 7** ways to use CodeShield, you need **ZERO `.env` credentials, NO cloud account, NO Docker, and NO database.** Everything runs 100% offline on your own machine or CI runner.

---

## Pick Your Mode

| # | Way to Access | Best For | `.env` Creds Needed? | Time / Speed |
|---|---|---|---|---|
| **1** | **CLI (`codeshield scan`)** | Manual audits, past secret checks, CI scripts | **None** | `1–25s` |
| **2** | **Git `pre-commit` hook** | Auto-check every `git commit` | **None** | `<1s` |
| **3** | **Git `pre-push` hook *(opt-in)*** | Auto-check changed range with cached ML before push | **None** | Fast (cached) |
| **4** | **VS Code Extension** | Live red/yellow squigglies every time you save a file | **None** | `~30ms` |
| **5** | **Docker CLI** | Running CodeShield with zero Python/Tree-sitter setup | **None** | `2–25s` |
| **6** | **GitHub Action (`action.yml`)** | Blocking insecure PRs automatically on GitHub | **None** | `5–20s` |
| **7** | **Web Dashboard (Vercel + Fly.io)** | Visual UI, side-by-side model compare, team history | **Yes** (see [`.env.example`](../.env.example)) | Live API |

---

## Step-by-Step Commands

### 1. CLI (Local, 100% Offline)
```bash
# Install once from repo root (or download wheel from GitHub Releases v4.5.0)
pip install -e .

# Full repo scan (skips noisy test/example folders incl. *_test.go; unlimited local timeout; cached!)
python -m codeshield scan --all --skip-tests --skip-examples

# Full repo + FULL streaming Git-history secret scan in one command (redacted)
python -m codeshield scan --all --with-history --skip-tests --skip-examples

# Catch leaked/deleted secrets across ALL commits (default --max-commits 0 = full history; incremental via SQLite)
python -m codeshield scan --history

# Force a clean uncached rescan with progress updates and optional worker threads
python -m codeshield scan --all --no-cache --progress --workers 4

# Refresh 5-ecosystem offline CVE database (SHA-256 verified)
python -m codeshield update-db --from-release

# Check local ONNX models (C/C++, Java, FP-triage)
python -m codeshield download-models

# Optional: add FP-triage reranker (C/C++ & Java rule hits only, calibrated t=0.425)
python -m codeshield scan --all --triage
```

### 2. Git Pre-Commit Hook (Automatic `<1s` Gate)
```bash
python -m codeshield init
```
Every time you run `git commit`, CodeShield automatically scans only the **staged** files for secrets and critical bugs.

### 3. Git Pre-Push Hook (Opt-In Smart ML)
```bash
python -m codeshield init --with-push-ml
```
Only installs if you want extra cached ML checks right before `git push`.

### 4. VS Code Extension (Inline Squigglies on Save)
See [vscode-extension/README.md](../vscode-extension/README.md). Runs `codeshield scan --file <path>` on save with fast inline rules, secrets, and single-file taint (`~30ms`).

### 5. Docker CLI (Zero Local Python Setup)
```bash
docker build --target cli -t codeshield .
docker run --rm -v "${PWD}:/repo:ro" codeshield scan --repo /repo --all --skip-tests --skip-examples
```

### 6. GitHub Action (Automatic PR Gate)
Add this to any repo's `.github/workflows/codeshield.yml`:
```yaml
name: CodeShield
on: [pull_request]
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - uses: Sia3136/CodeShieldAI@main
        with:
          mode: all
          skip-tests: "true"
          sarif-file: codeshield.sarif
```

### 7. Optional Web App (`Fly.io` + `Vercel`)
Only needed if you want a browser dashboard.
- Follow [self-hosting.md](self-hosting.md) (`fly launch --no-deploy && fly deploy` + optional `modal deploy backend/modal_worker.py`).
- Set the keys from [`.env.example`](../.env.example) directly in Fly.io / Vercel dashboards (never commit `.env`).
- If removing Hugging Face Spaces, the only old URL in the repo is `frontend/.env.production` — swap it to your Fly.io URL.

---

## Where Everything Gets Deployed (Full System Map)

| System / Piece | Where It Lives / Deploys | Required? | Cost Tier |
|---|---|---|---|
| **Frontend Dashboard** (`frontend/`) | **Vercel** *(already deployed!)* — just update `VITE_API_URL` | Only for web UI | Free |
| **FastAPI Backend** (`backend/`, rules/taint/OSV) | **Fly.io** — **[`https://codeshield-api-siya.fly.dev`](https://codeshield-api-siya.fly.dev)** (`fly.toml`) | **LIVE** (replaces HF Space) | Free / ~$0–5/mo |
| **Heavy ONNX ML** (`c_cpp`, `java`, `fp_triage`) | **Modal** — `codeshield-onnx-inference` (`backend/modal_worker.py`) | **LIVE** (scale-to-zero) | Pay-per-sec |
| **Offline CLI / Hooks / VS Code** | **User's laptop** (`pip` / `.whl` / `vscode-extension/`) | **Primary product** | Free |
| **Docker Image** (`Dockerfile`) | **GitHub Container Registry** (`ghcr.io`) or local build | Optional | Free |
| **PR Gate & Weekly CVE Refresh** | **GitHub Actions** (`action.yml`, `update-offline-osv.yml`) | Recommended | Free |
| **PyPI Package** | **PyPI** (`publish-pypi.yml` via OIDC Trusted Publishing) | Optional | Free |
| **DB (Web) / DB (Local)** | **MongoDB Atlas** *(current)* or **Postgres** (`storage.py`) / **SQLite** (local CLI) | Web only / Built-in | Free tier |
| **Extras (Queue / Logs / TLS)** | **Redis** (`REDIS_URL`), **Sentry** (`SENTRY_DSN`), **Grafana Cloud** (`/metrics`), **Caddy** *(VPS only)* | Optional | Free tiers |
| **Hugging Face Spaces** *(old)* | **Can be deleted** once Fly.io is live & `frontend/.env.production` is updated | No | Delete |

---

## Which Languages Have ML Models?
- **Shipped locally (`models/`):** `c_cpp` (`2.4 GB`), `java` (`2.4 GB`), and `fp_triage` `0.5B` (`0.9 GB`, calibrated `t=0.425`).
- **Not shipped as ML (handled by faster, more accurate rules + taint + OSV):** `Python` (rejected: OOD `ROC-AUC = 0.44`), `JavaScript` (rejected: OOD `ROC-AUC = 0.58`, `94.6%` FPR), and `Rust` (no large clean dataset yet; `0` code/secret FPs on `mini-redis`).
