# Self-Hosting, Docker & CI/CD Guide (CodeShield v5.1)

## 1. Reusable GitHub Action (`action.yml`)
Drop CodeShield into any GitHub repository in 5 lines:

```yaml
- uses: actions/checkout@v4
  with:
    fetch-depth: 0
- uses: Sia3136/CodeShieldAI@main
  with:
    mode: all
    skip-tests: "true"
    sarif-file: codeshield.sarif
```

- Also see [`.github/workflows/codeshield-pr.yml`](../.github/workflows/codeshield-pr.yml) for the repository's own PR diff gate (`CODESHIELD_UPLOAD_SARIF=true` opt-in, `CODESHIELD_RUNNER=self-hosted` supported).
- Weekly 5-ecosystem OSV snapshots (`offline_osv.json` + `.sha256`) are built every Monday by [`.github/workflows/update-offline-osv.yml`](../.github/workflows/update-offline-osv.yml) and fetched via `python -m codeshield update-db --from-release`.

## 2. Docker CLI & Self-Hosted Stack (`Dockerfile` + `docker-compose.yml`)

### Zero-setup local CLI scan
```bash
docker build --target cli -t codeshield .
docker run --rm -v "${PWD}:/repo:ro" codeshield scan --repo /repo --all --skip-tests --skip-examples
```

### Self-hosted FastAPI Backend (Fly.io / Railway / Internal VM)
```bash
# Local / behind existing load balancer (Fly.io / Railway / Cloudflare Tunnel — skip Caddy):
docker compose up -d --build

# Raw VPS (e.g. Hetzner) with automatic Let's Encrypt HTTPS via Caddy:
CODESHIELD_DOMAIN=scan.example.com docker compose --profile tls up -d --build
```

- Runs as non-root `USER codeshield` with `no-new-privileges`, `2G` RAM limit, `tmpfs /tmp`, read-only `./data` & `./models` mounts, `GET /health`, and `GET /metrics` (Prometheus text exposition for Grafana Cloud).
- Enforces SSRF host/DNS guards (`github.com` / `gitlab.com` allowlist, blocks private/metadata IPs), disables Git hooks/LFS/submodules on clone, caps cloned repos at `50 MB` (`CODESHIELD_MAX_REPO_MB`), caps snippets at `512 KB`, and rate-limits `/scan` (`60 rpm`) and `/scan/repository` (`10 rpm`).

## 3. Supply-Chain Checksum Verification (`SHA256SUMS`)
```bash
# Generate or verify SHA-256 checksums for offline ONNX models (c_cpp, java, fp_triage)
python -m codeshield download-models --write-sha256 models/SHA256SUMS
python -m codeshield download-models --verify-sha256 models/SHA256SUMS

# Fetch weekly OSV database and verify SHA-256 before writing to disk
python -m codeshield update-db --from-release
```

## 4. Split Cloud Deploy (`Fly.io` + `Modal`)
- **Always-on deterministic API (`fly.toml`):** `fly launch --no-deploy && fly deploy` (uses `Dockerfile` target `backend`, `1 GB` RAM, `/health`, `GET /metrics`, async `/scan/repository/async`, optional `REDIS_URL`, `DATABASE_URL`, and `SENTRY_DSN`).
- **Scale-to-zero ONNX ML (`backend/modal_worker.py`):**
  ```bash
  pip install modal && modal setup
  modal volume create codeshield-models
  modal volume put codeshield-models models/qwen_v2_5_onnx /qwen_v2_5_onnx
  modal volume put codeshield-models models/qwen_v3_2_java_onnx /qwen_v3_2_java_onnx
  modal volume put codeshield-models models/fp_triage_v4_4_onnx /fp_triage_v4_4_onnx
  modal deploy backend/modal_worker.py
  ```

## 5. Direct Bare-Metal Development
1. **Backend:** `uvicorn backend.app:app --host 127.0.0.1 --port 8000`
2. **Frontend:** `cd frontend && VITE_API_URL=http://127.0.0.1:8000 npm run dev`
3. **Hooks:** `python -m codeshield init`
