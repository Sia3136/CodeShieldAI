# CodeShieldAI Backend (FastAPI · Fly.io + Modal)

**Live Production API:** https://codeshield-api-siya.fly.dev  
**Serverless ML Worker:** Modal `codeshield-onnx-inference` (`https://sia3136--codeshield-onnx-inference-codeshieldscorer-score.us-east.modal.run`)

The backend is a **slim `116 MB` non-root FastAPI service** running deterministic scanning (`codeshield.scanner`) on **Fly.io**, while offloading heavy `Qwen2.5-Coder` ONNX inference (`5.81 GB` across 3 models) to **Modal** so the API stays fast and inexpensive (`<1 GB` RAM, zero PyTorch bloat).

---

## 1. Every File in `backend/` Explained

| File | Responsibility |
|---|---|
| `app.py` | Main FastAPI app: endpoints, CORS allowlist (`^https://code-shield-ai[a-z0-9-]*\.vercel\.app$`), sliding-window rate limiter (`429`), `512 KB` snippet cap (`413`), Prometheus `/metrics`, optional `SENTRY_DSN` hook, optional lazy `torch`/`transformers` imports, and `MODAL_INFERENCE_URL` fallback. |
| `hybrid_detection.py` | Multi-language deterministic vulnerability rule engine (Python, JS/TS, Java, Go, Rust, C/C++, PHP, C#, Ruby, IaC/Compose/IAM/Dockerfile). Mirrored to `codeshield/_bundled/hybrid_detection.py` (drift-guarded in CI). |
| `repo_scanner.py` | SSRF-hardened Git cloner for `/scan/repository` & `/scan/repository/async`: `https://` allowlist (`github.com`, `gitlab.com`), DNS-rebinding & private/loopback/metadata IP (`169.254.169.254`) blocking, `GIT_CONFIG_COUNT=4` hardened clone env (hooks off, file protocol off, submodules/symlinks off), `50 MB` clone cap, and strict token redaction. |
| `modal_worker.py` | Scale-to-zero Modal serverless worker serving `c_cpp` (`2.41 GB`), `java` (`2.41 GB`), and `fp_triage` (`0.91 GB`) `MatMulNBits` INT8 ONNX models from persistent `/models` volume with warm in-memory session caching (`tokenizers>=0.20,<1.0`). |
| `jobs.py` | Async scan job queue (`JobManager`) backing `POST /scan/repository/async` and `GET /jobs/{job_id}`: bounded `ThreadPoolExecutor` (`CODESHIELD_MAX_CONCURRENT_SCANS=2`), optional `REDIS_URL` backing with clean in-memory TTL store fallback. |
| `storage.py` | Dual SQLAlchemy 2.x storage adapter (`ScanStorage`): drives **Postgres** (`DATABASE_URL` / `POSTGRES_DSN`) in production or local **SQLite** out of the box with zero setup. |
| `auth.py` | JWT creation/verification (`JWT_SECRET_KEY`), bcrypt password hashing, Pydantic auth models (`UserCreate`, `UserLogin`). |
| `github_auth.py` | GitHub OAuth flow, Fernet token encryption/decryption (`ENCRYPTION_KEY`), user repo/branch listing via `PyGithub`. |
| `google_auth.py` | Google OAuth URL generation & code-to-token exchange. |
| `requirements.txt` | Full dependency list (incl. optional PyTorch/transformers/XGBoost for local full-ML runs; Fly.io installs only the slim subset defined in root `Dockerfile`). |
| `models/` *(gitignored)* | Optional local `codebert/` & `graphcodebert/` weights (`~1 GB`) for bare-metal `/scan/compare` only. |
| `tests/` | Legacy unit tests (`test_backend.py`, `test_hybrid.py`, `test_mongodb.py`, `test_multi_model.py`). Active CI tests live in `codeshield/tests/` (**14/14 suites** — see [`../testresults.md`](../testresults.md)). |

---

## 2. Live API Endpoints

| Method & Path | Purpose | Protection / Behavior |
|---|---|---|
| `GET /` & `GET /health` | Liveness probe, version (`5.2.0`), DB & job backend status | Fly.io health check (`0.27s` warm) |
| `GET /metrics` | Prometheus text exposition (uptime, scan counts, `413`/`429` counters, ONNX availability) | Ready for Grafana Cloud scraping |
| `GET /models/benchmarks` | Returns verified unbiased benchmark metrics + `qwen_onnx_available` + `qwen_backend` (`modal` / `local`) | Cached/fast (`0.24s`) |
| `POST /scan` | Scans single snippet (`code`, `model`, `filename`) via unified `codeshield.scanner` + optional Modal Qwen `1.5B` | `60 rpm`, `512 KB` cap (`413`) |
| `POST /scan/compare` | Runs CodeShield rules + compares `CodeBERT` / `GraphCodeBERT` / `Qwen2.5-Coder-1.5B` | `60 rpm`, `512 KB` cap (`413`) |
| `POST /scan/repository` | Synchronous clone + full `codeshield.scanner` repo scan | `10 rpm`, SSRF + `50 MB` cap |
| `POST /scan/repository/async` | Queues clone + scan immediately, returns `{job_id, status: "queued"}` | `10 rpm`, prevents proxy timeouts |
| `GET /jobs/{job_id}` | Polls async scan job status/result (`queued` → `running` → `completed`/`failed`) | Returns `404` if missing/expired |
| `POST /auth/*`, `GET /auth/*` | Optional email/password, GitHub OAuth, and Google OAuth routes | Active only when `MONGO_URI` + OAuth env vars are configured |

---

## 3. Environment Variables (Exact Names Used in Code)

None are required for anonymous scanning (`POST /scan`, `/scan/compare`, `/scan/repository/async`).

| Variable | Default | Purpose |
|---|---|---|
| `MODAL_INFERENCE_URL` | `""` *(set in `fly.toml`)* | Remote Modal endpoint for `c_cpp`, `java`, and `fp_triage` ONNX |
| `FRONTEND_URL` | `""` | Extra allowed CORS origin beyond `code-shield-ai-brown.vercel.app` & localhost |
| `PORT` | `7860` (`8000` in `fly.toml`) | Bind port |
| `CODESHIELD_RATE_LIMIT_RPM` | `60` | Per-IP rate limit for `/scan` and `/scan/compare` |
| `CODESHIELD_REPO_RATE_LIMIT_RPM` | `10` | Per-IP rate limit for `/scan/repository*` |
| `CODESHIELD_MAX_SNIPPET_BYTES` | `512000` | Max snippet payload (`413` above cap) |
| `CODESHIELD_MAX_REPO_MB` | `50` | Max cloned repository disk size |
| `CODESHIELD_MAX_CONCURRENT_SCANS` | `2` | Bounded async scan worker threads |
| `CODESHIELD_ALLOWED_GIT_HOSTS` | `github.com,gitlab.com` | Strict HTTPS clone allowlist |
| `REDIS_URL` | `""` | Optional Redis backing for `JobManager` |
| `DATABASE_URL` / `POSTGRES_DSN` | `sqlite:///.codeshield/web_history.sqlite` | Postgres/SQLite URL for `storage.py` |
| `SENTRY_DSN` | `""` | Optional Sentry crash monitoring |
| `MONGO_URI`, `JWT_SECRET_KEY`, `ENCRYPTION_KEY` | — | Optional auth/history persistence (MongoDB Atlas) |
| `GITHUB_CLIENT_ID/SECRET/REDIRECT_URI` | — | Optional GitHub OAuth |
| `GOOGLE_CLIENT_ID/SECRET/REDIRECT_URI` | — | Optional Google OAuth |
| `EMAIL_SENDER/PASSWORD/RECEIVER` | — | Optional SMTP high-risk email alerts |

---

## 4. Run Locally & Deploy

```bash
# Local bare-metal dev (run from repo root)
uvicorn backend.app:app --reload --port 8000

# Docker (same 116 MB non-root image as Fly.io)
docker build --target backend -t codeshield-backend .
docker run --rm -p 8000:8000 codeshield-backend

# Deploy Fly.io + Modal
fly deploy --remote-only --ha=false --app codeshield-api-siya
python -m modal deploy backend/modal_worker.py
```

### Live Audit Summary ([`../reports/v5_2_production_audit.md`](../reports/v5_2_production_audit.md))
- Note: Fly.io keeps bounded `time_limit_s=120.0` on `/scan/repository*` to protect the shared `1 GB` public container, while local CLI (`v5.3+`) defaults to unlimited `--timeout 0`.
- **`GET /health`, `/models/benchmarks`, `/metrics`:** `HTTP 200` (`0.24–0.27s` warm)
- **Strict CORS:** `3/3` allowed origins (`code-shield-ai-brown.vercel.app`, previews, `localhost:5173`) + `3/3` blocked (`random-stranger.vercel.app`, old `.hf.space`, `evil.example.com`)
- **Abuse guards:** `5/5` SSRF/Git-injection URLs rejected `HTTP 400`, `>512 KB` rejected `HTTP 413`, missing job `HTTP 404`
- **Live async repo scan:** `DaveGamble/cJSON` completed in **`2s`** (`49` files, `25` findings, `err=None`)
- **Live `Fly → Modal`:** `java` (`score=87.21`, `BLOCK`), `c_cpp` (`BLOCK`), `/scan/compare` (`1.77s`), direct `fp_triage` (`6.84s`)
