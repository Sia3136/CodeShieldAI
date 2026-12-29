# CodeShield v5.2 — Live Production Audit (`Fly.io` + `Modal` + `Vercel`)

_Audited: 2026-12-29 · Targets: `https://codeshield-api-siya.fly.dev`, Modal `codeshield-onnx-inference`, `https://code-shield-ai-brown.vercel.app`_

## 1. Bugs Caught & Fixed During Live Testing
1. **`POST /scan/repository/async` GitPython 3.2 error (`backend/repo_scanner.py`, `ee7b6e2`):**
   - `GitPython 3.2.1` blocked `-c` inside `multi_options` (`allow_unsafe_options=True` required).
   - **Fix:** passed hardened config via `GIT_CONFIG_COUNT=4` env vars (`core.hooksPath=/dev/null`, `protocol.file.allow=never`, `submodule.recurse=false`, `core.symlinks=false`).
   - **Re-verified live:** `DaveGamble/cJSON` cloned & scanned asynchronously in **`2s`** (`files=49`, `decision=BLOCK`, `findings=25`, `dur=0.248s`, `err=None`).
2. **Stale & overly broad CORS regex (`backend/app.py`, `ee7b6e2`):**
   - Still allowed deleted `*.hf.space` and arbitrary `*.vercel.app` origins with `allow_credentials=True`.
   - **Fix:** tightened to `^https://code-shield-ai[a-z0-9-]*\.vercel\.app$` (+ explicit prod/localhost allowlist).
3. **Hardcoded `hf.space` URLs in `frontend/public/*.html` + stale `frontend/dist/`:**
   - Replaced all 3 hardcoded URLs in `callback.html`, `github-callback.html`, and `google-callback.html` with `https://codeshield-api-siya.fly.dev`.
   - Rebuilt `frontend/dist/` cleanly (`vite v6.4.6`, `31.84s`): **`0` `hf.space` matches**, **`5/5` built files point to `codeshield-api-siya.fly.dev`**.

## 2. Live Test Matrix (All PASS)
| Check | Result | Latency / Details |
|---|---|---|
| `GET /`, `/health`, `/models/benchmarks`, `/metrics` | **`HTTP 200`** | `0.24–0.27s` warm (`11.79s` cold wake), `version: 5.2.0` |
| CORS `ALLOW` (`code-shield-ai-brown.vercel.app`, preview, `localhost:5173`) | **`PASS (3/3)`** | `HTTP 200`, matching `ACAO` |
| CORS `BLOCK` (`random-stranger.vercel.app`, old `.hf.space`, `evil.example.com`) | **`PASS (3/3)`** | `HTTP 400`, `ACAO=None` |
| `POST /scan` (Python `os.system`, safe Python, empty, `>512 KB`) | **`PASS (4/4)`** | `BLOCK` (`0.30s`), `PASS` (`0.21s`), empty (`0.18s`), **`HTTP 413`** |
| `Fly → Modal` `java` (`Auth.java`, `Qwen2.5-Coder-1.5B`) | **`HTTP 200`** | **`score=87.21`**, `decision=BLOCK`, `ml_obs=1` |
| `Fly → Modal` `c_cpp` (`buf.c`, `Qwen2.5-Coder-1.5B`) | **`HTTP 200`** | `decision=BLOCK`, `strcpy` caught |
| `POST /scan/compare` | **`HTTP 200`** | `1.77s`, `Qwen2.5-Coder-1.5B` live on `'modal'` |
| Direct Modal `fp_triage` (`0.5B`) | **`HTTP 200`** | `6.84s`, `prob=0.0688` |
| SSRF & Git injection (`http://`, `169.254.169.254`, `evil.example.com`, `?x=1`, `--upload-pack=evil`) | **`PASS (5/5)`** | All rejected `HTTP 400` |
| `GET /jobs/does-not-exist` | **`HTTP 404`** | Clean error JSON |
| Live async repo scan (`POST /scan/repository/async` → `/jobs/{id}`) | **`PASS`** | `cJSON`: `completed` in `2s` (`49` files, `25` findings) |

## 3. Notes (Intentionally Skipped by Choice)
- Web login/DB/OAuth secrets (`MONGO_URI`, `JWT_SECRET_KEY`, `ENCRYPTION_KEY`) and PyPI Trusted Publishing were intentionally skipped — anonymous snippet, repo, and ML scans work 100% live without them.
- `CodeBERT` and `GraphCodeBERT` report `available: false` in `/scan/compare` on the slim `116 MB` Fly.io image (PyTorch is intentionally excluded there).
