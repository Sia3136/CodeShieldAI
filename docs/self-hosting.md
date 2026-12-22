# Self-Hosting & CI/CD Guide (CodeShield v2.7)

## 1. GitHub Action (PR Scanning)
Workflow file: [`.github/workflows/codeshield-pr.yml`](../.github/workflows/codeshield-pr.yml)

- **Default permissions:** `contents: read` (plus `security-events: write` only for optional SARIF upload).
- **Optional SARIF upload:** Disabled by default because uploaded SARIF reports are stored on GitHub.
  - To enable on repositories with Code Scanning, set repository variable `CODESHIELD_UPLOAD_SARIF=true` (or trigger manually with `upload_sarif=true`).
- **Self-hosted runner for private code:** Set repository variable `CODESHIELD_RUNNER=self-hosted` — the scan runs entirely on your own runner without sending source code to GitHub-hosted machines.

## 2. Self-Hosting the Web App & Backend
Keep private repositories off third-party clouds by running the API, dashboard, and database locally/in your VPC:

1. **Offline model weights:** Place `model_int8_wo.onnx` (+ `.onnx.data`, `tokenizer/`, `export_meta.json`) under `models/qwen_v2_5_onnx/`.
2. **Backend (FastAPI):**
   ```bash
   cd backend
   uvicorn app:app --host 127.0.0.1 --port 8000
   ```
   Point `MONGO_URI` to a local/private MongoDB instance (or use the offline CLI's SQLite store `.codeshield/history.sqlite` with `python -m codeshield history`).
3. **Frontend (React + TypeScript):**
   ```bash
   cd frontend
   VITE_API_URL=http://127.0.0.1:8000 npm run dev
   ```
4. **Offline CLI / Hooks:**
   ```bash
   python -m codeshield init
   python -m codeshield scan --range HEAD~1..HEAD --use-model --format sarif --out codeshield.sarif
   ```
