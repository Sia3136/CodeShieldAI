# CodeShieldAI Frontend (React + Vite + TypeScript · Vercel)

**Live Production App:** https://code-shield-ai-brown.vercel.app  
**Connected API:** https://codeshield-api-siya.fly.dev (configured via `VITE_API_URL`)

The frontend provides a browser dashboard for scanning code snippets, comparing ML models side-by-side (`CodeShield-Rules` vs `Qwen2.5-Coder-1.5B` via Modal vs optional local `CodeBERT`/`GraphCodeBERT`), scanning GitHub repositories, viewing analytics charts, and exporting PDF reports.

---

## 1. Key Files & Folder Structure

### Entrypoints & Styling
| File | Purpose |
|---|---|
| `src/main.tsx` | React 18 root mount. |
| `src/App.tsx` / `src/app/App.tsx` | Top-level router & layout shell (Landing, Scanner, Dashboard, Account). |
| `src/ScanPage.tsx` | Dedicated snippet scanning page wrapper. |
| `src/app/DashboardView.tsx` | Analytics & history dashboard container. |
| `src/styles/{index,tailwind,theme,fonts}.css` | Tailwind v4 theme variables & typography. |
| `vercel.json` | SPA rewrites (`/auth/callback`), COOP header for OAuth popups, and `ignoreCommand` (skips Vercel rebuilds when commits don't touch `frontend/`). |
| `.env.production` | Sets `VITE_API_URL=https://codeshield-api-siya.fly.dev` (zero Hugging Face URLs). |

### Feature Components (`src/app/components/`)
| File | Purpose |
|---|---|
| `LandingPage.tsx` / `HeroStatsBar.tsx` / `Workflow.tsx` | Hero overview, live highlights, and pipeline walkthrough. |
| `VulnerabilityScanner.tsx` / `ScanForm.tsx` | Main snippet scanner UI wired to `POST /scan` & `POST /scan/compare`. |
| `ModelSelector.tsx` | Lets users pick `CodeShield-Rules`, `Qwen2.5-Coder-1.5B` (C/C++/Java via Modal), `CodeBERT`, or `GraphCodeBERT`; displays live availability from `GET /models/benchmarks`. |
| `ModelComparisonChart.tsx` | Side-by-side benchmark & latency chart comparing models honestly (incl. `FPR` & `PR-AUC`). |
| `CodeViewer.tsx` | Line-numbered syntax/highlight viewer pinpointing exact vulnerable lines & suggested fixes. |
| `SampleCodes.tsx` | One-click vulnerable/safe sample snippets across languages for quick demos. |
| `RepositoryScanner.tsx` | Public/connected GitHub repo scanner UI calling `POST /scan/repository`. |
| `AnalyticsDashboard.tsx` / `EnhancedAnalyticsDashboard.tsx` / `VulnerabilityDashboard.tsx` | Severity breakdown, CWE distribution, top risky files, and scan trends. |
| `AttackSurfaceMap.tsx` | Visual mapping of flagged files and risk hotspots. |
| `ScanHistory.tsx` | Lists prior scans and drill-down reports (when auth/DB is configured). |
| `AuthModal.tsx` / `GitHubAuth.tsx` / `UserProfileButton.tsx` / `UserAccountPage.tsx` | Optional email/password, GitHub OAuth, and Google OAuth UI. |
| `ThemeProvider.tsx` / `ThemeToggle.tsx` | Light/dark mode persistence. |
| `ui/*` | Reusable shadcn/ui primitives (Radix + Tailwind). |

### API Clients & Helpers (`src/lib/`)
| File | Purpose |
|---|---|
| `api.ts` | Core Axios client using `import.meta.env.VITE_API_URL \|\| '/api'` (`120s` timeout + 1× retry for cold starts); exposes `scanCode`, `compareModels`, `fetchModelBenchmarks`. |
| `auth-api.ts` | Login, signup, token verification, and logout requests. |
| `github-api.ts` | Lists connected user repositories and branches via backend. |
| `analytics-api.ts` | Fetches aggregated dashboard metrics. |
| `pdf-export.ts` | Client-side downloadable PDF report generator (`jsPDF`/`html2canvas`). |
| `utils.ts` | `cn()` Tailwind class-merge helper. |

### OAuth Callback Pages (`public/`)
- `callback.html`, `github-callback.html`, `google-callback.html` — static redirect handlers pointing directly at `https://codeshield-api-siya.fly.dev` (local dev falls back to `/api`).

---

## 2. Run Locally & Deploy

```bash
cd frontend
npm install
VITE_API_URL=http://127.0.0.1:8000 npm run dev   # dev server at http://localhost:5173
npm run build                                      # production build -> dist/ (vite v6.4.6)
```

### Vercel Deployment Checklist
- **Env Var:** `VITE_API_URL=https://codeshield-api-siya.fly.dev` (baked in at build time — redeploy after changing!).
- **Live verified (`2026-12-29`):** serving `/assets/index-CPleYTrE.js` with `fly.dev: True`, `hf.space: False`, and strict CORS `PASS` (`HTTP 200`, matching `ACAO`).
- **Build security:** `npm audit` reduced from `19 → 1` (`0` critical; remaining `1` high is nested build-time dev dep `@tailwindcss/oxide@4.1.12 → tar@7.5.24`, not shipped in the browser bundle).
