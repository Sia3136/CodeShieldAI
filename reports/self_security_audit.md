# CodeShieldAI — Self-Security Audit & Cleanup Report

_Generated: 2026-12-27 (`v4.5.0`) — dogfooding `codeshield scan --all` & `codeshield scan --history --max-commits 200`_

## 1. Git History Secret Audit (`89` commits, `--history`)
- **Result:** **`0` real production credentials leaked.**
- All `5` hits flagged across `89` commits are intentional fake/example strings:
  - `codeshield/tests/test_v4_2_lang_rules.py` (test fixture `AKIA...EXAMPLE` inside temp repo test)
  - `frontend/src/app/components/CodeViewer.tsx` (UI demo snippet)
  - `frontend/src/app/components/SampleCodes.tsx` (`3` intentional vulnerable demo snippets)

## 2. Real Dependency Advisories Found (`offline-osv`, `9.58 MB` 5-eco snapshot)
Our brand-new `v4.5` lockfile parser (`package-lock.json`) found real transitive advisories in `frontend/`:

| File | Package | Severity | Advisory IDs |
|---|---|---|---|
| `frontend/package-lock.json` | **`tar`** | **`CRITICAL` / `HIGH`** | `GHSA-23hp-3jrh-7fpw`, `GHSA-343g-5v7x-x325`, `GHSA-3wwj-8j6r-q339` |
| `frontend/package-lock.json` + `package.json` | **`axios`** | `HIGH` | `GHSA-26pv-57r2-4g6r`, `GHSA-32c9-gh73-v4mq`, `GHSA-35jp-ww65-95wh` |
| `frontend/package-lock.json` + `package.json` | **`vite`** | `HIGH` | `GHSA-4w7w-66w2-5vf9`, `GHSA-587h-7wmj-h5pm` |
| `frontend/package-lock.json` | **`dompurify`** | `HIGH` | `GHSA-39q2-94rc-95cp`, `GHSA-55q2-fjhq-7xh7` |
| `frontend/package-lock.json` | **`nanoid`** | `HIGH` | `GHSA-28wg-ghj8-5hjv`, `GHSA-2v37-7h3g-55p8` |
| `frontend/package-lock.json` | `yaml` / `picomatch` | `HIGH` | `GHSA-48c2-rrv3-qjmp`, `GHSA-3v7f-55p6-f55p` |
| `frontend/package-lock.json` | `@babel/core` | `LOW` | `GHSA-4x5r-pxfx-6jf8` |
| `pyproject.toml` | `numpy` *(unpinned)* | `HIGH` | `GHSA-2fc2-6r4j-p65h`, `GHSA-5545-2q6w-2gh6` |

> **Resolved (2026-12-27):** Ran safe `npm audit fix` (no `--force`) + upgraded `vite` `6.3.5 → 6.4.6` (same major).
> - **`npm audit`:** **`19 → 1` (`3 CRITICAL → 0`, `10 HIGH → 1`, `5 MODERATE → 0`, `1 LOW → 0`)** — only transitive dev dep `tar` (`HIGH`) remains.
> - **CodeShield `offline-osv` (`frontend/package-lock.json`):** **`16 → 6`** (`vite`, `dompurify`, `nanoid`, `yaml`, `picomatch`, `@babel/core` all cleared; remaining: `3` `tar` + `3` `axios` range-check advisories to inspect).
> - **Production build:** `vite v6.4.6` **`✓ built`** (`3,862` modules, **`0` errors**).

## 3. False Positive Caught & Fixed via Dogfooding
- **`backend/google_auth.py:89, 122`** triggered false `CWE-918` SSRF because the constant name `GOOGLE_USERINFO_URL` contained the substring `"user"`.
- **Fixed** in `backend/hybrid_detection.py` (+ `_bundled/`): SSRF check now requires concrete input expressions (`req.`, `request.`, `params[`, `query[`, `body.`, `\binput\b`, `\buser_url\b`, `\buser_input\b`, `\btarget_url\b`), clearing both false positives cleanly.
- Other rule-engine self-hits (`hybrid_detection.py`, `fixes.py`, `taint_python.py`, `backend/app.py` pattern tables, `data_eval/ai_generated_benchmark.json`, `SampleCodes.tsx`) are intentional rule definitions/fixtures.

## 4. Folder Cleanup Completed
- Archived completed `v3.2` notebooks (`v3_2_*.ipynb`) → `notebooks/archive/` so `notebooks/` shows only active **`v4_4_fp_triage_t4x2.ipynb`**.
- Removed temporary scan reports (`.codeshield_self_*.json`) and all `__pycache__/` directories.
