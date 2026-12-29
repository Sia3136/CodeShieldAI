# `scripts/` — Automation & Offline Database Utilities

| Script | Invoked By | Purpose |
|---|---|---|
| `update_offline_osv.py` | `codeshield update-db` & `.github/workflows/update-offline-osv.yml` (Monday `03:00 UTC` cron) | Downloads bulk vulnerability snapshots from OSV across **5 ecosystems** (`PyPI`, `npm`, `Maven`, `Go`, `crates.io`), extracts compact SemVer range/severity records into `data/offline_osv.json` (`~9.6 MB`, `12,500+` advisories), and writes `offline_osv.json.sha256` for air-gapped verification. |
