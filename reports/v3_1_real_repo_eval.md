# CodeShield v3.1 — Real-Repo Benchmark & Rule Tuning Report
_Generated: 2026-12-22_

## Before → After on Real Open-Source Repos (100% Offline)

| Repository | Files (Before → After) | Findings (Before → After) | Noise Removed | Scan Time (Before → After) | Real Critical Hits Preserved |
|---|---:|---:|---:|---:|---|
| **PyGoat** (Python/Django/Flask) | 451 → 451 | `47` → **`18`** | **`-62%`** (`-29`) | `17.79s` → **`3.01s`** (`5.9×`) | Docker sock mounts (`CWE-284`), AWS key (`AKIA****CDEF`), `pickle.loads` (`CWE-502`), `python-taint` (`CWE-94`, `CWE-502`, `CWE-89`, `CWE-78`) |
| **NodeGoat** (JS/Express/Mongo) | 97 → 86 | `43` → **`8`** | **`-81%`** (`-35`) | `6.85s` → **`1.30s`** (`5.3×`) | All 3 `eval(req.body.*)` (`CWE-94`), private key (`server.key`), hardcoded `cookieSecret` / `zapApiKey` / test password (all redacted) |

## Rule & Gate Improvements Applied in `v3.1.0`
1. **Skipped vendor/minified assets** (`vendor/`, `*.min.js`, `*.min.css`, `*.map`) in `codeshield/gates.py`.
2. **Skipped code rules on prose/markup/CSS/notebooks** (`.md`, `.rst`, `.html`, `.htm`, `.css`, `.ipynb`) in `codeshield/scanner.py` while keeping **secret scanning active** on all files.
3. **Excluded static module imports & CSS URLs** (`require("../...")`, `url("../...")`, `import`) from `CWE-22` path traversal in `backend/hybrid_detection.py`.
4. **Excluded SQL clauses & Jinja/Mustache placeholders** (`SELECT ... FROM`, `WHERE`, `{{ ... }}`) from `CWE-312` and `CS-SEC-ASSIGN`.
5. **Redacted all `RULE-CWE-312` secret snippets** in `codeshield/scanner.py` (never printing raw hardcoded secret values).
6. **Fail-closed `--repo` validation** (`996e83c`) — exits `2` on non-existent repository paths instead of printing `PASS` with `0` files.
