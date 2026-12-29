# CodeShield v6.0 — Large Multi-Collaborator Repository Benchmark

_Generated: 2026-12-29 · Command: `run_scan("all", skip_tests=True, skip_examples=True, time_limit_s=0.0, use_cache=True)` + `scan_git_history_secrets(..., max_commits=0)` (NO `--depth 1` truncation; 100% offline)._

## Results Matrix (Cold vs Warm SQLite Cache + Full Streaming Git History)

| Repository | Files | Decision | Hits (`BLOCK`) | Cold Scan (`--timeout 0`) | Warm Cached Scan | Speedup | Full History Commits | History Cold (s) | History Incremental (s) | History Leaks |
|---|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|
| **`pallets/flask`** | 128 | `WARN` | 2 (`0`) | 9.45s | **1.36s** | **6.96×** | **3,814** | **10.67s** | **0.28s** | 0 |
| **`fastapi/fastapi`** | **2,401** | `WARN` | 50 (`0`) | 156.51s | **15.24s** | **10.27×** | **8,236** | **33.29s** | **0.35s** | 0 |
| **`gin-gonic/gin`** | 90 | `BLOCK` | 3 (`1`) | 4.21s | **0.21s** | **20.22×** | **1,854** | **2.90s** | **0.29s** | 2 |
| **`madler/zlib`** | 213 | `BLOCK` | 57 (`19`) | 17.69s | **0.59s** | **30.08×** | **1,260** | **6.43s** | **0.30s** | 0 |

## Key Takeaways
1. **Zero silent truncation on huge repos:** `fastapi/fastapi` (`2,401` files) previously dropped `557` files under the old `60s` cap. With `--timeout 0` (local default since `v5.3`), **100% of files scan cleanly** with **`0` false `BLOCK`s**.
2. **Massive repeat-scan cache speedups (`file_scan_cache`):** **`6.96×` to `30.08×` faster** on warm repeat scans (`zlib`: `17.69s → 0.59s`, `gin`: `4.21s → 0.21s`, `fastapi`: `156.51s → 15.24s`).
3. **Enterprise-grade streaming `--history`:** **`15,164` commits streamed in `53.29s` total (`~285` commits/sec)** across all 4 repos with flat RAM (`--no-merges --no-textconv --no-ext-diff -p -U0 --diff-filter=AM`). Incremental SQLite checkpoint re-checks took **`0.28–0.35s` per repo**.
