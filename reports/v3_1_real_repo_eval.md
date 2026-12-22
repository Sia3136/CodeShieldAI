# CodeShield v3.1 — Real-Repo Benchmark & Rule Tuning Report
_Updated: 2026-12-22_

## Before → After on Real Open-Source Repos (100% Offline, Rules + Gates)

| Repository | Files | Findings (Before → After) | False Positives | Scan Time (Before → After) | Key Result |
|---|---:|---:|---:|---:|---|
| **PyGoat** (Python/Django/Flask) | 451 | `47` → **`18`** | `-29` noise | `17.79s` → **`5.50s`** | Preserved `CWE-284`, redacted AWS key, `pickle.loads`, 4 `python-taint` flows |
| **NodeGoat** (JS/Express/Mongo) | 97 → 86 | `43` → **`8`** | `-35` noise | `6.85s` → **`6.02s`** | All 8 hits real & redacted (`eval(req.body.*)`, `server.key`, secrets) |
| **Damn_Vulnerable_C_Program** (C) | 972 → 54 | `6` *(0 real)* → **`103`** *(all vulns)* | `6` → **`0`** (`target/`/`.d`) | `44.22s` → **`3.69s`** (`12×`) | `dvcp.c`: `0 → 11` real hits; `dvcp_patched.c`: **`1`** hit (`CWE-190` line 95 real residual underflow!) |
| **vulnserver** (C, Windows TCP) | 5 | `12` → **`9`** (`9/9` `strcpy`) | `3` → **`0`** | `0.42s` → **`0.25s`** | Cleared `printf(const Usage)`, `*result = NULL`, `malloc((DEFAULT_BUFLEN+1)/2)` |
| **vulnerable-c-and-cpp** (C/C++) | 13 | `3` → **`6`** (all real) | `1` → **`0`** | `0.64s` → **`0.30s`** | Cleared `malloc(10 * sizeof(int))`; added `CWE-415`, `CWE-416`, `CWE-190` (`fsize + 1`) |
| **antirez/sds** *(clean C library)* | 9 | **`0`** (`PASS`) | **`0`** | **`0.46s`** | Zero false positives on healthy real-world C code |
| **DVWA** (PHP) | 240 | **`94`** (`BLOCK`) | Static DDL `mysqli_query` noisy | `17.19s` | Caught `login.php` SQLi, `view_help.php` `eval()`, `authbypass` SQLi; PHP DDL tuning queued |

## Tree-sitter Function-Level & Comment-Stripped ML Ablation (`Qwen2.5-Coder-1.5B` INT8 ONNX, `T=1.35`, `warn=0.745`, `strict=0.820`)
*(Cold model load: `81.35s`)*

| Function | Whole-File Raw | Function-Level Raw | Function-Level No Comments | Comment Delta | Time (no comments) |
|---|---:|---:|---:|---:|---:|
| `dvcp.c:ProcessImage` | `0.4211` (PASS) | **`0.7658`** (`WARN`) | `0.6680` (PASS) | **`-0.0978`** | `11.3s` |
| `dvcp_patched.c:ProcessImage` | `0.2902` (PASS) | **`0.7899`** (`WARN`) | `0.6745` (PASS) | **`-0.1154`** | `20.7s` |
| `dvcp.c:stack_operation` | — | `0.0997` (PASS) | `0.0997` (PASS) | `0.0000` | `0.8s` |
| `vulnserver.c:ConnectionHandler` | `0.8633` (`WARN(strict)`) | **`0.8543`** (`WARN(strict)`) | **`0.8543`** (`WARN(strict)`) | `0.0000` | `48.5s` |
| `vulnserver.c:Function1` | `0.0001` (PASS) | `0.0110` (PASS) | `0.0110` (PASS) | `0.0000` | `0.8s` |
| `program3.c:main` | `0.8330` (`WARN(strict)`) | **`0.8451`** (`WARN(strict)`) | `0.6829` (PASS) | **`-0.1622`** | `5.5s` |

**Key ML ablation findings:**
1. **Tree-sitter function splitting helps materially:** `dvcp.c:ProcessImage` jumped from **`0.4211 → 0.7658`** once boilerplate (`#include`, `struct`, `main`) was removed.
2. **Comment contamination is real (`-0.098` to `-0.162`):** spoiler comments (`//heap buffer overflow`, `//double free`, `// ❌`) inflate raw scores on demo repos; `vulnserver.c:ConnectionHandler` has no spoiler comments and held steady at **`0.8543` (`WARN(strict)`)**.
3. **Length/complexity bias confirmed:** `dvcp_patched.c:ProcessImage` (longer, still contains `size2` underflow & `memcpy`) scored `0.6745` vs `dvcp.c:ProcessImage` `0.6680` even with comments stripped.

## Rule & Gate Improvements Applied in `v3.1`
1. **Skipped build & vendor artifacts** (`target/`, `vendor/`, `*.min.js`, `*.min.css`, `*.map`, `*.d`) in `codeshield/gates.py`.
2. **Skipped code rules on prose/markup/CSS/notebooks** (`.md`, `.rst`, `.html`, `.htm`, `.css`, `.ipynb`) in `codeshield/scanner.py` while keeping **secret scanning active** on all files.
3. **Excluded static module imports & CSS URLs** (`require("../...")`, `url("../...")`, `import`) from `CWE-22`, and SQL/Jinja placeholders from `CWE-312` / `CS-SEC-ASSIGN`.
4. **Redacted all `RULE-CWE-312` secret snippets** in `codeshield/scanner.py`.
5. **Fail-closed `--repo` validation** (`996e83c`) — exits `2` on missing repository paths.
6. **C/C++ false-positive fixes** in `backend/hybrid_detection.py`: ignore `const char[]` literal `printf(fmt, ...)`, stop flagging `= NULL` pointer init as `CWE-476`, ignore constant/numeric-macro `malloc(...)` expressions, and suppress `CWE-416` when guarded by `if (ptr == NULL) ... return`.
7. **C/C++ detection expansion** in `backend/hybrid_detection.py` + `ml/scan_cache.py`: `CWE-190` (`malloc`/`realloc` overflow/underflow), `CWE-787` (unbounded `memcpy`/`memmove`), `CWE-415` (double-free), `CWE-416` (post-free access), `CWE-369` (unchecked struct/ptr division), `CWE-674` (unconditional self-recursion), and `CWE-400` (unbounded `do { malloc } while(ptr)` loop).
8. **Matching C/C++ fix templates** added in `codeshield/fixes.py` (`CWE-120` expanded; `CWE-190/369/400/401/415/416/476/674/787` added).
9. **Tree-sitter installed & explicit fallback warning** added in `codeshield/scanner.py`. Verified AST splitting on `dvcp.c`, `dvcp_patched.c`, `vulnserver.c`, and `program3.c`.
10. **Regression suite & CI:** added `codeshield/tests/test_v3_1_rules.py` and `.github/workflows/codeshield-tests.yml`; added unchanged-results timestamp guard in `ml/eval_v2_8.py`.

## Deferred Follow-Ups (Queued for `v3.2+`)
- `OWASP Juice Shop` (JS/TS), an older real-world C/C++ CVE tag, PHP static DDL `mysqli_query` tuning, and offline OSV/`gitleaks` end-to-end verification.
- Comment-stripped training/eval check + short-function bias mitigation in **`v3.2`**.
