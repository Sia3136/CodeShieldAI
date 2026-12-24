# CodeShieldAI — Verified Limitations & Real-World Testing Report

_Last updated: 2026-12-24 (`v3.4.0`)_

This document records **every real limitation, false positive, false negative, dataset flaw, and OOD failure** observed while benchmarking CodeShield across **13 real-world repositories** and multiple ML evaluations. Nothing is hidden or cherry-picked.

---

## 1. Real-World Repository Benchmark Results (`v3.4.0`, 100% Offline)

| Repository | Language / Type | Decision | Files | Findings | Time | Honest Verdict |
|---|---|---|---:|---:|---:|---|
| **`hardik05/Damn_Vulnerable_C_Program`** | Vuln C | `BLOCK` | 54 | `103` (`dvcp.c`: `11` real; `dvcp_patched.c`: `1` real residual `CWE-190`) | `3.69s` | Strong after `v3.1.1`; `0` FPs on `target/`/`.d` |
| **`stephenbradshaw/vulnserver`** | Vuln C (Windows TCP) | `BLOCK` | 5 | `9` (`9/9` real `strcpy`) | `0.25s` | Spotless (`0` FPs) |
| **`lirantal/vulnerable-c-and-cpp`** | Vuln C/C++ | `BLOCK` | 13 | `6` (all real: `CWE-120/190/415/416`) | `0.30s` | Spotless (`0` FPs) |
| **`antirez/sds`** | **Safe C library** | **`PASS`** | 9 | **`0`** | `0.46s` | Spotless (`0` FPs) |
| **`DaveGamble/cJSON`** | **Safe C89 library** | `BLOCK` | — | `CWE-120` (`strcpy`/`sprintf`/`strcat`) | — | **Known noise:** flags literal-source `strcpy(out, "null")` and pre-sized `sprintf` |
| **`adeyosemanputra/pygoat`** | Vuln Python | `BLOCK` | 451 | `18` (`-62%` noise vs v2.6) | `5.50s` | All critical + 4 `python-taint` flows preserved |
| **`pallets/flask`** | **Safe Python framework** | **`WARN`** | 231 | **`1`** (`src/flask/cli.py:1021` `os.environ.get` → `open`) | `15.89s` | **99.6% clean** (`0` false `BLOCK`s, `0` rule/secret FPs) |
| **`OWASP/NodeGoat`** | Vuln JS/Express | `BLOCK` | 86 | `8` (`-81%` noise vs v2.6; all real/redacted) | `6.02s` | Spotless |
| **`cr0hn/vulnerable-node`** | Vuln JS/Express | `BLOCK` | 118 | `24` (2 AWS keys, `eval`, SQLi, **3 real `js-taint` flows**, secrets) | `9.33s` | Strong; minor FP on `DOMParser(..., "text/html")` (`CWE-611`) |
| **`expressjs/express`** | **Safe Node/JS framework** | `BLOCK` | 216 | `60` | `15.38s` | **Known noise:** `test/` string-literal `eval(...)`, `examples/` demo secrets (`'keyboard cat'`), `.ejs` `<%- include('../header') -%>` (`CWE-22`) |
| **`digininja/DVWA`** | Vuln PHP | `BLOCK` | 240 | `94` | `17.19s` | Catches SQLi + `eval()`, **known noise** on static DDL `mysqli_query` (`$create_db`/`$create_tb`) |
| **`spring-projects/spring-petclinic`** | **Safe Java Spring Boot** | **`PASS`** | 123 | **`0`** | `9.46s` | Spotless (`0` FPs) |

*(Note: `logicalhacking/DVJA` returned HTTP 404 when attempted for vulnerable Java testing.)*

---

## 2. ML Model Limitations & Honest OOD Rejections

### Production ML Scope (Active)
- **`c_cpp` (`PrimeVul v0.1`, `2.21%` vuln):** `PR-AUC = 0.1715`, `ROC-AUC = 0.8662`, `F1 = 0.2461`, `FPR = 2.32%`.
- **`java` (`MegaVul`, `5.70%` vuln):** `PR-AUC = 0.4908`, `ROC-AUC = 0.9010`, `Best-F1 = 0.4845`, `FPR<=2%` `F1 = 0.4646` (`P=0.5587`, `FPR=1.90%`), `FPR<=1%` `P = 0.6928` (`FPR=0.89%`). Exported to `MatMulNBits` INT8 ONNX (`2,300.6 MB`, `max_abs_diff = 0.0745`).

### Rejected Models (Do NOT Ship)
1. **Python (`S-AIR-L/PyCode-Vul`, MIT):**
   - In-distribution `test`: `PR-AUC = 0.9977`, `F1 = 0.9844` — **MISLEADING!**
   - Root cause found via audit: **only 12–13 vulnerable repos exist in the entire dataset**, with **100% repo overlap** between `train` and `test` and `+49%` longer vulnerable functions.
   - **Unseen OOD Zenodo (`500` pairs):** `ROC-AUC = 0.4364`, **pairwise ranking accuracy = `42.20%`** (worse than coin flip!), `FPR = 25.80%`.
2. **JavaScript (`Kaggle 10-CWE + sijjeel/js-vuln-dataset`):**
   - In-distribution `test`: `PR-AUC = 0.9568`, `F1 = 0.8740` — **MISLEADING!**
   - Root cause: `~45.6%` balanced ratio plus **minified/broken JS fragments** from `sijjeel` (e.g., `mxGraph` fragments).
   - **Unseen OOD Zenodo (`500` pairs):** `ROC-AUC = 0.5750`, pairwise ranking accuracy = `54.20%`, **`FPR = 94.60%`**.
3. **Earlier rejected experiments:** `v2.4.1` paired-only ranking loss (`PR-AUC 0.0413`, `FPR 42.39%`), `v2.4.3` `1:1` ratio (`FPR 21.07%`), naive dynamic `QInt8` (`Spearman r = 0.1814`), and `QUInt8` fallback (`max_abs_diff = 2.2875` vs PyTorch on Java).

### Behavioral Limitations of Active ML Models
- **Length/complexity bias:** PrimeVul-trained C/C++ Qwen scores `vulnserver.c:ConnectionHandler` at **`0.8543`** (`WARN(strict)`) while scoring the 3-line remote stack overflow `vulnserver.c:Function1()` (`strcpy`) at **`0.0110`** (`PASS`). Deterministic rules remain essential for short unsafe calls.
- **Spoiler-comment sensitivity:** Stripping comments in `v3.1.1` ablation dropped demo-repo scores by **`-0.0978` to `-0.1622`** (`dvcp.c:ProcessImage`, `dvcp_patched.c:ProcessImage`, `program3.c:main`). `vulnserver.c:ConnectionHandler` (no spoiler comments) held steady at `0.8543`.
- **Recall vs FPR trade-off:** At PrimeVul-locked thresholds (`t=0.745`/`0.820`), un-commented `dvcp.c:ProcessImage` (`0.6680`) passes.
- **Prior-shift ECE drift:** Temperature scaling slightly increased ECE (`v2.3`: `0.1144 → 0.1235`; `v2.4.2`: `0.0659 → 0.0815`) because `train` has higher vulnerability prevalence than real code.
- **CPU latency:** Uncached `MatMulNBits` INT8 inference is slow on CPU (`~10s/fn` on 512 tok in Kaggle CPU benchmark; `24–95s` model load locally, `48–66s` for `ConnectionHandler`). Always prefer `--staged`/`--range` with SQLite caching (`0.036 ms/fn` hit).
- **No line-level patch generation:** ML scores flag functions/files, not exact lines or auto-generated code diffs.

---

## 3. Rule Engine, Taint & Scanner Limitations

### False Positives Observed in Real Repos (Queued for `v4`)
1. **C89 string-literal `strcpy` / pre-sized `sprintf` (`cJSON`):** `strcpy(output, "null")` triggers `CRITICAL` `BLOCK`. Should downgrade string-literal `strcpy` to `WARN` or distinguish variable vs literal sources.
2. **String-literal code patterns in `test/` (`express`):** `'javascript:eval(...)'` inside a JS string literal in `test/res.redirect.js:115` triggers `CRITICAL` `CWE-94` `BLOCK`.
3. **Demo secrets in `examples/` (`express`):** placeholder strings like `'keyboard cat'` and `'manny is cool'` trigger `BLOCK` / `WARN`.
4. **Template includes (`express`):** `.ejs` static `<%- include('../header') -%>` triggers `CWE-22` path traversal (add `.ejs` static include exemption).
5. **HTML `DOMParser` (`vulnerable-node`):** `new DOMParser().parseFromString(html, "text/html")` triggers `CWE-611` XXE even though `"text/html"` does not expand XML external entities.
6. **PHP static DDL queries (`DVWA`):** `mysqli_query($conn, $create_db)` / `$create_tb` triggers `CRITICAL` `CWE-89` without checking if the query string contains user input.
7. **Low-risk CLI env-var opens (`flask`):** `os.environ.get` → `open(...)` in `src/flask/cli.py:1021` fires a `HIGH` `TAINT-CWE-22` warning (reasonable for web apps, noisy in local CLIs).

### Known Coverage & Architecture Gaps
- **Clean scan ≠ safe code:** Regex + heuristic taint + ML cannot prove absence of vulnerabilities.
- **Line-based C/C++ heuristics vs full CFG:** Complex branching (nested `if`/`else` pointer lifetimes, cross-function `free()`, aliasing) can still produce false alarms or misses.
- **Dynamic calls missed by cross-file taint:** Both `taint_python.py` and `taint_js.py` miss dynamic dispatch (`getattr`, computed property calls, middleware registries, reflection).
- **Local Git hooks are bypassable:** Developers can run `git commit --no-verify` unless mirrored in CI (`codeshield-pr.yml`).
- **Offline advisory freshness:** `data/offline_osv.json` must be refreshed periodically via `scripts/update_offline_osv.py` to catch newly disclosed CVEs.
- **Binary screening:** Magic-byte signatures detect and skip binaries (never execute them), and optional ClamAV/YARA can miss novel malware.
- **Standalone wheel coupling:** `codeshield/scanner.py` still imports `backend/hybrid_detection.py` and `ml/` via `sys.path` until extracted into a self-contained package.
- **Dataset licensing & provenance:** Check upstream redistribution terms for `MegaVul` (GPL-3.0 / Kaggle mirror) and Zenodo records before commercial bundling; `PrimeVul` and `PyCode-Vul` are MIT.
- **Untested areas:** Vulnerable Java repo (e.g., `OWASP/WebGoat` or `OWASP/wrongsecrets`), `OWASP Juice Shop`, live `gitleaks`/ClamAV/YARA integrations, and large-scale end-to-end offline OSV snapshot runs.
