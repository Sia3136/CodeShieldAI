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

---

## 4. Code-Level & Operational Limitations (Found in Full Sweep)

1. **Offline OSV schema mismatch (`deps.py` vs `scripts/update_offline_osv.py`):**
   - `codeshield/deps.py` looks up `osv_db.get(f"{eco}:{name}", [])` at the top level, while `scripts/update_offline_osv.py` outputs `{"generated_at": ..., "ecosystems": {"pypi": {"pkg": [...]}}}`. Needs alignment before live OSV snapshots work automatically.
2. **Dependency scanning scope & missing version-range matching:**
   - `deps.py` only parses `requirements*.txt` and `package.json` (not `pom.xml`, `build.gradle`, `go.mod`, `Cargo.toml`, `pyproject.toml`, `Gemfile`, or `composer.json`) and matches **package names only** (not vulnerable version ranges).
   - `data/offline_osv.json` and `data/offline_packages.json` are not generated/bundled yet, so offline dep scanning currently relies only on the 6-entry built-in `KNOWN_MALICIOUS` map.
3. **Java ML local model & method parsing:**
   - `models/qwen_v3_2_java_onnx/` is exported on Kaggle but not yet downloaded locally (only the LoRA adapter `models/qwen_v3_2_java/` is present), so `--use-model` skips Java scoring until placed in `models/`.
   - `ml/parser_treesitter.py` currently parses **C/C++ functions only**, so Java ONNX scoring runs on whole `.java` files instead of individual methods.
4. **Hardcoded `v2.4` metadata in `merge_and_export_onnx.py`:**
   - Exporting non-C/C++ adapters writes C/C++ default calibration values (`T=1.35`, `warn=0.745`, `strict=0.82`) into `export_meta.json`. `codeshield/model_onnx.py` correctly overrides this from `config/thresholds.json`, so standalone `export_meta.json` should not be used directly for Java.
5. **Archive gate supports ZIP-format only:**
   - `codeshield/gates.py` inspects `PK\x03\x04` archives (`.zip`, `.whl`, `.jar`, `.egg`) for Zip-Slip/symlinks/size/depth. `.tar`, `.gz`, and `.tgz` files are skipped as binaries without entry-level inspection.
6. **File size & scan timeout limits:**
   - Files larger than **`5 MB`** are skipped (reported under `unscanned`), and default scan timeout is **`120s`**.
7. **No inline suppression comments:**
   - Suppressions are stored in SQLite via `codeshield suppress <fingerprint> --reason "..."` — inline comments like `# codeshield: ignore` or `// nosec` are not supported yet.
8. **No `gitleaks` / `ClamAV` / `YARA` bundled:**
   - Binary malware screening and Gitleaks integration are opt-in and only run if installed separately on `PATH`; otherwise built-in redacted regex/entropy and magic-byte gates run alone.
9. **Web app & CI limitations:**
   - Hosted Hugging Face Spaces free-tier backend sleeps after idle periods.
   - `frontend/` + `backend/` self-hosting requires external MongoDB and OAuth env vars (`.env.example`); the offline CLI does not.
   - `codeshield/tests/` runs only offline rule/taint/policy tests in CI (no ONNX model inference tests in GitHub Actions due to the 2.3 GB weights).
