# CodeShieldAI — Local-First Offline Security Scanner (v2.8.0)

**CodeShield** is an **offline-capable CLI, Git-hook, and CI/CD security scanner** (with an optional self-hosted web dashboard) that detects **secrets, malicious/invented dependencies, unsafe archives/binaries, rule-based vulnerabilities, cross-file Python taint flows, and fine-tuned ML risk (C/C++)** *before code ever leaves a developer's machine*.

- **Tags:** `v1.0.0` (frozen baseline) → `v2.0.0` … `v2.8.0` (complete v2 roadmap)
- **Full engineering log:** [logs.md](logs.md) · **Version roadmap:** [plan.md](plan.md) · **v3 plan:** [docs/v3-plan.md](docs/v3-plan.md) · **Self-hosting:** [docs/self-hosting.md](docs/self-hosting.md) · **Reports:** [`reports/`](reports/)

---

## How CodeShield v2 Works

1. **File gate:** skips unsafe/noisy paths (`.git`, `node_modules`, `venv`, `data`, `models`) and detects binaries by magic-byte signature (never executes them; optional local ClamAV/YARA).
2. **Archive gate:** inspects ZIP-like archives without extracting — blocks Zip-Slip path traversal, symlink escapes, oversized payloads, and deep nesting.
3. **Secret scan:** built-in key patterns + Shannon entropy + optional local `gitleaks --redact` (**values are always redacted in output**).
4. **Dependency check:** parses `requirements.txt` / `package.json` against known malicious packages + optional offline OSV JSON & package-name list (catches AI-invented packages).
5. **Parser & rules:** Tree-sitter C/C++ function parsing + keyword-gated multi-language rules (skips **98.2%** of rule categories on average).
6. **Cross-file taint tracer (Python):** AST call-graph & source-to-sink tracing across files (`routes.py → helpers.py → db.py`).
7. **Offline ML model (C/C++):** calibrated **Qwen2.5-Coder-1.5B** LoRA (`1:5` ratio) exported to **ONNX `MatMulNBits` INT8** (`2.3 GB`, `2.58 GB` RAM, `Spearman r = 0.9991` vs FP32), cached in SQLite (`0.036 ms/fn`).
8. **Decision policy:** **`BLOCK`** on confirmed secrets, Zip-Slip/symlink escapes, malicious packages, or `CRITICAL` rule hits. Model-only findings **`WARN`** and a low model score **never cancels** a critical rule hit.
9. **Reports & history:** terminal, JSON, **SARIF 2.1.0**, and self-contained PDF 1.4. All history, caches, and reason-required suppressions stay locally in SQLite (`.codeshield/history.sqlite`) — **zero telemetry**.

---

## Verified Version 2 Results (`v2.0.0` → `v2.8.0`)

### 1. v1 Dataset Audit (`v2.0.0`)
Audited the full `523,956`-row parent pool (`data/v1_merged`) behind v1's 50k subset:
- **`15,718`** normalized duplicates in `train`, **`1,997`** conflicting-label functions globally
- Cross-split leakage: `train ∩ valid = 3,608`, `train ∩ test = 3,636`, `valid ∩ test = 542`
- Token lengths (`n=50,000`): **`44.89%` > 256 tokens**, **`25.69%` > 512 tokens**
- Cleaned leak-free replacement: **`primevul_clean_v2_1`** (`0` duplicates, `0` conflicts, `0` overlap across splits; `valid = 2.48%` vuln, `test = 2.21%` vuln).

### 2. Unseen PrimeVul `test.jsonl` (`24,788` C/C++ functions, `549` vulnerable)

| Model | Threshold | Precision | Recall | F1 | PR-AUC | ROC-AUC | FPR |
|---|---:|---:|---:|---:|---:|---:|---:|
| CodeBERT (`v2.0` baseline) | `0.8500` | 0.0444 | 0.9672 | 0.0849 | 0.1163 | — | 47.13% |
| GraphCodeBERT (`v2.0` baseline) | `0.8500` | 0.0490 | 0.9490 | 0.0931 | 0.1141 | — | 41.74% |
| Qwen2.5-Coder-1.5B `v2.4.2` (Raw) | `0.5000` | 0.1394 | 0.4863 | 0.2166 | **0.1715** | **0.8662** | 6.80% |
| Qwen2.5-Coder-1.5B `v2.4.2` (`Best-F1` lock) | `0.7450` | 0.1877 | 0.3443 | 0.2429 | **0.1715** | **0.8662** | 3.37% |
| **Qwen2.5-Coder-1.5B `v2.4.2` (`FPR ≤ 2%` lock)** | **`0.8200`** | **0.2170** | 0.2842 | **0.2461** | **0.1715** | **0.8662** | **2.32%** |
| Qwen2.5-Coder-1.5B `v2.4.2` (`FPR ≤ 1%` lock) | `0.9000` | **0.2719** | 0.1694 | 0.2088 | **0.1715** | **0.8662** | **1.03%** |

- **vs GraphCodeBERT on unseen test:** F1 **`2.6×`** (`0.0931 → 0.2461`), PR-AUC **`+50%`** (`0.1141 → 0.1715`, `7.8×` random `0.0221`), Precision **`4.4×`**, FPR **`18×` lower** (`41.74% → 2.32%`).
- **Honest negative results logged:**
  - Sliding-window max-pooling on noisy v1 models (`v2.2`) amplified FPR on `>512`-token functions (`86%–99%`), while single-window `257–512` reduced GraphCodeBERT FPR by `11.3 pts`.
  - Paired-only ranking loss (`v2.4.1`) regressed `PR-AUC` to `0.0413` due to catastrophic forgetting of safe code.
  - Balanced `1:1` ratio (`v2.4.3`, Ep 1) lagged at `PR-AUC = 0.1173`, `FPR = 21.07%` (confirming `1:5` > `1:3` > `1:1`).

### 3. Quantization & CPU Speed (`v2.5.0`, `50` functions, `512` tokens)

| Model | Disk (MB) | Load (s) | ms/fn (CPU) | Peak RAM (MB) | Spearman `r` vs FP32 | Status |
|---|---:|---:|---:|---:|---:|---|
| ONNX FP32 | 5,893.2 | 40.62 | 6,694.4 | 5,887.5 | 1.0000 | Reference |
| Naive `QInt8` | 1,479.8 | 8.64 | 3,633.5 | 2,783.2 | 0.1814 | Rejected |
| Safe `QUInt8` | 2,144.4 | 13.20 | 5,012.3 | 2,122.4 | 0.8339 | Fallback |
| **`MatMulNBits` INT8 WO** | **2,300.6** | **11.57** | 10,039.4 | **2,584.2** | **0.9991** | **Winner** |

- **SQLite cache lookup:** **`0.036 ms/fn`** · **Keyword-gated rules skipped:** **`98.2%`**

### 4. Multi-Language, Taint & CI/CD (`v2.6.0` → `v2.8.0`)
- **Offline tests (`v2.6.0`):** 5/5 passed (redacted secrets, binary/Zip-Slip/symlink gates, deps, **staged Git blob** scanning, suppression w/ reason, terminal/JSON/SARIF/PDF).
- **Simulated PR scan (`v2.7.0`):** **BLOCKED** cleanly with `5` valid **SARIF 2.1.0** findings across 4 files (AWS key redacted).
- **Python cross-file taint (`v2.8.0`):** **3/3 passed** (`2-file SQLi`, `3-file Command Injection`, `2-file Safe Parameterized SQL` ignored).
- **AI-generated code eval (`v2.8.0`, 12 snippets):** caught a real JS gap (`jwt.verify(..., { algorithms: ['none'] })`), fixed in `backend/hybrid_detection.py` → **`c_cpp / python / javascript` all `F1 = 1.0000`**.

---

## How to Access & Test Version 2

### 1. Run the Offline CLI (Zero Setup)
```bash
# Works directly from repo root (or run `pip install -e .` for bare `codeshield`)
python -m codeshield --help

# Install pre-commit (staged blobs, fast) & pre-push (range + cached ML model) hooks
python -m codeshield init

# Scan staged changes before commit (reads `git show :path`, NOT just disk)
python -m codeshield scan --staged

# Scan a commit range before push (add --use-model if models/qwen_v2_5_onnx/ is present)
python -m codeshield scan --range HEAD~1..HEAD --use-model --strict

# Full repo scan -> SARIF / JSON / PDF
python -m codeshield scan --all --format sarif --out codeshield.sarif
python -m codeshield scan --all --format pdf --out codeshield_report.pdf

# Suppress a false alarm (written reason REQUIRED) & inspect local history
python -m codeshield suppress <fingerprint> --reason "Intentional test fixture"
python -m codeshield history
```

### 2. Run All Automated Verification Suites
```bash
python codeshield/tests/test_v2_6_offline.py   # offline gates, secrets, hooks, reports
python codeshield/tests/test_v2_7_pr_scan.py   # simulated PR with planted flaws -> SARIF
python ml/eval_v2_8.py                         # AI-generated eval + cross-file Python taint
```

### 3. CI/CD & Optional Self-Hosted Web App
- **GitHub Action:** [`.github/workflows/codeshield-pr.yml`](.github/workflows/codeshield-pr.yml) — scans PR diffs, outputs `codeshield.sarif` artifact, supports self-hosted runners (`CODESHIELD_RUNNER=self-hosted`) and opt-in SARIF upload (`CODESHIELD_UPLOAD_SARIF=true`).
- **Self-hosted backend & dashboard:** see [docs/self-hosting.md](docs/self-hosting.md).

---

## Comparison vs Existing Solutions

| Capability | CodeShield v2 | Semgrep | CodeQL | Bandit | Gitleaks | Trivy |
|---|---|---|---|---|---|---|
| **100% offline / zero telemetry** | ✅ SQLite + local ONNX | ⚠️ OSS offline | ⚠️ Local CLI | ✅ | ✅ | ⚠️ Needs DB sync |
| **Staged-blob Git hook (`pre-commit`)** | ✅ built-in | ⚠️ manual | ❌ slow | ⚠️ manual | ✅ | ❌ |
| **Redacted secret scanning** | ✅ + optional Gitleaks | ⚠️ basic | ❌ | ❌ | ✅ best-in-class | ✅ |
| **Fine-tuned local ML risk (C/C++)** | ✅ Qwen2.5-Coder INT8 | ❌ | ❌ | ❌ | ❌ | ❌ |
| **Cross-file taint / data-flow** | ⚠️ Python AST (basic) | ⚠️ Pro tier | ✅ best-in-class | ❌ | ❌ | ❌ |
| **Rule ecosystem maturity** | ⚠️ custom multi-lang | ✅ huge | ✅ huge | ⚠️ Python only | N/A | ✅ huge |
| **Dependency / SCA DB freshness** | ⚠️ static/optional OSV | ⚠️ Supply Chain Pro | ❌ | ❌ | ❌ | ✅ best-in-class |
| **Calibrated F1/FPR benchmarks** | ✅ published PrimeVul | ❌ varies | ❌ varies | ❌ varies | N/A | N/A |

**Where we are stronger:** combines **calibrated, leak-free fine-tuned ML (C/C++)**, **strict offline privacy**, **staged-blob hooks**, **redacted secrets**, **dependency/slopsquatting hooks**, **archive/binary gates**, and **honest published metrics** in one lightweight tool.

**Where we are behind (and how v3 fixes it):** rule depth vs Semgrep, cross-file taint depth vs CodeQL (currently Python-only, misses reflection), live OSV DB freshness vs Trivy, ML coverage beyond C/C++, and uncached CPU latency (`~10s/fn` on non-VNNI CPUs).

---

## Limitations
- A clean scan does not prove code is safe.
- Fine-tuned ML accuracy claims (`PR-AUC = 0.1715, F1 = 0.2461, FPR = 2.32%`) cover **C/C++ only** until PyVul/JsVul are trained in v3.
- `MatMulNBits` INT8 runs at `~10s/fn` uncached on CPUs without AVX-VNNI (mitigated by `0.036 ms/fn` SQLite cache and running ML only on `--range` pre-push).
- ML scores don't pinpoint exact bug lines or generate context-aware patches.
- Local Git hooks can be bypassed (`--no-verify`) — pair with the GitHub Action PR gate.
- Offline OSV/package lists grow stale without periodic refresh.
- Binary screening misses novel malware; cross-file Python taint misses dynamic dispatch (`getattr`/`eval`).
