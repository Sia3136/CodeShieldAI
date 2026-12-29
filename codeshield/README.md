# `codeshield/` — Core Offline Security Scanner & CLI Package (`v6.0.0`)

**PyPI Package:** [`codeshield-scanner`](https://pypi.org/project/codeshield-scanner/) (`pip install codeshield-scanner`)  
**GitHub Action:** `uses: Sia3136/CodeShieldAI@v6.0.0` · **Docker:** `ghcr.io/sia3136/codeshield:cli-latest`

`codeshield/` is the **100% offline, zero-telemetry static analysis & hybrid ML core** powering the CLI, Git `pre-commit` / `pre-push` hooks, VS Code / Open VSX extension, GitHub Action, Docker CLI, and FastAPI backend. Scanned code **never leaves your machine**.

---

## 1. Install & Quick Commands

```bash
# Minimal offline install (rules + secrets + taint + 5-eco OSV + Git history; only requires numpy)
pip install codeshield-scanner

# Optional local AST + INT8 ONNX ML extras (tree-sitter C/C++/Java/Go/Rust + onnxruntime + tokenizers)
pip install "codeshield-scanner[ml]"

# Full working-tree + streaming full-history secret audit
codeshield scan --all --with-history --skip-tests --skip-examples

# Install <1s Git pre-commit gate (+ opt-in --with-push-ml)
codeshield init

# Refresh SHA-256-verified 5-ecosystem CVE snapshot (PyPI, npm, Maven, Go, crates.io)
codeshield update-db --from-release
```

---

## 2. 8-Stage Deterministic + Hybrid ML Pipeline

1. **File, Binary & Archive Gate (`gates.py`):** Skips build artifacts (`node_modules/`, `target/`, `.git/`), screens binaries by magic bytes, blocks **Zip-Slip / symlink traversal** inside `.zip`/`.tar`/`.tgz`/`.gz`, and handles **`>5 MB` files** via a 2-step peek (`8 KB` binary/minified skip → **`1 MB` overlapping chunk stream** with `4 KB` overlap and exact line numbers).
2. **Redacted Secret & Streaming Git-History Scanner (`secrets.py`, `scanner.py`):** Built-in high-precision regexes + Shannon entropy + optional local `gitleaks --redact`, plus streaming `git log --all --no-merges --no-textconv --no-ext-diff -p -U0 --diff-filter=AM` with incremental SQLite checkpoints (`0.28–0.35s`) and `still_in_head` tracking. **Secret values are always masked.**
3. **Tree-Sitter AST Function Splitter (`_bundled/parser_treesitter.py`):** Extracts exact function/method spans and line numbers across **C, C++, Java, Go, and Rust**.
4. **Multi-Language Deterministic Rule & IaC Engine (`_bundled/hybrid_detection.py`):** Keyword-gated vulnerability detection across Python, JS/TS, Java (JDBC + Spring `@Query`/`JdbcTemplate`), Go, Rust (`unsafe`, `Command`, `sqlx`), C/C++ (`CWE-120/134/190/369/400/415/416/674/787`), PHP, C#, Ruby, plus Compose/IAM/Dockerfile IaC and `CWE-862` IDOR route hints.
5. **Cross-File Taint Analysis (`taint_python.py`, `taint_js.py`, `taint_go.py`):** Traces untrusted HTTP inputs across imports/exports into SQLi (`CWE-89`), CMDi (`CWE-78`), XSS (`CWE-79`), SSRF (`CWE-918`), and path traversal (`CWE-22`) sinks while respecting parameterized queries and sanitizers.
6. **5-Ecosystem Offline OSV & Lockfiles (`deps.py`):** Parses manifests + transitive lockfiles (`requirements*.txt`, `pyproject.toml`, `poetry.lock`, `package.json`, `package-lock.json`, `pom.xml`, `build.gradle`, `go.mod`, `go.sum`, `Cargo.toml`, `Cargo.lock`, `Gemfile`, `composer.json`), checks known-malicious packages (`CWE-506`), skips duplicate/withdrawn advisories, and downgrades open-ended ranges to `LOW`.
7. **Optional Calibrated INT8 ONNX ML & FP-Triage (`model_onnx.py`, `triage.py`):**
   - `Qwen2.5-Coder-1.5B` `MatMulNBits` INT8 (`c_cpp` `T=1.35, t=0.745/0.82`; `java` `T=1.1616, t=0.505/0.75`) via `--use-model` / `--smart-ml` (`64.8%–94.6%` benign functions skipped).
   - `Qwen2.5-Coder-0.5B` FP-Triage reranker (`t=0.425`, `-28.0%` rule FPs at `87.4%` recall) via `--triage` (never downgrades secrets, archive escapes, or malicious deps).
8. **SQLite Cache, Suppressions & Exporters (`store.py`, `reports.py`):** Content-addressed `file_scan_cache` (**`6.96×–30.08×`** warm repeat speedup), `model_cache` (`0.036 ms/fn`), audited suppressions requiring a written reason, and **Terminal / JSON / SARIF 2.1.0 / PDF** reports.

---

## 3. Every File in `codeshield/` Explained

| File / Directory | Purpose |
|---|---|
| `__init__.py` / `__main__.py` | Package version (`6.0.0`), `RULES_VERSION` (`rules-v6.0`), model version IDs, and `python -m codeshield` entrypoint. |
| `cli.py` | CLI parser & subcommands: `init`, `scan` (`--staged`, `--range`, `--file`, `--history`, `--all`, `--with-history`, `--use-model`, `--smart-ml`, `--triage`, `--workers`, `--no-cache`, `--timeout`), `suppress`, `history`, `update-db`, `download-models`. |
| `scanner.py` | Main orchestrator (`run_scan`, `scan_git_history_secrets`, `decide_action`), colocated test filtering (`*_test.go`, `test_*.py`, `*_test.rs`, `benches/`), OSV dedup, and `BLOCK` / `WARN` / `PASS` policy. |
| `gates.py` | Path exclusions, binary magic-byte signatures, Zip-Slip/symlink ZIP & TAR inspectors, `is_minified_text`, and `iter_text_chunks` (`>5 MB` streaming). |
| `secrets.py` | Redacted secret patterns (AWS, GitHub, Fine-Grained PAT, OpenAI, Slack, Google, Private Keys, high-entropy assignments) + optional `gitleaks` bridge. |
| `deps.py` | 14-format manifest & lockfile parsers, `KNOWN_MALICIOUS` blocker, OSV semver range matcher, and slopsquatting allowlist checker. |
| `taint_python.py` | Python `ast` call-graph + cross-file & `--file` source-to-sink taint analyzer. |
| `taint_js.py` | JS/TS `require`/`import` resolver + Express/Fastify route-to-sink taint analyzer. |
| `taint_go.py` | Go `net/http` / Gin / Echo cross-file taint analyzer (prepared-statement aware). |
| `model_onnx.py` | Offline `onnxruntime` runner (`MatMulNBits` INT8, `2048`-token sliding windows, calibrated temperature scaling, 8-thread CPU execution). |
| `triage.py` | Standalone `tokenizers` + `onnxruntime` loader (`6.3s` boot) for the `0.5B` FP-triage reranker (`t=0.425`, in-domain `c_cpp`/`java` default). |
| `store.py` | Local SQLite store (`.codeshield/history.sqlite`): `scans`, `suppressions`, `model_cache`, `file_scan_cache`, and `history_scan_state`. |
| `fixes.py` | Actionable CWE remediation templates (`CWE-22` through `CWE-1333`). |
| `reports.py` | Terminal, JSON, GitHub Code Scanning **SARIF 2.1.0**, and pure-Python **PDF** report formatters. |
| `_bundled/` | Self-contained copies of `hybrid_detection.py`, `parser_treesitter.py`, `scan_cache.py`, `windowing.py`, and `thresholds.json` so the `.whl` works standalone outside the repo (drift-checked in CI). |
| `tests/` | **14 offline regression & security test suites** (`test_v2_6_offline.py` → `test_v5_5_history_streaming.py`, `14/14 PASS`). |
