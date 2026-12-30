<div align="center">

# CodeShieldAI

### Local-first, offline-capable security scanner & hybrid ML platform.

*Catch leaked secrets, Git history leaks, vulnerable dependencies across 5 ecosystems, unsafe archives, multi-language code & IaC bugs, cross-file taint flows, and calibrated ONNX risk signals — without uploading private code.*

<p>
  <a href="https://pypi.org/project/codeshield-scanner/"><img src="https://img.shields.io/pypi/v/codeshield-scanner?style=flat-square&color=0EA5E9&label=PyPI" alt="PyPI"></a>
  <a href="https://open-vsx.org/extension/Sia3136/codeshield-offline"><img src="https://img.shields.io/open-vsx/v/Sia3136/codeshield-offline?style=flat-square&color=8B5CF6&label=Open%20VSX" alt="Open VSX"></a>
  <a href="https://github.com/Sia3136/CodeShieldAI/releases/tag/v6.0.0"><img src="https://img.shields.io/badge/release-v6.0.0-10B981?style=flat-square" alt="Release v6.0.0"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-6366F1?style=flat-square" alt="MIT License"></a>
</p>

**[Documentation](https://sia3136.github.io/CodeShieldAI/)** · **[Web Demo](https://code-shield-ai-brown.vercel.app)** · **[Blog Post](https://medium.com/@siarozani3136/the-scanner-that-cried-wolf-8be1234817c0)** · **[Test Results](docs/testresults.md)** · **[Limitations](docs/LIMITATIONS.md)**

</div>

---

## Quick Start

```bash
pip install codeshield-scanner
codeshield scan --all --with-history --skip-tests --skip-examples
codeshield init
```

- `pip install` — Installs the standalone offline CLI (`numpy` only for core scanning).
- `codeshield scan` — Scans working tree + available local Git history for secrets and vulnerabilities.
- `codeshield init` — Installs a fast local `pre-commit` hook on staged files.

<details>
<summary><b>More ways to run (Docker, GitHub Action, IDE Extension, Exports)</b></summary>

<br>

```bash
# Export GitHub Code Scanning SARIF or PDF report
codeshield scan --all --skip-tests --format sarif --out report.sarif
codeshield scan --all --skip-tests --format pdf --out report.pdf

# Refresh SHA-256-verified 5-ecosystem offline CVE snapshot
codeshield update-db --from-release

# Docker CLI (zero Python setup)
docker run --rm -v "${PWD}:/repo:ro" ghcr.io/sia3136/codeshield:cli-latest scan --repo /repo --all --skip-tests
```

- **IDE Extension:** Search [`Sia3136.codeshield-offline`](https://open-vsx.org/extension/Sia3136/codeshield-offline) on Open VSX (Cursor / VSCodium / Windsurf) or install `codeshield-offline-6.0.0.vsix` from [GitHub Releases](https://github.com/Sia3136/CodeShieldAI/releases/tag/v6.0.0).
- **GitHub Action:** Add `uses: Sia3136/CodeShieldAI@v6.0.0` (see [`action.yml`](action.yml)).

</details>

---

## Architecture

```mermaid
flowchart LR
  subgraph Local["100% Offline Local Mode (Primary)"]
    IN["CLI · Hooks · IDE · CI"] --> GATE["Gate & >5 MB Stream"]
    GATE --> SEC["Secrets & Git History"]
    SEC --> RULE["Rules · 5-Lang AST · 3-Lang Taint"]
    RULE --> OSV["5-Eco Offline OSV DB"]
    OSV --> ML["Optional INT8 ONNX"]
    ML --> OUT["BLOCK / WARN / PASS"]
  end

  subgraph Cloud["Optional Hosted Web Demo"]
    UI["Vercel (React)"] --> API["Fly.io (116 MB FastAPI)"]
    API --> MOD["Modal (Serverless ONNX)"]
  end
```

> [!IMPORTANT]
> **Offline vs. Cloud:** The CLI, Git hooks, IDE extension, Docker image, and GitHub Action run locally and do not transmit source code to an external scanning service. The optional [Web Demo](https://code-shield-ai-brown.vercel.app) sends pasted snippets and public GitHub URLs to **Fly.io / Modal** — use the offline CLI for private codebases.

---

## Capabilities

| Layer | What It Does |
|---|---|
| **Secrets & Git History** | Redacted credential patterns + entropy checks across working trees and local Git history (including deleted commits), with incremental SQLite checkpoints and shallow-clone warnings. |
| **Large Files & Archives** | Streams `>5 MB` source files in `1 MB` overlapping chunks (exact line numbers; skips binaries & minified dumps cleanly) and blocks Zip-Slip / symlink traps in `.zip` & `.tar`. |
| **Rules, AST & Taint** | Multi-language rules + IaC (`Dockerfile`, Compose, IAM), `tree-sitter` AST parsing across **5 languages** (`C`, `C++`, `Java`, `Go`, `Rust`), and cross-file taint tracking across **3 languages** (`Python`, `JS/TS`, `Go`). |
| **Offline 5-Eco CVEs** | Parses manifests & transitive lockfiles for **PyPI, npm, Maven, Go, and crates.io** using a weekly SHA-256-verified offline OSV snapshot. |
| **Calibrated Local ML** | Optional `MatMulNBits` INT8 ONNX `Qwen2.5-Coder-1.5B` (`c_cpp`, `java`) + `0.5B` FP-triage reranker (`--triage`). Deterministic rules remain unbypassable for secret/critical blocks. |
| **Local Caching & Output** | Content-addressed SQLite cache (`6.96×–30.08×` faster warm repeat runs) and **Terminal / JSON / SARIF 2.1.0 / PDF** reports. |

---

## Verified Highlights

Full tables, 95% bootstrap confidence intervals, and reproducible scripts are tracked in [**`docs/testresults.md`**](docs/testresults.md).

| Benchmark | Result | Report |
|---|---|---|
| **Offline Test Suites** | **`14 / 14` PASS** (`0` failures) | [`docs/testresults.md`](docs/testresults.md) |
| **30 Multi-Language Repos** | **`12 / 12` vulnerable `BLOCK`**; `0` false `BLOCK`s on `express`, `flask`, `requests`, `cobra`, `logrus`, `spring-petclinic`, `mini-redis` | [`reports/v5_2_full_benchmark_matrix.md`](reports/v5_2_full_benchmark_matrix.md) |
| **CodeShield vs. Bandit** | **`96.4%` less noise** on `flask` + `requests` (`1` hit / `0 BLOCK` vs `28`), plus taint & 47 OSV CVEs | [`reports/v6_0_bandit_comparison.md`](reports/v6_0_bandit_comparison.md) |
| **Large-Repo Scaling** | **`15,164` commits streamed in `53.29s`**; `0.28–0.35s` incremental; **`6.96×–30.08×`** cache speedup | [`reports/v6_0_large_repo_benchmark.md`](reports/v6_0_large_repo_benchmark.md) |
| **PrimeVul C/C++ (`24,788` fns)** | `Qwen2.5-Coder-1.5B` (`t=0.82`): **F1 `0.2461`**, **FPR `2.32%`** vs `GraphCodeBERT` F1 `0.0931`, FPR `41.74%` (`p < 1e-16`) | [`reports/v6_0_codebert_vs_qwen_live.md`](reports/v6_0_codebert_vs_qwen_live.md) |
| **MegaVul Java (`6,088` fns)** | `Qwen2.5-Coder-1.5B` (`t=0.505`): **`ROC-AUC 0.9010`**, **`PR-AUC 0.4908`**, **F1 `0.4845`**, FPR `4.58%` | [`reports/v6_0_bootstrap_ci.md`](reports/v6_0_bootstrap_ci.md) |

> [!TIP]
> **Honesty over hype:** Both Python (`42.2%` pairwise acc) and JavaScript (`94.6%` FPR) ML classifiers looked strong in-distribution but **failed our unseen-pair OOD gate** — so they are intentionally excluded from production. See [`ml/README.md`](ml/README.md).

---

## Repository Guide

| Folder | Role | Docs |
|---|---|---|
| [`codeshield/`](codeshield/) | Core offline CLI & scanner (`codeshield-scanner`, `_bundled/`, `14` test suites) | [README](codeshield/README.md) |
| [`backend/`](backend/) | FastAPI API (`Fly.io`) & serverless ONNX worker (`Modal`) | [README](backend/README.md) |
| [`frontend/`](frontend/) | React 18 + Vite + TypeScript web dashboard (`Vercel`) | [README](frontend/README.md) |
| [`ml/`](ml/) | Training, calibration, ONNX export, OOD evaluation & benchmarks | [README](ml/README.md) |
| [`vscode-extension/`](vscode-extension/) | Live on-save IDE diagnostics (`Open VSX` + `.vsix`) | [README](vscode-extension/README.md) |
| [`deploy/`](deploy/) | Optional self-hosted `docker-compose.yml` & `Caddyfile` | [Self-Hosting](docs/self-hosting.md) |
| [`docs/`](docs/) | Getting Started, `testresults.md`, `LIMITATIONS.md`, `CHANGELOG.md`, `plan.md`, `logs.md` | [Docs Index](docs/README.md) |
| [`notebooks/`](notebooks/) · [`reports/`](reports/) · [`scripts/`](scripts/) | Kaggle notebooks, verified reports & weekly OSV updater | [Reports](reports/README.md) |

---

## Contributing & License

Contributions, false-positive reports, and rule improvements are welcome!  
Read [`.github/CONTRIBUTING.md`](.github/CONTRIBUTING.md) · [`docs/CODE_OF_CONDUCT.md`](docs/CODE_OF_CONDUCT.md) · [`.github/SECURITY.md`](.github/SECURITY.md) · [`docs/ACCESSIBILITY.md`](docs/ACCESSIBILITY.md).  
Released under the [MIT License](LICENSE).
