# CodeShieldAI

**Local-first, offline-capable security scanner & hybrid ML platform.**  
Catch leaked secrets (including Git history), vulnerable dependencies across 5 ecosystems, unsafe archives, multi-language code & IaC bugs, cross-file taint flows, and calibrated ONNX ML risk signals — without uploading your private code.

[![Offline CI](https://github.com/Sia3136/CodeShieldAI/actions/workflows/codeshield-tests.yml/badge.svg)](https://github.com/Sia3136/CodeShieldAI/actions/workflows/codeshield-tests.yml)
[![Release](https://img.shields.io/github/v/release/Sia3136/CodeShieldAI)](https://github.com/Sia3136/CodeShieldAI/releases/tag/v6.0.0)
[![PyPI](https://img.shields.io/pypi/v/codeshield-scanner?label=PyPI)](https://pypi.org/project/codeshield-scanner/)
[![Open VSX](https://img.shields.io/open-vsx/v/Sia3136/codeshield-offline?label=Open%20VSX)](https://open-vsx.org/extension/Sia3136/codeshield-offline)
[![Docs](https://img.shields.io/badge/docs-MkDocs-indigo)](https://sia3136.github.io/CodeShieldAI/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

[Docs](https://sia3136.github.io/CodeShieldAI/) · [Web Demo](https://code-shield-ai-brown.vercel.app) · [Blog Post](https://medium.com/@siarozani3136/the-scanner-that-cried-wolf-8be1234817c0) · [Test Results](docs/testresults.md) · [Limitations](docs/LIMITATIONS.md) · [Changelog](docs/CHANGELOG.md)

---

## Quick Start (30 Seconds)

```bash
# Install the offline CLI (zero cloud credentials, zero telemetry)
pip install codeshield-scanner

# Scan your repo + full local Git history for secrets and vulnerabilities
codeshield scan --all --with-history --skip-tests --skip-examples

# Install a fast local pre-commit hook on staged files
codeshield init

# Export SARIF (GitHub Code Scanning) or PDF reports
codeshield scan --all --skip-tests --format sarif --out report.sarif
```

---

## What It Detects

- **Secrets & Git History:** Redacted credential patterns + entropy checks across working trees and local Git commit history (including deleted secrets, with incremental SQLite checkpoints and shallow-clone warnings).
- **Large Files & Archives:** Smart `>5 MB` file streaming (`1 MB` overlapping chunks, exact line numbers; skips binaries/minified dumps cleanly) plus Zip-Slip / symlink blocking in `.zip` and `.tar` archives.
- **Multi-Language Rules, AST & Taint:** Rules for Python, JS/TS, Java, Go, Rust, C/C++, PHP, C#, Ruby, and IaC (`Dockerfile`, Compose, IAM); `tree-sitter` AST parsing across **5 languages** (`C`, `C++`, `Java`, `Go`, `Rust`); cross-file taint tracking across **3 languages** (`Python`, `JS/TS`, `Go`).
- **Offline 5-Ecosystem CVEs:** Parses manifests and transitive lockfiles across **PyPI, npm, Maven, Go, and crates.io** using a weekly SHA-256-verified offline OSV snapshot (`codeshield update-db --from-release`).
- **Optional Local INT8 ONNX ML:** Calibrated `Qwen2.5-Coder-1.5B` (`c_cpp`, `java`) and `0.5B` FP-triage reranker (`--triage`) running locally via `onnxruntime`.
- **Fast Repeat Scans:** Content-addressed SQLite `file_scan_cache` (`6.96×–30.08×` faster on warm repeat runs).

---

## Offline vs. Cloud

- **Offline Local Mode (Primary):** CLI (`codeshield-scanner`), Git hooks, Open VSX / VS Code extension (`Sia3136.codeshield-offline`), Docker CLI (`ghcr.io/sia3136/codeshield:cli-latest`), and GitHub Action (`Sia3136/CodeShieldAI@v6.0.0`) run strictly locally and do not transmit source code to an external scanning service.
- **Hosted Web Demo (Optional):** [code-shield-ai-brown.vercel.app](https://code-shield-ai-brown.vercel.app) (**Vercel → Fly.io `116 MB` FastAPI → Modal serverless ONNX**). Pasted snippets and public GitHub URLs are sent to Fly.io / Modal; use the offline CLI for private codebases.

---

## Verified Highlights

Full tables, 95% bootstrap CIs, Bandit comparison, and live `CodeBERT`/`GraphCodeBERT` diffs live in [**`docs/testresults.md`**](docs/testresults.md).

| Evaluation | Verified Result | Report |
|---|---|---|
| **Offline CI Suites** | **`14 / 14` PASS** (`0` failures) | [`docs/testresults.md`](docs/testresults.md) |
| **30 Multi-Lang Repos** | **`12 / 12` vulnerable repos `BLOCK`**; `0` false `BLOCK`s on `express`, `flask`, `requests`, `cobra`, `logrus`, `spring-petclinic`, `mini-redis` | [`reports/v5_2_full_benchmark_matrix.md`](reports/v5_2_full_benchmark_matrix.md) |
| **CodeShield vs. Bandit (`5` Py repos)** | **`96.4%` less noise** on `flask` + `requests` (`1` hit / `0 BLOCK` vs `28` hits), plus taint & 47 OSV CVEs | [`reports/v6_0_bandit_comparison.md`](reports/v6_0_bandit_comparison.md) |
| **Large Multi-Collaborator Repos** | **`15,164` commits streamed in `53.29s`**; `0.28–0.35s` incremental; **`6.96×–30.08×`** SQLite cache speedup | [`reports/v6_0_large_repo_benchmark.md`](reports/v6_0_large_repo_benchmark.md) |
| **PrimeVul C/C++ (`24,788` fns)** | `Qwen2.5-Coder-1.5B` (`t=0.82`): **F1 `0.2461`**, **FPR `2.32%`** vs `GraphCodeBERT` F1 `0.0931`, FPR `41.74%` (`z=104.71, p<1e-16`) | [`reports/v6_0_codebert_vs_qwen_live.md`](reports/v6_0_codebert_vs_qwen_live.md) |
| **MegaVul Java (`6,088` fns)** | `Qwen2.5-Coder-1.5B` (`t=0.505`): **`ROC-AUC 0.9010`**, **`PR-AUC 0.4908`**, **F1 `0.4845`**, FPR `4.58%` | [`reports/v6_0_bootstrap_ci.md`](reports/v6_0_bootstrap_ci.md) |
| **OOD Rejection Gate** | Python (`42.2%` pair acc) & JS (`94.6%` FPR) ML models **intentionally rejected** on unseen Zenodo pairs | [`ml/README.md`](ml/README.md) |

---

## Project Structure

| Folder | Description | Guide |
|---|---|---|
| [`codeshield/`](codeshield/) | Core offline CLI & scanner (`pip install codeshield-scanner`, `_bundled/`, `14` test suites) | [README](codeshield/README.md) |
| [`backend/`](backend/) | FastAPI service (`Fly.io`) + serverless ONNX worker (`Modal`) | [README](backend/README.md) |
| [`frontend/`](frontend/) | React 18 + Vite + TypeScript web dashboard (`Vercel`) | [README](frontend/README.md) |
| [`ml/`](ml/) | Training, calibration, ONNX export, OOD evaluation & benchmarks | [README](ml/README.md) |
| [`vscode-extension/`](vscode-extension/) | Live on-save IDE diagnostics (`Open VSX` + `.vsix`) | [README](vscode-extension/README.md) |
| [`deploy/`](deploy/) | Optional self-hosted `docker-compose.yml` & `Caddyfile` | [Self-Hosting](docs/self-hosting.md) |
| [`docs/`](docs/) | Getting Started, `testresults.md`, `LIMITATIONS.md`, `CHANGELOG.md`, `plan.md`, `logs.md` | [Docs Index](docs/README.md) |
| [`notebooks/`](notebooks/) · [`reports/`](reports/) · [`scripts/`](scripts/) | Kaggle notebooks, verified reports & weekly OSV updater | [Reports](reports/README.md) |

---

## Contributing & License

- See [`.github/CONTRIBUTING.md`](.github/CONTRIBUTING.md), [`.github/CODE_OF_CONDUCT.md`](.github/CODE_OF_CONDUCT.md), [`.github/SECURITY.md`](.github/SECURITY.md), and [`.github/ACCESSIBILITY.md`](.github/ACCESSIBILITY.md).
- Released under the [MIT License](LICENSE).
