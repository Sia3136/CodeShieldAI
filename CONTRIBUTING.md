# Contributing to CodeShieldAI

Thank you for contributing to **CodeShieldAI**! Every contribution — bug reports, rule improvements, false-positive fixes, documentation updates, and benchmarks — helps make offline security scanning more accurate and honest.

## Getting Started

1. Fork the repository and clone your fork:
   ```bash
   git clone https://github.com/<your-username>/CodeShieldAI.git
   cd CodeShieldAI
   ```
2. Install the CLI in editable mode with minimal dev dependencies:
   ```bash
   pip install -e .
   pip install numpy tree-sitter tree-sitter-c tree-sitter-cpp tree-sitter-java tree-sitter-go tree-sitter-rust
   ```
3. Run the **14 offline test suites** before submitting a PR:
   ```bash
   for f in codeshield/tests/test_*.py; do python "$f" || exit 1; done
   ```

## Important Contribution Rules

- **Keep `_bundled/` in sync:** Whenever you edit `backend/hybrid_detection.py`, `ml/parser_treesitter.py`, `ml/scan_cache.py`, `ml/windowing.py`, or `config/thresholds.json`, copy the updated file into `codeshield/_bundled/` (enforced by `test_v4_1_regressions.py`).
- **Never commit secrets, datasets, or model weights:** Keep `data/`, `models/`, `.env`, `.onnx`, `.data`, `.safetensors`, `.sqlite`, and `.zip` out of Git. For test fixtures, split dummy tokens (e.g., `"AK" + "IA" + "..."`) so GitHub Push Protection isn't triggered.
- **No unverified ML claims:** Any new ML model must be evaluated on **leak-free, imbalanced splits** and pass an **out-of-distribution (OOD) gate (`ROC-AUC >= 0.75`)** before being proposed for production.
- **Honest false-positive/negative reporting:** If a rule causes noise on real open-source repositories, document it in [`docs/LIMITATIONS.md`](docs/LIMITATIONS.md) and add a regression test.
- **Documentation & Changelog:** Update `docs/CHANGELOG.md` and relevant docs (`README.md`, `docs/testresults.md`) when changing behavior or adding rules.

## Pull Request Process

1. Create a focused branch (`feat/...`, `fix/...`, or `docs/...`).
2. Fill out the Pull Request template completely.
3. Ensure **all 14/14 offline CI checks** pass.
4. Keep changes minimal, clear, and well-tested.
