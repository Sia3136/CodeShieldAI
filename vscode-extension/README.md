# CodeShield Offline VS Code Extension

Lightweight local extension that runs `python -m codeshield scan --file <path> --format json` automatically on save (`<200 ms`, **100% offline**, zero telemetry) and renders inline squigglies with CWE IDs and fix guidance.

## Run Locally (Development Host)
1. Open `vscode-extension/` in VS Code.
2. Press **F5** to launch the Extension Development Host.
3. Ensure `pip install -e .` was run from the repo root so `python -m codeshield` is available (or configure `codeshield.pythonPath`).
