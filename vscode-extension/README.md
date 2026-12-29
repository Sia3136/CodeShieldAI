# CodeShield Offline Security Scanner — VS Code / Open VSX Extension (`v6.0.0`)

**Open VSX Registry:** [`Sia3136.codeshield-offline`](https://open-vsx.org/extension/Sia3136/codeshield-offline)  
**GitHub Release `.vsix`:** [`codeshield-offline-6.0.0.vsix`](https://github.com/Sia3136/CodeShieldAI/releases/tag/v6.0.0)

Real-time, **100% offline** on-save vulnerability, secret, and intra-file taint diagnostics inside VS Code, Cursor, VSCodium, and Windsurf — powered by [`codeshield-scanner`](https://pypi.org/project/codeshield-scanner/) with **zero telemetry and zero cloud calls**.

---

## 1. Prerequisites & Installation

1. Install the Python CLI once:
   ```bash
   pip install codeshield-scanner
   ```
2. Install the extension via **one** of:
   - **Cursor / VSCodium / Windsurf (Open VSX):** Search **`CodeShield Offline Security Scanner`** (`Sia3136.codeshield-offline`).
   - **VS Code (`.vsix` from GitHub Release `v6.0.0`):**
     ```bash
     code --install-extension codeshield-offline-6.0.0.vsix
     ```

---

## 2. What Runs on Save (`<200 ms`)

Whenever you save a file (or run **`CodeShield: Scan Current File`** from the Command Palette), [`extension.js`](extension.js) invokes:
```bash
python -m codeshield scan --file "<active-file>" --format json
```
- **Redacted secret detection** (AWS, GitHub, OpenAI, Google, Slack, Private Keys, high-entropy assignments)
- **Multi-language vulnerability rules & IaC checks** (Python, JS/TS, Java, Go, Rust, C/C++, PHP, C#, Ruby, Dockerfile, Compose, IAM)
- **Single-file source-to-sink taint analysis** (Python, JS/TS, Go — SQLi, CMDi, XSS, SSRF, path traversal)
- Maps `BLOCK` findings to red **Errors** and `WARN` findings to yellow **Warnings** on the exact line, including CWE IDs and suggested fixes.

---

## 3. Extension Settings

| Setting | Default | Description |
|---|---|---|
| `codeshield.pythonPath` | `"python"` | Path to the Python interpreter where `codeshield-scanner` is installed (e.g. `.venv/Scripts/python.exe`). |
| `codeshield.scanOnSave` | `true` | Automatically scan the active file on every save. |
