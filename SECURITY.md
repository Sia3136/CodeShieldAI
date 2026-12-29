# Security Policy

## Supported Versions

| Version | Supported |
|---|---|
| `6.x` (Latest) | ✅ Supported |
| `4.5.x` | Security fixes only |
| `< 4.5` | ❌ End of life |

## Reporting a Vulnerability

**Please do NOT open a public GitHub issue for security vulnerabilities.**

Instead, please report security issues privately using **GitHub Private Vulnerability Reporting**:

1. Go to https://github.com/Sia3136/CodeShieldAI/security/advisories/new
2. Describe:
   - Affected component (`codeshield` CLI, `backend/` API, `frontend/`, GitHub Action, or Docker image)
   - Reproduction steps / proof of concept (never include real user secrets or API keys)
   - Impact assessment and suggested remediation (if known)

### What to Expect
- **Acknowledgment:** Within **72 hours**.
- **Triage & Fix Plan:** Within **7 days** for confirmed vulnerabilities.
- **Disclosure:** Coordinated disclosure after a patched release and `SHA256SUMS` update are published.

## Scope & Built-in Security Guarantees

- **Local-first CLI:** Never transmits scanned source code off the user's machine.
- **Secret redaction:** All detected secrets are masked before output or logging.
- **Hosted API (`backend/`):** Enforces HTTPS Git-host allowlists (`github.com`, `gitlab.com`), DNS-rebinding & private/metadata IP (`169.254.169.254`) SSRF protection, disabled Git hooks/submodules/textconv (`GIT_CONFIG_COUNT=4`), `50 MB` clone cap, `512 KB` snippet cap (`413`), and sliding-window rate limits (`429`).
- **Supply chain:** All release wheels, `offline_osv.json` snapshots (`db-latest`), and ONNX models support `SHA256SUMS` verification.
