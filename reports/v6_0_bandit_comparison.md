# CodeShieldAI vs. Bandit — External Python SAST Comparison (`5` Repos)

_Both tools run 100% offline with tests/examples excluded (`CodeShield --skip-tests --skip-examples` vs `bandit -r -x */tests/*,*/test/*,*/examples/*`)._

| Repo | Type | CodeShield Decision | CS Code/Secret/Taint (`BLOCK`) | CS Cross-File Taint | CS Offline OSV | CS Time | Bandit Total (`H` / `M` / `L`) | Bandit Time |
|---|---|---|---:|---:|---:|---:|---|---:|
| `pygoat` | vuln | `BLOCK` | 18 (`10`) | 5 | 27 | 12.0s | 130 (`23` / `32` / `75`) | 4.804s |
| `Vulnerable-Flask-App` | vuln | `BLOCK` | 9 (`4`) | 1 | 13 | 0.723s | 9 (`1` / `2` / `6`) | 1.174s |
| `vulpy` | vuln | `BLOCK` | 18 (`8`) | 2 | 7 | 4.242s | 51 (`4` / `36` / `11`) | 1.485s |
| `flask` | benign | `WARN` | 1 (`0`) | 1 | 1 | 3.814s | 12 (`1` / `3` / `8`) | 1.939s |
| `requests` | benign | `WARN` | 0 (`0`) | 0 | 3 | 3.657s | 16 (`0` / `0` / `16`) | 1.534s |

## Honest Comparison Takeaways
- **Speed:** Bandit is faster on pure Python AST (`0.4–2.5s`) because it inspects only `.py` files with zero secret-entropy, cross-file taint, or 5-ecosystem OSV dependency checks.
- **Noise on benign production frameworks (`flask`, `requests`):** CodeShield emits **`0` false `BLOCK`s** (`0` code hits on `requests`, `1` taint hint on `flask`), whereas Bandit raises significantly more `LOW`/`MEDIUM` alerts across benign code.
- **Unique capabilities CodeShield adds beyond Bandit:** Cross-file Python taint (`CWE-89/78/79/918/22`), redacted secret + Git-history scanning, offline 5-ecosystem OSV lockfile CVEs, ZIP/TAR Zip-Slip inspection, and multi-language + calibrated ONNX support.
