"""
Offline Secret Scanner with Redacted Output (CodeShield v2.6)
=============================================================
- Uses local `gitleaks` CLI (with --redact) when installed on PATH.
- Always runs built-in high-precision key patterns + Shannon entropy checks.
- ALWAYS redacts secret values before returning or printing any finding.
"""

import json
import math
import re
import shutil
import subprocess
import tempfile
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List, Tuple

SECRET_PATTERNS: List[Tuple[str, str, str, re.Pattern]] = [
    ("CS-SEC-AWS", "AWS Access Key ID", "CRITICAL", re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("CS-SEC-GH", "GitHub Token", "CRITICAL", re.compile(r"\b(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}\b")),
    ("CS-SEC-GHPAT", "GitHub Fine-Grained PAT", "CRITICAL", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{30,}\b")),
    ("CS-SEC-OPENAI", "OpenAI / API Secret Key", "CRITICAL", re.compile(r"\bsk-[A-Za-z0-9_-]{24,}\b")),
    ("CS-SEC-SLACK", "Slack Token", "CRITICAL", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{20,}\b")),
    ("CS-SEC-GOOGLE", "Google API Key", "CRITICAL", re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b")),
    ("CS-SEC-PRIVKEY", "Private Key Block", "CRITICAL", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----")),
    (
        "CS-SEC-ASSIGN",
        "Hardcoded Secret Assignment",
        "HIGH",
        re.compile(
            r"""(?i)\b(password|passwd|api_key|apikey|secret|client_secret|access_token|auth_token|private_key)\s*[:=]\s*["']([^"']{12,})["']"""
        ),
    ),
]

PLACEHOLDER_HINTS = ("example", "placeholder", "your_", "changeme", "dummy", "fake", "sample", "xxxx", "<", "${", "{{", "}}")


def redact_secret(value: str) -> str:
    """Never expose raw secret values in terminal, JSON, SARIF, or PDF output."""
    if not value:
        return "****"
    if "PRIVATE KEY" in value:
        return "-----BEGIN [REDACTED] PRIVATE KEY-----"
    if len(value) <= 8:
        return "****"
    return f"{value[:4]}****{value[-4:]}"


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def scan_secrets_in_text(code: str, file_path: str) -> List[Dict[str, Any]]:
    """Scan a text blob using built-in secret patterns + entropy screening (redacted output)."""
    findings: List[Dict[str, Any]] = []
    if not code:
        return findings

    for lineno, line in enumerate(code.splitlines(), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith(("#", "//")) and "KEY" not in stripped.upper() and "TOKEN" not in stripped.upper():
            continue

        for rule_id, title, severity, pattern in SECRET_PATTERNS:
            m = pattern.search(line)
            if not m:
                continue

            matched = m.group(0)
            if rule_id == "CS-SEC-ASSIGN":
                val = m.group(2)
                low_line = line.lower()
                if any(env in low_line for env in ("os.getenv", "os.environ", "process.env", "getenv(", "settings.")):
                    continue
                if any(ph in val.lower() for ph in PLACEHOLDER_HINTS):
                    continue
                if shannon_entropy(val) < 3.2:
                    continue
                redacted_line = line.replace(val, redact_secret(val)).strip()[:180]
                severity_out = "CRITICAL" if shannon_entropy(val) >= 4.0 else severity
            else:
                val = matched
                redacted_line = line.replace(val, redact_secret(val)).strip()[:180]
                severity_out = severity

            findings.append({
                "rule_id": rule_id,
                "cwe_id": "CWE-798",
                "title": title,
                "severity": severity_out,
                "file": file_path,
                "line": lineno,
                "snippet": redacted_line,
                "message": f"Confirmed secret pattern ({title}) detected; value redacted.",
                "fix": "Revoke/rotate this credential immediately and load it via environment variables or a secret manager.",
                "source": "secret-scan",
                "action": "BLOCK",
            })
            break  # One secret hit per line

    return findings


def run_gitleaks_if_available(code: str, file_path: str) -> List[Dict[str, Any]]:
    """Run local `gitleaks` CLI (offline, --redact) on a temp file and always delete it."""
    gitleaks = shutil.which("gitleaks")
    if not gitleaks:
        return []

    findings: List[Dict[str, Any]] = []
    with tempfile.TemporaryDirectory(prefix="codeshield_gl_") as tmpdir:
        tmp_file = Path(tmpdir) / Path(file_path).name
        report_file = Path(tmpdir) / "report.json"
        tmp_file.write_text(code, encoding="utf-8", errors="ignore")
        try:
            subprocess.run(
                [
                    gitleaks, "detect", "--no-git", "--no-banner", "--redact",
                    "--source", str(tmp_file),
                    "--report-format", "json",
                    "--report-path", str(report_file),
                ],
                capture_output=True,
                text=True,
                timeout=30,
            )
            if report_file.exists():
                data = json.loads(report_file.read_text(encoding="utf-8") or "[]")
                for item in data:
                    findings.append({
                        "rule_id": f"GITLEAKS-{item.get('RuleID', 'SECRET')}",
                        "cwe_id": "CWE-798",
                        "title": f"Secret detected by Gitleaks ({item.get('RuleID', 'secret')})",
                        "severity": "CRITICAL",
                        "file": file_path,
                        "line": int(item.get("StartLine", 1)),
                        "snippet": str(item.get("Match", "[REDACTED]"))[:120],
                        "message": "Gitleaks flagged a secret (value redacted).",
                        "fix": "Revoke/rotate this credential and move it out of source control.",
                        "source": "gitleaks",
                        "action": "BLOCK",
                    })
        except Exception:
            pass
    return findings
