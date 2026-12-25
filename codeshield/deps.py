"""
Offline Dependency & Invented-Package Checker (CodeShield v2.6)
===============================================================
- Parses `requirements.txt` and `package.json`.
- Checks against built-in known malicious packages.
- Optionally checks an offline OSV JSON dump (`data/offline_osv.json`) if present.
- Flags suspicious unverified packages when an offline package-name list
  (`data/offline_packages.json`) is supplied (catches AI-invented / typosquat packages).
"""

import json
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

KNOWN_MALICIOUS = {
    "event-stream": "Compromised npm package (crypto wallet backdoor).",
    "ua-parser-js": "Historical compromised release (cryptominer/stealer).",
    "node-ipc": "Historical destructive payload release.",
    "colors": "Intentionally sabotaged v1.4.1+ release.",
    "ctx": "Historical malicious PyPI takeover.",
    "phpass": "Suspicious typosquat on PyPI.",
}


def parse_requirements(code: str) -> List[Dict[str, Any]]:
    deps = []
    for lineno, line in enumerate(code.splitlines(), start=1):
        s = line.strip()
        if not s or s.startswith("#") or s.startswith("-"):
            continue
        m = re.match(r"^([A-Za-z0-9_.\-]+)\s*(?:([=<>!~]+)\s*([A-Za-z0-9_.\-*]+))?", s)
        if m:
            deps.append({
                "ecosystem": "PyPI",
                "name": m.group(1).lower(),
                "version": m.group(3) or "",
                "line": lineno,
                "raw": s,
            })
    return deps


def parse_package_json(code: str) -> List[Dict[str, Any]]:
    deps = []
    try:
        data = json.loads(code)
    except json.JSONDecodeError:
        return deps
    for section in ("dependencies", "devDependencies"):
        block = data.get(section, {})
        if isinstance(block, dict):
            for name, ver in block.items():
                deps.append({
                    "ecosystem": "npm",
                    "name": name.lower(),
                    "version": str(ver),
                    "line": 1,
                    "raw": f'"{name}": "{ver}"',
                })
    return deps


def _load_json_optional(path: Optional[Path]) -> Any:
    if path and path.exists():
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except Exception:
            return None
    return None


def scan_dependencies(
    code: str,
    file_path: str,
    osv_db_path: Optional[Path] = Path("data/offline_osv.json"),
    allowlist_path: Optional[Path] = Path("data/offline_packages.json"),
) -> List[Dict[str, Any]]:
    base = Path(file_path).name.lower()
    if base.startswith("requirements") and base.endswith(".txt"):
        deps = parse_requirements(code)
    elif base == "package.json":
        deps = parse_package_json(code)
    else:
        return []

    osv_db = _load_json_optional(osv_db_path) or {}
    allow_raw = _load_json_optional(allowlist_path)
    allowsets: Dict[str, Set[str]] = {}
    if isinstance(allow_raw, dict):
        for eco, names in allow_raw.items():
            allowsets[eco.lower()] = {n.lower() for n in names}

    findings: List[Dict[str, Any]] = []
    for d in deps:
        name = d["name"]
        eco = d["ecosystem"]

        if name in KNOWN_MALICIOUS:
            findings.append({
                "rule_id": "CS-DEP-MALICIOUS",
                "cwe_id": "CWE-506",
                "title": f"Known malicious/compromised package: {name}",
                "severity": "CRITICAL",
                "file": file_path,
                "line": d["line"],
                "snippet": d["raw"][:120],
                "message": KNOWN_MALICIOUS[name],
                "fix": f"Remove or pin `{name}` to a verified clean release.",
                "source": "dep-check",
                "action": "BLOCK",
            })

        # Offline OSV lookup: supports both new nested schema
        # {"ecosystems": {"pypi": {"requests": [...]}}} and legacy {"PyPI:requests": [...]}
        osv_hits = []
        if isinstance(osv_db.get("ecosystems"), dict):
            eco_map = osv_db["ecosystems"].get(eco.lower(), {})
            if isinstance(eco_map, dict):
                osv_hits = eco_map.get(name, [])
        if not osv_hits:
            osv_hits = osv_db.get(f"{eco}:{name}", [])
        for adv in osv_hits[:3]:
            findings.append({
                "rule_id": adv.get("id", "CS-DEP-OSV"),
                "cwe_id": "CWE-1104",
                "title": f"Offline OSV advisory for {name} ({adv.get('id', 'OSV')})",
                "severity": str(adv.get("severity", "HIGH")).upper(),
                "file": file_path,
                "line": d["line"],
                "snippet": d["raw"][:120],
                "message": adv.get("summary", "Vulnerability listed in offline OSV database."),
                "fix": adv.get("fix", f"Upgrade `{name}` to a patched version."),
                "source": "offline-osv",
                "action": "WARN",
            })

        # Offline package-name allowlist to catch AI-invented packages
        eco_set = allowsets.get(eco.lower())
        if eco_set is not None and name not in eco_set:
            findings.append({
                "rule_id": "CS-DEP-UNKNOWN",
                "cwe_id": "CWE-1104",
                "title": f"Unverified/possibly invented package: {name}",
                "severity": "MEDIUM",
                "file": file_path,
                "line": d["line"],
                "snippet": d["raw"][:120],
                "message": f"`{name}` is not in the offline {eco} package-name list (verify against slopsquatting).",
                "fix": f"Confirm `{name}` is a legitimate package before installing or merging.",
                "source": "dep-check",
                "action": "WARN",
            })

    return findings
