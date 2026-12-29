"""
Offline Dependency & Invented-Package Checker (CodeShield v4.1)
===============================================================
- Parses `requirements*.txt`, `pyproject.toml`, `package.json`, `pom.xml`,
  `build.gradle` / `build.gradle.kts`, `go.mod`, `Cargo.toml`, `Gemfile`,
  and `composer.json`.
- Checks against built-in known malicious packages.
- Checks an offline OSV JSON dump (`data/offline_osv.json`) with basic
  version-range matching against OSV `affected[].ranges` / `versions`.
- Flags suspicious unverified packages when an offline package-name list
  (`data/offline_packages.json`) is supplied (catches AI-invented / typosquat packages).
"""

import json
import re
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

KNOWN_MALICIOUS = {
    "event-stream": "Compromised npm package (crypto wallet backdoor).",
    "ua-parser-js": "Historical compromised release (cryptominer/stealer).",
    "node-ipc": "Historical destructive payload release.",
    "colors": "Intentionally sabotaged v1.4.1+ release.",
    "ctx": "Historical malicious PyPI takeover.",
    "phpass": "Suspicious typosquat on PyPI.",
}


def _clean_version(raw: str) -> str:
    """Strip common range/pin prefixes (`^`, `~`, `==`, `>=`, `v`) to extract a comparable base version."""
    s = (raw or "").strip()
    if not s or s.startswith("$") or s in {"*", "latest"}:
        return ""
    # Take the first clause of comma/space-separated constraints only for exact/lower bound display
    m = re.search(r"(\d+(?:\.\d+){0,3}(?:[-+][A-Za-z0-9._]+)?)", s)
    return m.group(1) if m else ""


def _version_tuple(ver: str) -> Optional[Tuple[int, ...]]:
    """Convert dotted numeric prefix of a version string to an int tuple for conservative comparison."""
    cleaned = _clean_version(ver)
    if not cleaned:
        return None
    core = re.split(r"[-+]", cleaned, maxsplit=1)[0]
    parts = [p for p in core.split(".") if p.isdigit()]
    if not parts:
        return None
    return tuple(int(p) for p in parts[:4])


def _cmp_versions(a: Tuple[int, ...], b: Tuple[int, ...]) -> int:
    maxlen = max(len(a), len(b))
    pa = a + (0,) * (maxlen - len(a))
    pb = b + (0,) * (maxlen - len(b))
    return (pa > pb) - (pa < pb)


def match_advisory_status(declared_version: str, adv: Dict[str, Any]) -> str:
    """
    Evaluate whether `declared_version` is affected by `adv`.
    Returns:
      - `"none"`: provably not affected.
      - `"exact"`: matched by `versions[]`, bounded `introduced..fixed/last_affected`, or unversioned entry.
      - `"open_ended"`: matched ONLY via an `introduced` range with no `fixed` or `last_affected` release.
    """
    if not declared_version:
        return "exact"
    raw = declared_version.strip()
    if any(ch in raw for ch in ("*", "x", "X", "||", ",")):
        return "exact"
    dv = _version_tuple(raw)
    if dv is None:
        return "exact"

    adv_versions = adv.get("versions") or []
    adv_ranges = adv.get("ranges") or []
    if not adv_versions and not adv_ranges:
        return "exact"

    if adv_versions:
        cleaned_declared = _clean_version(raw)
        if any(_clean_version(str(v)) == cleaned_declared for v in adv_versions):
            return "exact"

    open_ended_hit = False
    for rng in adv_ranges:
        events = rng.get("events") or []
        if not events:
            continue
        introduced: Optional[Tuple[int, ...]] = None
        for ev in events:
            if "introduced" in ev:
                val = str(ev["introduced"])
                introduced = (0,) if val == "0" else _version_tuple(val)
            elif "fixed" in ev and introduced is not None:
                fixed = _version_tuple(str(ev["fixed"]))
                if fixed is not None and _cmp_versions(dv, introduced) >= 0 and _cmp_versions(dv, fixed) < 0:
                    return "exact"
                introduced = None
            elif "last_affected" in ev and introduced is not None:
                last = _version_tuple(str(ev["last_affected"]))
                if last is not None and _cmp_versions(dv, introduced) >= 0 and _cmp_versions(dv, last) <= 0:
                    return "exact"
                introduced = None
        if introduced is not None and _cmp_versions(dv, introduced) >= 0:
            open_ended_hit = True

    return "open_ended" if open_ended_hit else "none"


def version_matches_advisory(declared_version: str, adv: Dict[str, Any]) -> bool:
    """Return True if `declared_version` is affected by `adv` (exact or open-ended)."""
    return match_advisory_status(declared_version, adv) != "none"


def parse_requirements(code: str) -> List[Dict[str, Any]]:
    deps = []
    for lineno, line in enumerate(code.splitlines(), start=1):
        s = line.strip()
        if not s or s.startswith("#") or s.startswith("-"):
            continue
        m = re.match(r"^([A-Za-z0-9_.\-]+)(?:\[[^\]]+\])?\s*(?:([=<>!~]+)\s*([A-Za-z0-9_.\-*,<>=!~ ]+))?", s)
        if m:
            deps.append({
                "ecosystem": "PyPI",
                "name": m.group(1).lower(),
                "version": (m.group(3) or "").split(";")[0].strip(),
                "line": lineno,
                "raw": s,
            })
    return deps


def parse_pyproject_toml(code: str) -> List[Dict[str, Any]]:
    deps = []
    in_list = False
    for lineno, line in enumerate(code.splitlines(), start=1):
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        if re.match(r"^dependencies\s*=\s*\[", s):
            in_list = "]" not in s
        elif in_list:
            if s.startswith("]"):
                in_list = False
                continue
        else:
            # Also match Poetry-style `requests = "^2.31.0"` under [tool.poetry.dependencies]
            m_kv = re.match(r"""^([A-Za-z0-9_.\-]+)\s*=\s*["']([^"']+)["']""", s)
            if m_kv and m_kv.group(1).lower() not in {"python", "name", "version", "requires-python", "license", "description", "build-backend"}:
                if any(op in m_kv.group(2) for op in ("^", "~", ">", "<", "=")):
                    deps.append({
                        "ecosystem": "PyPI",
                        "name": m_kv.group(1).lower(),
                        "version": m_kv.group(2),
                        "line": lineno,
                        "raw": s,
                    })
            continue
        for item in re.findall(r"""["']([A-Za-z0-9_.\-]+)(?:\[[^\]]+\])?\s*([=<>!~^][^"']*)?["']""", s):
            name, ver = item[0], item[1].split(";")[0].strip()
            deps.append({
                "ecosystem": "PyPI",
                "name": name.lower(),
                "version": ver,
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


def parse_pom_xml(code: str) -> List[Dict[str, Any]]:
    deps = []
    try:
        root = ET.fromstring(code)
    except ET.ParseError:
        return deps
    for elem in root.iter():
        if elem.tag.rsplit("}", 1)[-1] != "dependency":
            continue
        gid = aid = ver = ""
        for ch in elem:
            tag = ch.tag.rsplit("}", 1)[-1]
            text = (ch.text or "").strip()
            if tag == "groupId":
                gid = text
            elif tag == "artifactId":
                aid = text
            elif tag == "version":
                ver = text
        if gid and aid:
            name = f"{gid}:{aid}".lower()
            deps.append({
                "ecosystem": "Maven",
                "name": name,
                "version": ver,
                "line": 1,
                "raw": f"{gid}:{aid}:{ver or '*'}",
            })
    return deps


def parse_build_gradle(code: str) -> List[Dict[str, Any]]:
    deps = []
    pat = re.compile(
        r"""(?:implementation|api|compileOnly|runtimeOnly|testImplementation|classpath)\s*\(?\s*["']([A-Za-z0-9_.\-]+):([A-Za-z0-9_.\-]+)(?::([^"'\s)]+))?["']"""
    )
    for lineno, line in enumerate(code.splitlines(), start=1):
        m = pat.search(line)
        if m:
            gid, aid, ver = m.group(1), m.group(2), m.group(3) or ""
            deps.append({
                "ecosystem": "Maven",
                "name": f"{gid}:{aid}".lower(),
                "version": ver,
                "line": lineno,
                "raw": line.strip(),
            })
    return deps


def parse_go_mod(code: str) -> List[Dict[str, Any]]:
    deps = []
    in_req = False
    for lineno, line in enumerate(code.splitlines(), start=1):
        s = line.split("//", 1)[0].strip()
        if not s:
            continue
        if s.startswith("require ("):
            in_req = True
            continue
        if in_req and s == ")":
            in_req = False
            continue
        if s.startswith("require "):
            body = s[len("require "):].strip()
        elif in_req:
            body = s
        else:
            continue
        parts = body.split()
        if len(parts) >= 2:
            deps.append({
                "ecosystem": "Go",
                "name": parts[0].lower(),
                "version": parts[1],
                "line": lineno,
                "raw": s,
            })
    return deps


def parse_cargo_toml(code: str) -> List[Dict[str, Any]]:
    deps = []
    in_deps = False
    for lineno, line in enumerate(code.splitlines(), start=1):
        s = line.split("#", 1)[0].strip()
        if not s:
            continue
        if s.startswith("["):
            sec = s.strip("[] ").lower()
            in_deps = sec in {"dependencies", "dev-dependencies", "build-dependencies"} or sec.endswith(".dependencies")
            continue
        if not in_deps or "=" not in s:
            continue
        m_simple = re.match(r"""^([A-Za-z0-9_\-]+)\s*=\s*["']([^"']+)["']""", s)
        m_table = re.match(r"""^([A-Za-z0-9_\-]+)\s*=\s*\{.*version\s*=\s*["']([^"']+)["']""", s)
        m = m_simple or m_table
        if m:
            deps.append({
                "ecosystem": "crates.io",
                "name": m.group(1).lower(),
                "version": m.group(2),
                "line": lineno,
                "raw": s,
            })
    return deps


def parse_gemfile(code: str) -> List[Dict[str, Any]]:
    deps = []
    pat = re.compile(r"""^\s*gem\s+["']([^"']+)["'](?:\s*,\s*["']([^"']+)["'])?""")
    for lineno, line in enumerate(code.splitlines(), start=1):
        m = pat.match(line)
        if m:
            deps.append({
                "ecosystem": "RubyGems",
                "name": m.group(1).lower(),
                "version": m.group(2) or "",
                "line": lineno,
                "raw": line.strip(),
            })
    return deps


def parse_composer_json(code: str) -> List[Dict[str, Any]]:
    deps = []
    try:
        data = json.loads(code)
    except json.JSONDecodeError:
        return deps
    for section in ("require", "require-dev"):
        block = data.get(section, {})
        if isinstance(block, dict):
            for name, ver in block.items():
                if name.lower() == "php" or name.lower().startswith("ext-"):
                    continue
                deps.append({
                    "ecosystem": "Packagist",
                    "name": name.lower(),
                    "version": str(ver),
                    "line": 1,
                    "raw": f'"{name}": "{ver}"',
                })
    return deps


_JSON_CACHE: Dict[str, Tuple[float, Any]] = {}


def parse_package_lock_json(code: str) -> List[Dict[str, Any]]:
    """Parse npm package-lock.json (v2/v3 `packages` and v1 `dependencies`) for transitive CVEs."""
    deps: List[Dict[str, Any]] = []
    seen: Set[Tuple[str, str]] = set()
    try:
        data = json.loads(code)
    except json.JSONDecodeError:
        return deps

    pkgs = data.get("packages")
    if isinstance(pkgs, dict):
        for path_key, info in pkgs.items():
            if not path_key or not isinstance(info, dict):
                continue
            ver = str(info.get("version") or "").strip()
            if not ver or "node_modules/" not in path_key:
                continue
            name = path_key.rsplit("node_modules/", 1)[-1].lower()
            if (name, ver) not in seen:
                seen.add((name, ver))
                deps.append({"ecosystem": "npm", "name": name, "version": ver, "line": 1, "raw": f"{name}@{ver}"})

    if not deps:
        raw_deps = data.get("dependencies")
        if isinstance(raw_deps, dict):
            def _walk(node: Dict[str, Any]) -> None:
                for name, info in node.items():
                    if not isinstance(info, dict):
                        continue
                    ver = str(info.get("version") or "").strip()
                    nlow = name.lower()
                    if ver and (nlow, ver) not in seen:
                        seen.add((nlow, ver))
                        deps.append({"ecosystem": "npm", "name": nlow, "version": ver, "line": 1, "raw": f"{name}@{ver}"})
                    if isinstance(info.get("dependencies"), dict):
                        _walk(info["dependencies"])
            _walk(raw_deps)
    return deps


def _parse_toml_lock_blocks(code: str, ecosystem: str) -> List[Dict[str, Any]]:
    """Parse `[[package]]` blocks used identically by both `poetry.lock` and `Cargo.lock`."""
    deps: List[Dict[str, Any]] = []
    cur_name = ""
    cur_ver = ""
    cur_line = 1
    in_pkg = False

    def _flush() -> None:
        if cur_name and cur_ver:
            deps.append({
                "ecosystem": ecosystem,
                "name": cur_name.lower(),
                "version": cur_ver,
                "line": cur_line,
                "raw": f"{cur_name}=={cur_ver}" if ecosystem == "PyPI" else f"{cur_name}@{cur_ver}",
            })

    for lineno, line in enumerate(code.splitlines(), start=1):
        s = line.strip()
        if s == "[[package]]":
            if in_pkg:
                _flush()
            in_pkg = True
            cur_name = ""
            cur_ver = ""
            cur_line = lineno
            continue
        if in_pkg and s.startswith("["):
            _flush()
            in_pkg = False
            continue
        if not in_pkg:
            continue
        m_n = re.match(r"""^name\s*=\s*["']([^"']+)["']""", s)
        if m_n:
            cur_name = m_n.group(1)
        m_v = re.match(r"""^version\s*=\s*["']([^"']+)["']""", s)
        if m_v:
            cur_ver = m_v.group(1)
    if in_pkg:
        _flush()
    return deps


def parse_poetry_lock(code: str) -> List[Dict[str, Any]]:
    return _parse_toml_lock_blocks(code, "PyPI")


def parse_cargo_lock(code: str) -> List[Dict[str, Any]]:
    return _parse_toml_lock_blocks(code, "crates.io")


def parse_go_sum(code: str) -> List[Dict[str, Any]]:
    """Parse Go `go.sum`, deduplicating `/go.mod` hash entries."""
    deps: List[Dict[str, Any]] = []
    seen: Set[Tuple[str, str]] = set()
    for lineno, line in enumerate(code.splitlines(), start=1):
        parts = line.strip().split()
        if len(parts) < 2:
            continue
        name = parts[0].lower()
        ver = parts[1].split("/go.mod", 1)[0].strip()
        if (name, ver) in seen:
            continue
        seen.add((name, ver))
        deps.append({"ecosystem": "Go", "name": name, "version": ver, "line": lineno, "raw": f"{name} {ver}"})
    return deps


def _load_json_optional(path: Optional[Path]) -> Any:
    if path and path.exists():
        try:
            key = str(path.resolve())
            mtime = path.stat().st_mtime
            cached = _JSON_CACHE.get(key)
            if cached and cached[0] == mtime:
                return cached[1]
            data = json.loads(path.read_text(encoding="utf-8"))
            _JSON_CACHE[key] = (mtime, data)
            return data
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
    elif base == "pyproject.toml":
        deps = parse_pyproject_toml(code)
    elif base == "package.json":
        deps = parse_package_json(code)
    elif base == "package-lock.json":
        deps = parse_package_lock_json(code)
    elif base == "poetry.lock":
        deps = parse_poetry_lock(code)
    elif base == "cargo.lock":
        deps = parse_cargo_lock(code)
    elif base == "go.sum":
        deps = parse_go_sum(code)
    elif base == "pom.xml":
        deps = parse_pom_xml(code)
    elif base in {"build.gradle", "build.gradle.kts"}:
        deps = parse_build_gradle(code)
    elif base == "go.mod":
        deps = parse_go_mod(code)
    elif base == "cargo.toml":
        deps = parse_cargo_toml(code)
    elif base == "gemfile":
        deps = parse_gemfile(code)
    elif base == "composer.json":
        deps = parse_composer_json(code)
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

        # Offline OSV lookup: supports nested schema
        # {"ecosystems": {"pypi": {"requests": [...]}}} and legacy {"PyPI:requests": [...]}
        osv_hits = []
        if isinstance(osv_db.get("ecosystems"), dict):
            eco_map = osv_db["ecosystems"].get(eco.lower(), {})
            if isinstance(eco_map, dict):
                osv_hits = eco_map.get(name, [])
        if not osv_hits:
            osv_hits = osv_db.get(f"{eco}:{name}", [])

        matched = 0
        for adv in osv_hits:
            summary = str(adv.get("summary", "Vulnerability listed in offline OSV database."))
            if summary.lower().startswith(("duplicate advisory:", "withdrawn")):
                continue
            status = match_advisory_status(d["version"], adv)
            if status == "none":
                continue
            matched += 1
            if matched > 3:
                break
            sev = str(adv.get("severity", "HIGH")).upper()
            title = f"Offline OSV advisory for {name} ({adv.get('id', 'OSV')})"
            if status == "open_ended":
                sev = "LOW"
                title += " [open-ended]"
                summary += " (Open-ended OSV range: no fixed release listed yet — verify upstream status.)"
            findings.append({
                "rule_id": adv.get("id", "CS-DEP-OSV"),
                "cwe_id": "CWE-1104",
                "title": title,
                "severity": sev,
                "file": file_path,
                "line": d["line"],
                "snippet": d["raw"][:120],
                "message": summary,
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
