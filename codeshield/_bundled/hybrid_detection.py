"""
Hybrid Detection Engine for CodeShieldAI
=========================================
Rule-based vulnerability detection layer that wraps the ML model.
Covers: IaC (Kubernetes/Terraform/Docker), C/C++, C#, Ruby, dependency files,
        and generic patterns (JWT, secrets, path traversal, SSRF, etc.)

This module is intentionally independent of the ML model so it can be
tested and extended without touching the ML pipeline.
"""

import re
from typing import List, Dict, Any, Optional, Tuple

# ---------------------------------------------------------------------------
# Severity weights for risk score calculation
# ---------------------------------------------------------------------------
SEVERITY_WEIGHTS = {
    "CRITICAL": 10,
    "HIGH": 7,
    "MEDIUM": 4,
    "LOW": 2,
}

# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def rule_based_scan(code: str, filename: str = "snippet") -> List[Dict[str, Any]]:
    """
    Run all applicable rule engines on the given code.

    Returns a list of finding dicts:
        {
            "cwe_id":      str,   e.g. "CWE-78"
            "title":       str,   short human-readable title
            "severity":    str,   CRITICAL | HIGH | MEDIUM | LOW
            "line":        int,   1-based line number (best-effort)
            "content":     str,   the offending line / snippet
            "description": str,   explanation
            "fix":         str,   remediation advice
            "source":      str,   "rule-engine"
        }
    """
    if not code or not code.strip():
        return []

    fname_lower = filename.lower()
    findings: List[Dict[str, Any]] = []

    # --- Route by file type ---
    if _is_iac_file(fname_lower):
        findings.extend(_scan_iac(code, fname_lower))

    if _is_cpp_file(fname_lower):
        findings.extend(_scan_cpp(code))

    if _is_csharp_file(fname_lower):
        findings.extend(_scan_csharp(code))

    if _is_ruby_file(fname_lower):
        findings.extend(_scan_ruby(code))

    if _is_dependency_file(fname_lower):
        findings.extend(_scan_dependency_file(code, fname_lower))

    if _is_java_file(fname_lower):
        findings.extend(_scan_java(code))

    if _is_go_file(fname_lower):
        findings.extend(_scan_go(code))

    if _is_php_file(fname_lower):
        findings.extend(_scan_php(code))

    if _is_rust_file(fname_lower):
        findings.extend(_scan_rust(code))

    # Generic rules apply to ALL file types
    findings.extend(_scan_generic(code, fname_lower))

    # Deduplicate: same cwe_id + line (keep first occurrence)
    seen = set()
    unique = []
    for f in findings:
        key = (f.get("cwe_id", ""), f.get("line", 0))
        if key not in seen:
            seen.add(key)
            unique.append(f)

    # Second pass: remove findings whose title is a substring of another
    # finding on the same line (e.g. "OS Command Injection" vs "Command Injection")
    final = []
    for i, f in enumerate(unique):
        title_i = f.get("title", "").lower()
        line_i  = f.get("line", 0)
        dominated = False
        for j, g in enumerate(unique):
            if i == j:
                continue
            title_j = g.get("title", "").lower()
            line_j  = g.get("line", 0)
            # If same line and one title contains the other, keep the longer/more specific one
            if line_i == line_j and title_i != title_j:
                if title_i in title_j:          # f is a substring of g → drop f
                    dominated = True
                    break
        if not dominated:
            final.append(f)

    return final


def compute_weighted_risk(findings: List[Dict[str, Any]], ml_score: float = 0.0) -> float:
    """
    Compute a weighted risk score from confirmed findings only.
    ML Anomaly (Unconfirmed) findings are EXCLUDED from scoring.

    Formula:
        base  = (sum of severity weights / max_possible) * 100
        bonus = +15 if any CRITICAL, +8 if any HIGH (not already CRITICAL)
        ml    = ml_score contributes up to 20% when rule findings exist

    Returns a float 0–100.
    """
    # Exclude ML Anomaly observations from scoring
    real_findings = [
        f for f in findings
        if f.get("type") != "ML Anomaly (Unconfirmed)"
        and f.get("source") != "ml-anomaly"
    ]

    if not real_findings:
        # No confirmed findings — fall back to ML score (capped at 60)
        return min(ml_score, 60.0)

    total_weight = sum(SEVERITY_WEIGHTS.get(f.get("severity", "LOW"), 2) for f in real_findings)
    max_possible = len(real_findings) * SEVERITY_WEIGHTS["CRITICAL"]
    base_score = (total_weight / max_possible) * 100

    # Severity bonuses — applied after ratio so CRITICAL repos always score high
    severities = {f.get("severity", "LOW") for f in real_findings}
    if "CRITICAL" in severities:
        base_score = min(base_score + 15, 100)
    elif "HIGH" in severities:
        base_score = min(base_score + 8, 100)

    # Blend with ML score (ML gets 20% weight when rules also fired)
    blended = base_score * 0.80 + ml_score * 0.20
    return round(min(blended, 100.0), 1)


def separate_ml_observations(
    findings: List[Dict[str, Any]]
) -> tuple:
    """
    Split findings into two lists:
      - confirmed: real rule-engine or specific ML findings
      - observations: ML Anomaly (Unconfirmed) items

    Returns (confirmed, observations)
    """
    confirmed = []
    observations = []
    for f in findings:
        if (
            f.get("type") == "ML Anomaly (Unconfirmed)"
            or f.get("source") == "ml-anomaly"
        ):
            observations.append(f)
        else:
            confirmed.append(f)
    return confirmed, observations


def merge_findings(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """
    Deduplicates findings by CWE and Line. 
    Keeps the one with higher severity if multiple occur on the same line.
    """
    severity_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
    merged = {}
    
    for f in findings:
        key = (f.get("cwe_id"), f.get("line"))
        if key not in merged:
            merged[key] = f
        else:
            current_sev = merged[key].get("severity", "LOW")
            new_sev = f.get("severity", "LOW")
            if severity_order.get(new_sev, 3) < severity_order.get(current_sev, 3):
                merged[key] = f
                
    return list(merged.values())


def override_generic_ml_finding(
    finding: Dict[str, Any],
    rule_findings: List[Dict[str, Any]]
) -> Dict[str, Any]:
    """
    If the ML model returned a generic 'Code Quality & Security Concerns'
    finding, either:
      - Replace it with the most severe rule-engine finding (if one exists), or
      - Downgrade it to LOW with label 'ML Anomaly (Unconfirmed)' and mark
        source='ml-anomaly' so it is excluded from scoring and counts.

    Returns the (possibly modified) finding dict.
    """
    is_generic = (
        finding.get("type") == "Code Quality & Security Concerns"
        or "ML model flagged" in finding.get("description", "")
    )
    if not is_generic:
        return finding

    if rule_findings:
        # Pick the most severe rule finding to surface instead
        order = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
        best = min(rule_findings, key=lambda f: order.index(f.get("severity", "LOW")))
        return best

    # No rule confirmation — downgrade and tag as observation only
    return {
        **finding,
        "severity": "LOW",
        "type": "ML Anomaly (Unconfirmed)",
        "source": "ml-anomaly",
        "description": (
            "The ML model flagged this code but no specific vulnerability pattern "
            "was confirmed by the rule engine. Manual review recommended."
        ),
        "fix": "Manually review the code for security issues. No automated fix available.",
    }


def merge_findings(
    ml_findings: List[Dict[str, Any]],
    rule_findings: List[Dict[str, Any]]
) -> List[Dict[str, Any]]:
    """
    Merge ML findings and rule-engine findings.
    - Override generic ML findings using rule engine results.
    - Append rule findings that are not already represented.
    """
    merged = []

    for mf in ml_findings:
        merged.append(override_generic_ml_finding(mf, rule_findings))

    # Add rule findings not already in merged (avoid duplicates by cwe_id+line)
    existing_keys = {(f.get("cwe_id", ""), f.get("line", 0)) for f in merged}
    for rf in rule_findings:
        key = (rf.get("cwe_id", ""), rf.get("line", 0))
        if key not in existing_keys:
            merged.append(rf)
            existing_keys.add(key)

    # Sort: CRITICAL first
    order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
    merged.sort(key=lambda f: order.get(f.get("severity", "LOW"), 3))
    return merged


# ---------------------------------------------------------------------------
# File-type helpers
# ---------------------------------------------------------------------------

def _is_iac_file(fname: str) -> bool:
    return any(fname.endswith(ext) for ext in (
        ".yaml", ".yml", ".tf", ".hcl", ".dockerfile"
    )) or "dockerfile" in fname

def _is_cpp_file(fname: str) -> bool:
    return any(fname.endswith(ext) for ext in (".c", ".cpp", ".cc", ".cxx", ".h", ".hpp"))

def _is_csharp_file(fname: str) -> bool:
    return fname.endswith(".cs")

def _is_ruby_file(fname: str) -> bool:
    return fname.endswith(".rb") or fname in ("gemfile", "rakefile")

def _is_dependency_file(fname: str) -> bool:
    base = fname.split("/")[-1].split("\\")[-1]
    return base in (
        "requirements.txt", "requirements-dev.txt", "requirements_dev.txt",
        "gemfile", "gemfile.lock", "package.json", "package-lock.json",
        "pipfile", "pipfile.lock", "poetry.lock", "cargo.toml"
    ) or base.startswith("requirements") and base.endswith(".txt")


# ---------------------------------------------------------------------------
# IaC Scanner (Kubernetes, Terraform, Docker)
# ---------------------------------------------------------------------------

def _scan_iac(code: str, fname: str) -> List[Dict[str, Any]]:
    findings = []
    lines = code.splitlines()

    # ---- Kubernetes / Docker Compose YAML ----
    if fname.endswith((".yaml", ".yml")):
        for i, line in enumerate(lines, 1):
            stripped = line.strip()

            if re.search(r'privileged\s*:\s*true', stripped, re.IGNORECASE):
                findings.append(_finding(
                    "CWE-284", "Kubernetes Privileged Container", "CRITICAL", i, stripped,
                    "Running a container in privileged mode gives it full access to the host kernel, "
                    "enabling container escape and full host compromise.",
                    "Set `privileged: false` and use specific capabilities via `capabilities.add` only if needed."
                ))

            if re.search(r'hostNetwork\s*:\s*true', stripped, re.IGNORECASE):
                findings.append(_finding(
                    "CWE-653", "Host Network Namespace Sharing", "HIGH", i, stripped,
                    "Using the host network namespace bypasses network isolation, "
                    "exposing all host network interfaces to the container.",
                    "Remove `hostNetwork: true`. Use Kubernetes NetworkPolicies for controlled access."
                ))

            if re.search(r'hostPID\s*:\s*true', stripped, re.IGNORECASE):
                findings.append(_finding(
                    "CWE-653", "Host PID Namespace Sharing", "HIGH", i, stripped,
                    "Sharing the host PID namespace allows the container to see and signal all host processes.",
                    "Remove `hostPID: true`."
                ))

            if re.search(r'hostIPC\s*:\s*true', stripped, re.IGNORECASE):
                findings.append(_finding(
                    "CWE-653", "Host IPC Namespace Sharing", "MEDIUM", i, stripped,
                    "Sharing the host IPC namespace allows inter-process communication with host processes.",
                    "Remove `hostIPC: true`."
                ))

            if re.search(r'docker\.sock', stripped):
                findings.append(_finding(
                    "CWE-284", "Docker Socket Mount", "CRITICAL", i, stripped,
                    "Mounting the Docker socket gives the container full control over the Docker daemon, "
                    "enabling container escape and full host compromise.",
                    "Never mount /var/run/docker.sock. Use a dedicated Docker-in-Docker sidecar with restricted permissions."
                ))

            if re.search(r'runAsUser\s*:\s*0\b', stripped):
                findings.append(_finding(
                    "CWE-250", "Container Running as Root (UID 0)", "HIGH", i, stripped,
                    "Running containers as root increases the blast radius of a container escape.",
                    "Set `runAsNonRoot: true` and `runAsUser` to a non-zero UID in the securityContext."
                ))

            if re.search(r'allowPrivilegeEscalation\s*:\s*true', stripped, re.IGNORECASE):
                findings.append(_finding(
                    "CWE-269", "Privilege Escalation Allowed", "HIGH", i, stripped,
                    "Allowing privilege escalation lets processes gain more privileges than their parent.",
                    "Set `allowPrivilegeEscalation: false` in the container securityContext."
                ))

            if re.search(r'readOnlyRootFilesystem\s*:\s*false', stripped, re.IGNORECASE):
                findings.append(_finding(
                    "CWE-732", "Writable Root Filesystem", "MEDIUM", i, stripped,
                    "A writable root filesystem allows an attacker to modify system files after a container compromise.",
                    "Set `readOnlyRootFilesystem: true` and use volume mounts for writable paths."
                ))

            # Secrets in env vars
            if re.search(r'(password|secret|api_key|token|passwd)\s*:', stripped, re.IGNORECASE):
                if re.search(r'value\s*:\s*["\']?.+["\']?', stripped, re.IGNORECASE):
                    if not re.search(r'secretKeyRef|configMapKeyRef|valueFrom', stripped, re.IGNORECASE):
                        findings.append(_finding(
                            "CWE-312", "Hardcoded Secret in Kubernetes Manifest", "HIGH", i, stripped,
                            "Secrets stored as plain text in Kubernetes manifests are exposed in version control.",
                            "Use Kubernetes Secrets with `secretKeyRef` or an external secret manager (Vault, AWS Secrets Manager)."
                        ))

            # Wildcard RBAC verbs
            if re.search(r'verbs\s*:\s*\[.*\*.*\]', stripped):
                findings.append(_finding(
                    "CWE-269", "Overly Permissive RBAC (Wildcard Verbs)", "HIGH", i, stripped,
                    "Using wildcard verbs in RBAC grants unrestricted access to Kubernetes resources.",
                    "Restrict RBAC verbs to only what is needed (e.g., [get, list, watch])."
                ))

            # Exposed database/admin ports on 0.0.0.0 in Docker Compose
            if re.search(r'0\.0\.0\.0:(5432|3306|27017|6379|9200|22)\b', stripped):
                findings.append(_finding(
                    "CWE-284", "Exposed Database/Admin Port on 0.0.0.0", "HIGH", i, stripped,
                    "Binding database or admin ports to `0.0.0.0` exposes them beyond localhost.",
                    "Bind to `127.0.0.1:<port>:<port>` or keep the service on an internal Docker network."
                ))

    # ---- Terraform HCL ----
    if fname.endswith((".tf", ".hcl")):
        for i, line in enumerate(lines, 1):
            stripped = line.strip()

            if re.search(r'0\.0\.0\.0/0', stripped):
                findings.append(_finding(
                    "CWE-284", "Public Network Exposure (0.0.0.0/0)", "CRITICAL", i, stripped,
                    "Allowing traffic from 0.0.0.0/0 exposes the resource to the entire internet.",
                    "Restrict CIDR blocks to specific trusted IP ranges. Never use 0.0.0.0/0 for production."
                ))

            if re.search(r'acl\s*=\s*["\']public-read', stripped, re.IGNORECASE):
                findings.append(_finding(
                    "CWE-284", "Public S3 Bucket ACL", "CRITICAL", i, stripped,
                    "Setting S3 bucket ACL to public-read exposes all bucket contents to the internet.",
                    "Use `acl = \"private\"` and configure bucket policies explicitly."
                ))

            if re.search(r'encrypted\s*=\s*false', stripped, re.IGNORECASE):
                findings.append(_finding(
                    "CWE-311", "Unencrypted Storage Resource", "HIGH", i, stripped,
                    "Storage resources without encryption expose data at rest.",
                    "Set `encrypted = true` and specify a KMS key."
                ))

            if re.search(r'deletion_protection\s*=\s*false', stripped, re.IGNORECASE):
                findings.append(_finding(
                    "CWE-693", "Deletion Protection Disabled", "MEDIUM", i, stripped,
                    "Disabling deletion protection allows accidental or malicious deletion of critical resources.",
                    "Set `deletion_protection = true` for production databases and critical resources."
                ))

            if re.search(r'skip_final_snapshot\s*=\s*true', stripped, re.IGNORECASE):
                findings.append(_finding(
                    "CWE-693", "Final Snapshot Skipped on DB Deletion", "MEDIUM", i, stripped,
                    "Skipping the final snapshot means data cannot be recovered after deletion.",
                    "Set `skip_final_snapshot = false` and specify `final_snapshot_identifier`."
                ))

            if re.search(r'publicly_accessible\s*=\s*true', stripped, re.IGNORECASE):
                findings.append(_finding(
                    "CWE-284", "Database Publicly Accessible", "CRITICAL", i, stripped,
                    "Making a database publicly accessible exposes it to internet-based attacks.",
                    "Set `publicly_accessible = false` and use VPC peering or bastion hosts for access."
                ))

            if re.search(r'(password|secret|api_key)\s*=\s*["\'].+["\']', stripped, re.IGNORECASE):
                findings.append(_finding(
                    "CWE-312", "Hardcoded Secret in Terraform", "HIGH", i, stripped,
                    "Hardcoded secrets in Terraform files are exposed in version control and state files.",
                    "Use `var.` variables with `sensitive = true`, or reference secrets from AWS Secrets Manager / Vault."
                ))

            # Wildcard IAM actions or resources
            if re.search(r'(?:actions|"Action")\s*[:=]\s*\[?\s*["\']\*["\']', stripped, re.IGNORECASE):
                findings.append(_finding(
                    "CWE-250", "Wildcard IAM Action (`*`)", "HIGH", i, stripped,
                    "Granting wildcard IAM actions violates least privilege and allows broad account takeover.",
                    "Enumerate only the exact IAM actions required by the workload."
                ))
            if re.search(r'(?:resources|"Resource")\s*[:=]\s*\[?\s*["\']\*["\']', stripped, re.IGNORECASE):
                findings.append(_finding(
                    "CWE-250", "Wildcard IAM Resource (`*`)", "MEDIUM", i, stripped,
                    "Scoping IAM permissions to `*` grants access across all resources.",
                    "Restrict IAM resources to specific ARNs."
                ))

    # ---- Dockerfile ----
    if "dockerfile" in fname or fname.endswith(".dockerfile"):
        for i, line in enumerate(lines, 1):
            stripped = line.strip()

            if re.search(r'^USER\s+root\b', stripped, re.IGNORECASE):
                findings.append(_finding(
                    "CWE-250", "Dockerfile Running as Root", "HIGH", i, stripped,
                    "Running the container process as root increases attack surface.",
                    "Add `USER nonroot` or create a dedicated user: `RUN useradd -r appuser && USER appuser`"
                ))

            if re.search(r'curl\s+.*\|\s*(bash|sh)', stripped):
                findings.append(_finding(
                    "CWE-494", "Curl-Pipe-Bash in Dockerfile", "CRITICAL", i, stripped,
                    "Piping curl output directly to bash executes arbitrary remote code without verification.",
                    "Download the script, verify its checksum, then execute: `curl -o script.sh URL && sha256sum -c checksums && bash script.sh`"
                ))

            if re.search(r'^ADD\s+https?://', stripped, re.IGNORECASE):
                findings.append(_finding(
                    "CWE-494", "ADD with Remote URL (Use COPY instead)", "MEDIUM", i, stripped,
                    "Using ADD with a URL downloads files without integrity verification.",
                    "Use `RUN curl -o file URL && sha256sum -c checksums` to verify downloads."
                ))

            if re.search(r'--privileged', stripped):
                findings.append(_finding(
                    "CWE-284", "Privileged Docker Run in Dockerfile", "CRITICAL", i, stripped,
                    "Running with --privileged gives the container full host access.",
                    "Remove --privileged. Use specific capabilities with --cap-add only if necessary."
                ))

            if re.search(r'\bchmod\s+(?:-R\s+)?777\b', stripped):
                findings.append(_finding(
                    "CWE-732", "Overly Permissive File Mode (chmod 777)", "HIGH", i, stripped,
                    "`chmod 777` makes files world-readable, writable, and executable.",
                    "Use least-privilege permissions (e.g., `750` for dirs, `640` for files)."
                ))

    return findings


# ---------------------------------------------------------------------------
# C/C++ Scanner
# ---------------------------------------------------------------------------

def _is_const_alloc_expr(expr: str, const_macros: Optional[set] = None) -> bool:
    """Return True if a malloc/calloc size expression uses only integer literals, numeric macros, and sizeof(...)."""
    cleaned = re.sub(r'\bsizeof\s*\([^)]*\)', '8', expr)
    if const_macros:
        for name in const_macros:
            cleaned = re.sub(rf'\b{re.escape(name)}\b', '8', cleaned)
    cleaned = re.sub(r'\b(unsigned|signed|int|long|short|char|size_t|u?int\d+_t)\b', '', cleaned)
    return bool(re.fullmatch(r'[\d\s\+\-\*/\(\)uUlL]+', cleaned.strip()))


def _extract_balanced_call(line: str, fn_pattern: str) -> Optional[Tuple[str, str]]:
    """Match `fn_name(<balanced parens>)` returning `(fn_name, arg_text)`."""
    m = re.search(rf'\b({fn_pattern})\s*\(', line)
    if not m:
        return None
    fn_name = m.group(1)
    start = m.end()
    depth = 1
    i = start
    while i < len(line) and depth > 0:
        if line[i] == "(":
            depth += 1
        elif line[i] == ")":
            depth -= 1
        i += 1
    if depth != 0:
        return None
    return fn_name, line[start:i - 1].strip()


def _scan_cpp(code: str) -> List[Dict[str, Any]]:
    findings = []
    lines = code.splitlines()

    unsafe_copy = re.compile(r'\b(strcpy|strcat|gets|sprintf|scanf|vsprintf|wcscpy|wcscat)\s*\(')
    format_string = re.compile(r'\b(printf|fprintf|sprintf|syslog)\s*\(\s*([^"\',)]+)(?:\s*,\s*.*)?\)')
    system_call = re.compile(r'\bsystem\s*\(')
    const_fmt_decl = re.compile(r'\bconst\s+char\s*(?:\*\s*(\w+)|(\w+)\s*\[[^\]]*\])\s*=\s*"')
    malloc_call = re.compile(r'\b(malloc|realloc)\s*\(([^;]+?)\)')
    size_arith_assign = re.compile(r'\b(?:unsigned\s+|signed\s+|const\s+)*(?:int|long|short|size_t|u?int\d+_t)\s+(\w+)\s*=\s*([^;]+[\+\-\*][^;]+);')
    memcpy_call = re.compile(r'\b(memcpy|memmove)\s*\(\s*([^,]+),\s*([^,]+),\s*([^)]+)\)')
    free_call = re.compile(r'\bfree\s*\(\s*([A-Za-z_]\w*)\s*\)')
    div_expr = re.compile(r'(?<![/\*])/(?![/\*=])\s*([A-Za-z_]\w*(?:\s*(?:->|\.)\s*[A-Za-z_]\w*)?)')
    func_def = re.compile(r'^\s*(?:static\s+|inline\s+|extern\s+)*(?:unsigned\s+|const\s+|struct\s+)*[A-Za-z_]\w*\s*\*?\s*([A-Za-z_]\w*)\s*\([^;]*\)\s*\{?\s*$')

    # Pre-scan constant literal format strings, numeric #define macros, and fixed char[] buffers
    const_fmt_vars = set()
    const_num_macros = set()
    fixed_char_bufs: Dict[str, int] = {}
    num_macro_re = re.compile(r'^\s*#define\s+([A-Z][A-Z0-9_]*)\s+\(?[\d\s\+\-\*xXa-fA-FuUlL]+\)?\s*(?://.*|/\*.*\*/)?$')
    char_buf_re = re.compile(r'\b(?:unsigned\s+|signed\s+)?char\s+(\w+)\s*\[\s*(\d+)\s*\]')
    for line in lines:
        m_fmt = const_fmt_decl.search(line)
        if m_fmt:
            const_fmt_vars.add(m_fmt.group(1) or m_fmt.group(2))
        m_num = num_macro_re.match(line)
        if m_num:
            const_num_macros.add(m_num.group(1))
        for m_buf in char_buf_re.finditer(line):
            fixed_char_bufs[m_buf.group(1)] = max(fixed_char_bufs.get(m_buf.group(1), 0), int(m_buf.group(2)))

    # Lightweight per-function state for free/double-free/UAF, recursion, and allocation arithmetic.
    in_comment_block = False
    current_func: Optional[str] = None
    brace_depth = 0
    func_start_depth = 0
    func_has_if_return = False
    func_self_called_uncond = False
    freed_vars: Dict[str, int] = {}
    recent_size_vars: Dict[str, Tuple[int, str]] = {}
    alloc_vars: Dict[str, str] = {}

    for i, line in enumerate(lines, 1):
        stripped = line.strip()
        if in_comment_block:
            if "*/" in stripped:
                in_comment_block = False
            continue
        if stripped.startswith("/*"):
            if "*/" not in stripped:
                in_comment_block = True
            continue
        if stripped.startswith("//") or stripped.startswith("#"):
            continue

        # Strip inline // comments before code checks
        code_line = re.sub(r'//.*$', '', line)
        # Strip string literals for arithmetic/division/free heuristics
        no_str_line = re.sub(r'"(?:\\.|[^"\\])*"', '""', code_line)

        # Track function entry/exit roughly via brace depth
        if current_func is None:
            m_fn = func_def.match(code_line)
            if m_fn and m_fn.group(1) not in {"if", "for", "while", "switch", "else", "return"}:
                if "{" in code_line or (i < len(lines) and "{" in lines[i]):
                    current_func = m_fn.group(1)
                    func_start_depth = brace_depth
                    func_has_if_return = False
                    func_self_called_uncond = False
                    freed_vars = {}
                    recent_size_vars = {}
                    alloc_vars = {}

        if current_func is not None:
            if re.search(r'\bif\s*\(', no_str_line):
                func_has_if_return = True
            # Check direct recursive call inside function body (after its signature line)
            if brace_depth > func_start_depth and re.search(rf'\b{re.escape(current_func)}\s*\(', no_str_line):
                if not func_has_if_return and not func_self_called_uncond:
                    func_self_called_uncond = True
                    findings.append(_finding(
                        "CWE-674", f"Uncontrolled Recursion in {current_func}()", "HIGH", i, stripped,
                        f"`{current_func}()` calls itself without an apparent base case or depth guard, risking stack exhaustion.",
                        "Add an explicit base case and maximum recursion depth limit, or convert to an iterative loop."
                    ))

        # --- Classic unsafe buffer functions (CWE-120) ---
        m_copy = unsafe_copy.search(code_line)
        if m_copy:
            func = m_copy.group(1)
            # Downgrade constant string-literal strcpy(dst, "null") from CRITICAL to MEDIUM (cJSON C89 pattern)
            is_literal_copy = (
                func in {"strcpy", "wcscpy"}
                and bool(re.search(rf'\b{func}\s*\([^,]+,\s*"(?:\\.|[^"\\])*"\s*\)', code_line))
            )
            # Downgrade sprintf(local_buf, "<bounded numeric fmt>", ...) when buffer is a fixed char[>=16]
            # and format has NO unbounded `%s`/`%[`/`%n` or dynamic `*` width (cJSON C89 number printing).
            is_bounded_numeric_sprintf = False
            if func == "sprintf":
                m_sp = re.search(
                    r'\bsprintf\s*\(\s*(?:\(\s*(?:unsigned\s+)?char\s*\*\s*\)\s*)?(\w+)\s*,\s*"((?:\\.|[^"\\])*)"',
                    code_line,
                )
                if m_sp:
                    dst_name, fmt_lit = m_sp.group(1), m_sp.group(2)
                    buf_sz = fixed_char_bufs.get(dst_name, 0)
                    specs = re.findall(r'%(?:%|([+\- #0]*\d*(?:\.\d+)?(?:hh|h|ll|l|z|t|j)?[diuoxXeEfFgGaAcp]))', fmt_lit)
                    all_pct = re.findall(r'%(.)', fmt_lit)
                    # Safe only when every `%` sequence is an explicit fixed-width non-string specifier
                    no_bad_spec = not re.search(r'%[^%]*[s\[n*]', fmt_lit)
                    if buf_sz >= 16 and no_bad_spec and (not all_pct or len(specs) >= len(all_pct)):
                        is_bounded_numeric_sprintf = True
            downgraded = is_literal_copy or is_bounded_numeric_sprintf
            detail = (
                " (string-literal source — verify destination buffer capacity)."
                if is_literal_copy
                else " (bounded numeric format into local array — verify buffer capacity or switch to `snprintf`)."
                if is_bounded_numeric_sprintf
                else " and can cause stack/heap buffer overflows."
            )
            findings.append(_finding(
                "CWE-120", f"Unsafe Buffer Function: {func}()",
                "MEDIUM" if downgraded else "CRITICAL",
                i, stripped,
                f"`{func}()` does not check buffer boundaries" + detail,
                f"Replace `{func}` with its safe counterpart: "
                f"`{'strncpy' if 'cpy' in func else 'strncat' if 'cat' in func else 'fgets' if func == 'gets' else 'snprintf'}`. "
                "Always pass the destination buffer size."
            ))

        # --- Format string (CWE-134), skipping const char[] literal format vars ---
        m_fmt_call = format_string.search(no_str_line)
        if m_fmt_call:
            fmt_fn = m_fmt_call.group(1)
            fmt_arg = m_fmt_call.group(2).strip()
            # Ignore fprintf(stderr, "...") / sprintf(buf, "...") where 1st arg is stream/buf and 2nd is literal
            is_const_var = fmt_arg in const_fmt_vars
            is_stream_or_buf_with_literal = (
                fmt_fn in {"fprintf", "sprintf"}
                and bool(re.search(rf'\b{fmt_fn}\s*\([^,]+,\s*"', code_line))
            )
            if fmt_arg != '""' and not is_const_var and not is_stream_or_buf_with_literal:
                findings.append(_finding(
                    "CWE-134", "Format String Vulnerability", "HIGH", i, stripped,
                    "Passing a non-constant string as the format argument allows format string attacks.",
                    "Always use a literal format string: `printf(\"%s\", user_input)` instead of `printf(user_input)`."
                ))

        # --- OS Command Injection (CWE-78) ---
        if system_call.search(no_str_line):
            findings.append(_finding(
                "CWE-78", "OS Command Injection via system()", "CRITICAL", i, stripped,
                "`system()` passes the command to the shell, enabling command injection if any part is user-controlled.",
                "Use `execve()` with an argument array instead of `system()`. Never pass user input to shell commands."
            ))

        # --- Track non-constant size arithmetic for CWE-190 ---
        m_sz = size_arith_assign.search(no_str_line)
        if m_sz:
            var_name, expr = m_sz.group(1), m_sz.group(2).strip()
            if not _is_const_alloc_expr(expr, const_num_macros):
                recent_size_vars[var_name] = (i, expr)

        # --- Integer overflow / underflow in malloc/realloc (CWE-190) ---
        m_alloc = _extract_balanced_call(no_str_line, r'malloc|realloc')
        if m_alloc:
            alloc_fn, arg_expr = m_alloc
            # Remember allocated pointer -> size expression
            m_lhs = re.search(r'\b([A-Za-z_]\w*)\s*=\s*(?:\([^)]*\)\s*)?' + alloc_fn, no_str_line)
            if m_lhs:
                alloc_vars[m_lhs.group(1)] = arg_expr
            prev_window = "\n".join(lines[max(0, i - 8):i - 1])
            is_overflow_guarded = bool(re.search(r'\b(SIZE_MAX|INT_MAX|UINT_MAX|SSIZE_MAX)\b', prev_window))
            if not _is_const_alloc_expr(arg_expr, const_num_macros) and not is_overflow_guarded:
                if re.search(r'[\+\-\*]', arg_expr):
                    findings.append(_finding(
                        "CWE-190", f"Unchecked Arithmetic in {alloc_fn}() Size", "HIGH", i, stripped,
                        f"Computing `{alloc_fn}({arg_expr})` without overflow/underflow checks can produce an undersized allocation.",
                        "Validate operands with `size_t` overflow guards (e.g., `if (a > SIZE_MAX - b)` or `a >= b`) or use `calloc(n, elem_size)`."
                    ))
                elif arg_expr in recent_size_vars:
                    sz_line, sz_expr = recent_size_vars[arg_expr]
                    has_range_check = bool(re.search(rf'\bif\s*\([^)]*\b{re.escape(arg_expr)}\b\s*(?:>|<|>=|<=)', prev_window))
                    if i - sz_line <= 10 and not has_range_check:
                        findings.append(_finding(
                            "CWE-190", f"Potential Integer Overflow/Underflow Feeding {alloc_fn}()", "HIGH", i, stripped,
                            f"`{arg_expr}` (`{sz_expr}` at line {sz_line}) is passed to `{alloc_fn}()` without an obvious overflow/bounds check.",
                            "Validate arithmetic before allocation using `size_t` overflow checks (or `calloc(n, size)`) and verify `size > 0`."
                        ))

        # --- Unbounded memcpy/memmove without visible bounds check (CWE-787) ---
        m_mc = memcpy_call.search(no_str_line)
        if m_mc:
            dst, _src, copy_len = m_mc.group(2).strip(), m_mc.group(3).strip(), m_mc.group(4).strip()
            prev_window = "\n".join(lines[max(0, i - 12):i - 1])
            dst_size = alloc_vars.get(dst, "")
            has_bounds_check = bool(re.search(r'\bif\s*\([^\n]*(?:>=|<=|<|>)', prev_window)) and (
                (dst_size and dst_size in prev_window) or copy_len in prev_window or dst in prev_window
            )
            if not has_bounds_check and dst in alloc_vars and not _is_const_alloc_expr(dst_size, const_num_macros):
                findings.append(_finding(
                    "CWE-787", f"Potentially Unbounded {m_mc.group(1)}()", "HIGH", i, stripped,
                    f"`{m_mc.group(1)}()` writes `{copy_len}` bytes into dynamically sized `{dst}` (`{dst_size}`) without a visible bounds check.",
                    "Verify destination allocation size is `>= copy_len` before calling `memcpy`/`memmove`."
                ))

        # --- Free tracking: double-free (CWE-415) & post-free access (CWE-416) ---
        m_free = free_call.search(no_str_line)
        if m_free:
            ptr = m_free.group(1)
            if ptr in freed_vars:
                # Ignore explicit free(NULL) guard on same line or immediately preceding line
                findings.append(_finding(
                    "CWE-415", f"Potential Double Free: {ptr}", "CRITICAL", i, stripped,
                    f"`free({ptr})` was already called on line {freed_vars[ptr]} without resetting `{ptr} = NULL` or reassigning it.",
                    f"Set `{ptr} = NULL;` immediately after `free({ptr})` so a subsequent free is a safe no-op."
                ))
            else:
                freed_vars[ptr] = i
        else:
            # Reset freed status when pointer is assigned NULL or a new allocation
            for ptr in list(freed_vars.keys()):
                if re.search(rf'\b{re.escape(ptr)}\s*=\s*(?:NULL|nullptr|0|\([^)]*\)\s*malloc|malloc|calloc|realloc)\b', no_str_line):
                    freed_vars.pop(ptr, None)
                elif re.search(rf'\b{re.escape(ptr)}\s*(?:\[|->)', no_str_line):
                    prev_uaf = "\n".join(lines[max(0, i - 10):i - 1])
                    null_return_guarded = bool(
                        re.search(rf'\bif\s*\(\s*{re.escape(ptr)}\s*==\s*(?:NULL|nullptr|0)\s*\)', prev_uaf)
                        and re.search(r'\breturn\b', prev_uaf)
                    )
                    if not null_return_guarded:
                        findings.append(_finding(
                            "CWE-416", f"Potential Use-After-Free: {ptr}", "HIGH", i, stripped,
                            f"`{ptr}` is accessed after `free({ptr})` on line {freed_vars[ptr]} without reassignment.",
                            f"Do not access `{ptr}` after freeing it; set `{ptr} = NULL;` immediately after `free()`."
                        ))
                    freed_vars.pop(ptr, None)

        # --- Divide/modulo by unchecked non-constant variable (CWE-369) ---
        for m_div in div_expr.finditer(no_str_line):
            divisor = m_div.group(1).strip()
            # Skip sizeof(...) or obvious constant macros (all-caps)
            if divisor.isupper() or divisor in {"sizeof", "NULL"}:
                continue
            prev_window = "\n".join(lines[max(0, i - 8):i - 1])
            guarded = bool(re.search(rf'{re.escape(divisor)}\s*(?:==|!=|>|<|>=|<=)\s*0\b|\bif\s*\(\s*!?\s*{re.escape(divisor)}\s*\)', prev_window))
            if not guarded and re.search(r'(?:->|\.)', divisor):
                findings.append(_finding(
                    "CWE-369", f"Potential Division by Zero ({divisor})", "HIGH", i, stripped,
                    f"Dividing by `{divisor}` without checking whether it is zero can crash or cause undefined behavior.",
                    f"Add a zero guard before dividing: `if ({divisor} == 0) {{ return -1; }}`."
                ))

        # --- Unbounded malloc loop / heap exhaustion (CWE-400) ---
        if re.search(r'\bmalloc\s*\(', no_str_line) and i < len(lines) and re.search(r'\}\s*while\s*\(\s*[A-Za-z_]\w*\s*\)', lines[i]):
            findings.append(_finding(
                "CWE-400", "Unbounded Allocation Loop (Heap Exhaustion)", "MEDIUM", i, stripped,
                "Allocating memory repeatedly until `malloc()` returns `NULL` can exhaust heap memory (DoS).",
                "Cap loop iterations and total allocated bytes, and check allocation return values."
            ))

        # Update brace depth & exit function tracking
        brace_depth += no_str_line.count("{") - no_str_line.count("}")
        if current_func is not None and brace_depth <= func_start_depth and "}" in no_str_line:
            current_func = None
            freed_vars = {}
            recent_size_vars = {}
            alloc_vars = {}

    return findings


# ---------------------------------------------------------------------------
# C# Scanner
# ---------------------------------------------------------------------------

def _scan_csharp(code: str) -> List[Dict[str, Any]]:
    findings = []
    lines = code.splitlines()

    for i, line in enumerate(lines, 1):
        stripped = line.strip()
        if stripped.startswith("//") or stripped.startswith("/*"):
            continue

        # SQL Injection via string concatenation
        if re.search(r'(SqlCommand|ExecuteReader|ExecuteNonQuery|ExecuteScalar)', line):
            if re.search(r'["\']\s*\+|string\.Format|string\.Concat|\$"', line):
                if re.search(r'(SELECT|INSERT|UPDATE|DELETE|WHERE)', line, re.IGNORECASE):
                    findings.append(_finding(
                        "CWE-89", "SQL Injection via String Concatenation (C#)", "CRITICAL", i, stripped,
                        "Building SQL queries with string concatenation allows SQL injection attacks.",
                        "Use parameterized queries: `new SqlCommand(\"SELECT * FROM users WHERE id = @id\", conn)` "
                        "with `cmd.Parameters.AddWithValue(\"@id\", userId)`."
                    ))

        # XXE via XmlDocument without resolver
        if re.search(r'XmlDocument\s*\(\s*\)', line):
            findings.append(_finding(
                "CWE-611", "XXE Risk: XmlDocument Without XmlResolver=null", "HIGH", i, stripped,
                "XmlDocument by default resolves external entities, enabling XXE attacks.",
                "Set `xmlDoc.XmlResolver = null` immediately after creating the XmlDocument."
            ))

        # Insecure deserialization
        if re.search(r'BinaryFormatter\s*\(\s*\)', line):
            findings.append(_finding(
                "CWE-502", "Insecure Deserialization: BinaryFormatter", "CRITICAL", i, stripped,
                "BinaryFormatter can deserialize arbitrary types, enabling remote code execution.",
                "Use `System.Text.Json.JsonSerializer` or `XmlSerializer` instead. "
                "BinaryFormatter is disabled by default in .NET 5+ for this reason."
            ))

        # Hardcoded connection strings
        if re.search(r'(Password|pwd)\s*=\s*[^\s;{]+', line, re.IGNORECASE):
            if not re.search(r'ConfigurationManager|Environment\.GetEnvironmentVariable|appsettings', line):
                findings.append(_finding(
                    "CWE-312", "Hardcoded Database Password (C#)", "HIGH", i, stripped,
                    "Hardcoded passwords in connection strings are exposed in source control.",
                    "Use `ConfigurationManager.ConnectionStrings` or environment variables / Azure Key Vault."
                ))

        # Path traversal
        if re.search(r'(File\.Read|File\.Write|File\.Open|Path\.Combine)', line):
            if re.search(r'Request\.|HttpContext\.|\.Query\[|\.Form\[', line):
                findings.append(_finding(
                    "CWE-22", "Path Traversal via User Input (C#)", "HIGH", i, stripped,
                    "Using user-supplied input in file paths can allow directory traversal attacks.",
                    "Validate and sanitize file paths. Use `Path.GetFullPath()` and verify the result "
                    "starts with the expected base directory."
                ))

    return findings


# ---------------------------------------------------------------------------
# Ruby Scanner
# ---------------------------------------------------------------------------

def _scan_ruby(code: str) -> List[Dict[str, Any]]:
    findings = []
    lines = code.splitlines()

    for i, line in enumerate(lines, 1):
        stripped = line.strip()
        if stripped.startswith("#"):
            continue

        if re.search(r'\beval\s*[\(\s]', line):
            findings.append(_finding(
                "CWE-94", "Arbitrary Code Execution via eval() (Ruby)", "CRITICAL", i, stripped,
                "`eval()` executes arbitrary Ruby code. If user input reaches eval, it enables RCE.",
                "Remove `eval`. Use explicit method dispatch or a safe expression parser."
            ))

        if re.search(r'\bsend\s*\(', line) and re.search(r'params\[|request\.|@\w+', line):
            findings.append(_finding(
                "CWE-94", "Dynamic Method Dispatch via send() with User Input (Ruby)", "HIGH", i, stripped,
                "`send()` with user-controlled method names allows calling arbitrary methods.",
                "Use a whitelist of allowed method names before calling `send()`."
            ))

        if re.search(r'YAML\.load\s*\(', line) and not re.search(r'YAML\.safe_load', line):
            findings.append(_finding(
                "CWE-502", "Insecure YAML Deserialization (Ruby)", "CRITICAL", i, stripped,
                "`YAML.load()` can deserialize arbitrary Ruby objects, enabling RCE.",
                "Use `YAML.safe_load()` instead of `YAML.load()`."
            ))

        if re.search(r'constantize', line) and re.search(r'params\[|request\.', line):
            findings.append(_finding(
                "CWE-94", "Remote Code Execution via constantize with User Input (Ruby)", "CRITICAL", i, stripped,
                "`constantize` converts a string to a class constant. With user input, this enables RCE.",
                "Never call `constantize` on user-supplied strings. Use a whitelist of allowed class names."
            ))

        # Mass assignment
        if re.search(r'update\s*\(\s*params\b', line) or re.search(r'create\s*\(\s*params\b', line):
            findings.append(_finding(
                "CWE-915", "Mass Assignment Vulnerability (Ruby/Rails)", "HIGH", i, stripped,
                "Passing `params` directly to `update` or `create` allows attackers to set arbitrary attributes.",
                "Use Strong Parameters: `params.require(:user).permit(:name, :email)` instead of raw `params`."
            ))

        if re.search(r'`.*#\{', line) or re.search(r'system\s*\(.*#\{', line):
            findings.append(_finding(
                "CWE-78", "OS Command Injection via String Interpolation (Ruby)", "CRITICAL", i, stripped,
                "Interpolating user input into backtick or system() calls enables OS command injection.",
                "Use `Open3.capture2e` with an argument array: `Open3.capture2e('ls', user_input)`."
            ))

    return findings


# ---------------------------------------------------------------------------
# PHP Scanner
# ---------------------------------------------------------------------------

def _scan_php(code: str) -> List[Dict[str, Any]]:
    findings = []
    lines = code.splitlines()

    for i, line in enumerate(lines, 1):
        stripped = line.strip()
        if not stripped or stripped.startswith("//") or stripped.startswith("#"):
            continue

        # OS Command Injection
        if re.search(r'\b(shell_exec|exec|passthru|system|proc_open|popen)\s*\(', line):
            if re.search(r'\$_(GET|POST|REQUEST|COOKIE|FILES)', line):
                findings.append(_finding(
                    "CWE-78", "PHP Command Injection via Superglobals", "CRITICAL", i, stripped,
                    "Calling shell execution functions with direct superglobal input leads to total host compromise.",
                    "Never pass raw user input to execution functions. Use escapeshellarg() or avoid shell calls."
                ))
            else:
                findings.append(_finding(
                    "CWE-78", "Potential PHP Command Injection", "HIGH", i, stripped,
                    "Execution functions pass commands to the system shell.",
                    "Avoid shell execution. Use built-in PHP functions or sanitize input with escapeshellarg()."
                ))

        # Code Injection / Eval
        if re.search(r'\b(eval|assert|create_function)\s*\(', line):
            findings.append(_finding(
                "CWE-94", "PHP Code Injection (eval)", "CRITICAL", i, stripped,
                "`eval()` and similar functions execute arbitrary PHP code.",
                "Remove eval(). Use safer alternatives like dictionary lookups or JSON parser."
            ))

        # SQL Injection (strip $GLOBALS["..."] before checking concatenation/superglobals)
        if re.search(r'\b(mysqli_query|mysql_query|PDO::query|PDO::exec)\s*\(', line):
            line_no_globals = re.sub(r'\$GLOBALS\[[^\]]+\]', '$conn', line)
            if re.search(r'\$_(GET|POST|REQUEST|COOKIE)', line_no_globals) or (
                ('"' in line_no_globals or "'" in line_no_globals) and "." in line_no_globals
            ):
                findings.append(_finding(
                    "CWE-89", "PHP SQL Injection", "CRITICAL", i, stripped,
                    "Building SQL queries with string concatenation or superglobals allows SQL injection.",
                    "Use prepared statements with PDO or MySQLi."
                ))

        # File Inclusion (LFI/RFI)
        if re.search(r'\b(include|require|include_once|require_once)\s*\(', line):
            if re.search(r'\$_(GET|POST|REQUEST)', line):
                findings.append(_finding(
                    "CWE-98", "PHP Remote/Local File Inclusion", "CRITICAL", i, stripped,
                    "Using user input in include/require statements allows attackers to execute remote scripts.",
                    "Whitelist allowed files or use a fixed path. Never include user-controlled filenames."
                ))

        # Insecure File Upload
        if "move_uploaded_file" in line and not (".jpg" in line.lower() or ".png" in line.lower()):
            findings.append(_finding(
                "CWE-434", "Unrestricted File Upload Risk (PHP)", "HIGH", i, stripped,
                "Moving uploaded files without strictly whitelisting extensions allows uploading .php scripts.",
                "Verify file extension against a whitelist and scan content for PHP tags."
            ))

    return findings


# ---------------------------------------------------------------------------
# Java Scanner
# ---------------------------------------------------------------------------

def _scan_java(code: str) -> List[Dict[str, Any]]:
    findings = []
    lines = code.splitlines()
    tainted_sql_vars = set()
    sql_kw = re.compile(r'\b(SELECT|INSERT|UPDATE|DELETE)\b', re.IGNORECASE)
    sql_exec = re.compile(r'\.(executeQuery|executeUpdate|execute|createQuery|createNativeQuery)\s*\(\s*([^)]*)\)')

    for i, line in enumerate(lines, 1):
        stripped = line.strip()
        if not stripped or stripped.startswith("//") or stripped.startswith("/*"):
            continue

        # Track Java variables holding dynamically concatenated/formatted SQL strings
        m_var = re.match(r'(?:(?:final|var|String)\s+)+([A-Za-z_]\w*)\s*=\s*(.+)', stripped)
        if m_var and sql_kw.search(m_var.group(2)) and ("+" in m_var.group(2) or "String.format" in m_var.group(2) or ".formatted(" in m_var.group(2)):
            tainted_sql_vars.add(m_var.group(1))
        m_append = re.match(r'([A-Za-z_]\w*)\.append\s*\((.+)\)', stripped)
        if m_append and ("+" in m_append.group(2) or not re.match(r'^\s*["\'][^"\']*["\']\s*$', m_append.group(2))):
            if m_append.group(1) in tainted_sql_vars or sql_kw.search(m_append.group(2)):
                tainted_sql_vars.add(m_append.group(1))

        # Command Injection
        if "Runtime.getRuntime().exec" in line or "ProcessBuilder" in line:
            findings.append(_finding(
                "CWE-78", "Java Command Injection", "CRITICAL", i, stripped,
                "Executing system commands with Java runtime or ProcessBuilder is dangerous if input is controlled.",
                "Avoid shell calls. Use Java APIs or pass arguments as an array to ProcessBuilder."
            ))

        # XXE
        if "DocumentBuilderFactory" in line or "XMLReaderFactory" in line:
            findings.append(_finding(
                "CWE-611", "Java XXE Risk", "HIGH", i, stripped,
                "Java XML parsers resolve external entities by default, leading to XXE.",
                "Set `factory.setFeature(\"http://apache.org/xml/features/disallow-doctype-decl\", true);`"
            ))

        # Insecure Deserialization
        if "ObjectInputStream" in line and ".readObject()" in line:
            findings.append(_finding(
                "CWE-502", "Java Insecure Deserialization", "CRITICAL", i, stripped,
                "Deserializing untrusted data with ObjectInputStream enables remote code execution.",
                "Use JSON or other safe formats. Avoid native Java serialization for untrusted data."
            ))

        # Spring @Query / JdbcTemplate / EntityManager SQL Injection
        if re.search(r'@Query\s*\(', line) and sql_kw.search(line) and ("+" in line or "String.format" in line):
            findings.append(_finding(
                "CWE-89", "Java Spring @Query SQL Injection", "CRITICAL", i, stripped,
                "Concatenating strings inside `@Query` bypasses Spring Data parameterization.",
                "Use named (`:param`) or positional (`?1`) bind parameters in `@Query`."
            ))
        if re.search(r'jdbcTemplate\.(query|queryForList|queryForObject|update|execute)\s*\(', line):
            if ("+" in line or "String.format" in line) and sql_kw.search(line):
                findings.append(_finding(
                    "CWE-89", "Java JdbcTemplate SQL Injection", "CRITICAL", i, stripped,
                    "Concatenating SQL strings in `JdbcTemplate` allows SQL injection.",
                    "Pass `?` placeholders and bind arguments via `jdbcTemplate.query(sql, rowMapper, arg)`."
                ))
        if re.search(r'@(DeleteMapping|PutMapping|PatchMapping)\s*\(', line):
            ctx = " ".join(lines[max(0, i - 4):min(len(lines), i + 4)])
            if not re.search(r'(@PreAuthorize|@Secured|@RolesAllowed|Principal\b|Authentication\b|SecurityContext)', ctx):
                findings.append(_finding(
                    "CWE-862", "Java Mutating Endpoint Missing Visible Auth Guard", "LOW", i, stripped,
                    "State-changing Spring endpoint has no visible `@PreAuthorize`/`@Secured`/auth parameter nearby (verify global security config).",
                    "Enforce authorization with `@PreAuthorize` or Spring Security matcher rules and verify resource ownership."
                ))

        # SQL Injection (inline concat/format OR previously constructed tainted SQL var)
        m_sql = sql_exec.search(line)
        if m_sql:
            arg = m_sql.group(2).strip()
            inline_vuln = sql_kw.search(arg) and ("+" in arg or "append" in arg or "String.format" in arg)
            var_name = re.sub(r'\.toString\s*\(\s*\)$', '', arg).strip()
            if inline_vuln or var_name in tainted_sql_vars:
                findings.append(_finding(
                    "CWE-89", "Java SQL Injection", "CRITICAL", i, stripped,
                    "Building SQL queries with string concatenation or formatting is vulnerable to SQL injection.",
                    "Use PreparedStatement with `?` parameter placeholders."
                ))

    return findings


# ---------------------------------------------------------------------------
# Go Scanner
# ---------------------------------------------------------------------------

def _scan_go(code: str) -> List[Dict[str, Any]]:
    findings = []
    lines = code.splitlines()
    tainted_sql_vars = set()
    sql_kw = re.compile(r'\b(SELECT|INSERT|UPDATE|DELETE)\b', re.IGNORECASE)

    for i, line in enumerate(lines, 1):
        stripped = line.strip()
        if not stripped or stripped.startswith("//") or stripped.startswith("/*"):
            continue

        # Track Go vars holding fmt.Sprintf / concatenated SQL queries (even multi-line)
        m_assign = re.match(r'([A-Za-z_]\w*)\s*:?=\s*(fmt\.Sprintf\s*\(|.*)', stripped)
        if m_assign:
            var_name, rhs = m_assign.group(1), m_assign.group(2)
            if "fmt.Sprintf" in rhs and sql_kw.search(stripped):
                tainted_sql_vars.add(var_name)
            elif sql_kw.search(rhs) and "+" in rhs:
                tainted_sql_vars.add(var_name)

        # Command Injection
        if "exec.Command" in line or "os.StartProcess" in line:
            findings.append(_finding(
                "CWE-78", "Go Command Injection", "CRITICAL", i, stripped,
                "Executing external commands via os/exec is sensitive to input injection.",
                "Pass arguments as a slice, never invoke `sh -c` or concatenate user strings into the command."
            ))

        # Unsafe usage
        if "unsafe.Pointer" in line or "uintptr" in line:
            findings.append(_finding(
                "CWE-242", "Go Unsafe Pointer Usage", "LOW", i, stripped,
                "Using the `unsafe` package bypasses Go's type safety and memory protection.",
                "Avoid `unsafe` unless strictly necessary for performance or FFI."
            ))

        # SQL Injection (inline fmt.Sprintf/concat OR tracked tainted SQL variable)
        m_db = re.search(r'\.(Query|QueryRow|Exec|QueryContext|ExecContext)\s*\(([^)]*)\)', line)
        if m_db:
            args = m_db.group(2).strip()
            first_arg = args.split(",", 1)[0].strip()
            inline_vuln = "fmt.Sprintf" in args or re.search(r'["`]\s*\+|\+\s*["`]', args)
            if inline_vuln or first_arg in tainted_sql_vars:
                findings.append(_finding(
                    "CWE-89", "Go SQL Injection", "CRITICAL", i, stripped,
                    "Concatenating or formatting strings for SQL queries in Go allows SQL injection.",
                    "Use parameterized queries: `db.Query(\"SELECT ... WHERE id=?\", id)`."
                ))

        # XSS via non-literal template.HTML(...)
        m_html = re.search(r'\btemplate\.HTML\s*\(([^)]+)\)', line)
        if m_html:
            arg = m_html.group(1).strip()
            # Skip purely static string literals (including escaped quotes like \"alert\")
            is_literal = bool(re.match(r'^(?:"(?:\\.|[^"\\])*"|`[^`]*`)$', arg))
            if not is_literal:
                findings.append(_finding(
                    "CWE-79", "Go XSS via template.HTML()", "HIGH", i, stripped,
                    "Converting dynamic values to `template.HTML` disables Go's contextual auto-escaping.",
                    "Pass untrusted values directly into `html/template` without wrapping in `template.HTML`."
                ))

        # Weak TLS verification
        if re.search(r'InsecureSkipVerify\s*:\s*true', line):
            findings.append(_finding(
                "CWE-295", "Go TLS Certificate Verification Disabled", "HIGH", i, stripped,
                "Setting `InsecureSkipVerify: true` allows man-in-the-middle attacks.",
                "Remove `InsecureSkipVerify: true` and configure proper CA certificates."
            ))

        # Weak Crypto
        if re.search(r'\b(md5|sha1)\.(New|Sum)\s*\(', line):
            findings.append(_finding(
                "CWE-327", "Weak Cryptographic Hash (MD5/SHA1)", "MEDIUM", i, stripped,
                "MD5 and SHA-1 are collision-prone and unsuitable for security or password hashing.",
                "Use SHA-256/SHA-512 for integrity or bcrypt/argon2 for passwords."
            ))

        # Path traversal in ServeFile / os.Open with request input
        if re.search(r'(http\.ServeFile|os\.Open|ioutil\.ReadFile|os\.ReadFile)\s*\(', line):
            if re.search(r'(r\.FormValue|r\.URL|r\.Query|ps\.ByName|mux\.Vars)', line):
                findings.append(_finding(
                    "CWE-22", "Go Path Traversal", "HIGH", i, stripped,
                    "Opening or serving files using HTTP request parameters enables arbitrary file read.",
                    "Use `filepath.Clean` + validate resolved path stays within the allowed base directory."
                ))

    return findings


# ---------------------------------------------------------------------------
# Rust Scanner
# ---------------------------------------------------------------------------

def _scan_rust(code: str) -> List[Dict[str, Any]]:
    findings = []
    lines = code.splitlines()
    in_unsafe = False
    unsafe_depth = 0

    for i, line in enumerate(lines, 1):
        stripped = line.strip()
        if not stripped or stripped.startswith("//") or stripped.startswith("/*"):
            continue

        if re.search(r'\bunsafe\s*\{', line):
            in_unsafe = True
            unsafe_depth = line.count("{") - line.count("}")
        elif in_unsafe:
            unsafe_depth += line.count("{") - line.count("}")
            if unsafe_depth <= 0:
                in_unsafe = False

        # High-risk memory-safety operations inside unsafe blocks
        if in_unsafe or "unsafe " in line:
            if re.search(r'\b(mem::transmute|transmute::|from_raw_parts|from_raw_parts_mut|set_len|get_unchecked)\b', line):
                findings.append(_finding(
                    "CWE-787", "Rust High-Risk Unsafe Operation", "HIGH", i, stripped,
                    "Functions like `transmute`, `from_raw_parts`, `set_len`, or `get_unchecked` can cause UB or memory corruption.",
                    "Verify length/alignment invariants explicitly or replace with safe Rust abstractions."
                ))

        # Command injection via shell wrapper
        if "Command::new(" in line and re.search(r'["\'](sh|bash|cmd|powershell)["\']', line):
            findings.append(_finding(
                "CWE-78", "Rust Command Injection via Shell", "CRITICAL", i, stripped,
                "Invoking a shell interpreter via `std::process::Command` exposes arguments to injection.",
                "Invoke the target binary directly and pass each argument via `.arg(...)`."
            ))

        # SQL injection via format! inside sqlx/rusqlite/diesel query
        if re.search(r'(sqlx::query|execute\s*\(|prepare\s*\()', line) and "format!" in line:
            if re.search(r'\b(SELECT|INSERT|UPDATE|DELETE)\b', line, re.IGNORECASE):
                findings.append(_finding(
                    "CWE-89", "Rust SQL Injection via format!", "CRITICAL", i, stripped,
                    "Formatting user input directly into SQL queries enables SQL injection.",
                    "Use bound parameters (`.bind(...)` in sqlx or `params![...]` in rusqlite)."
                ))

        # TLS verification disabled (reqwest / native-tls / rustls)
        if re.search(r'danger_accept_invalid_certs\s*\(\s*true\s*\)', line):
            findings.append(_finding(
                "CWE-295", "Rust TLS Certificate Verification Disabled", "HIGH", i, stripped,
                "`danger_accept_invalid_certs(true)` disables TLS certificate checks, enabling MITM attacks.",
                "Remove `danger_accept_invalid_certs(true)` and trust valid CA certificates."
            ))

        # Weak crypto
        if re.search(r'\b(Md5::new|Sha1::new|md5::compute)\b', line):
            findings.append(_finding(
                "CWE-327", "Weak Cryptographic Hash (MD5/SHA1)", "MEDIUM", i, stripped,
                "MD5 and SHA-1 are vulnerable to collision attacks.",
                "Use `sha2::Sha256`/`Sha512` or `argon2` for passwords."
            ))

    return findings


# ---------------------------------------------------------------------------
# Dependency File Scanner
# ---------------------------------------------------------------------------

# Known malicious / severely vulnerable packages (illustrative list)
KNOWN_BAD_PACKAGES = {
    # npm
    "event-stream": ("CWE-506", "Known Malicious Package: event-stream", "CRITICAL",
                     "event-stream v3.3.6 contained a backdoor targeting cryptocurrency wallets.",
                     "Remove this package immediately. Use a maintained alternative."),
    "ua-parser-js": ("CWE-506", "Known Malicious Package: ua-parser-js", "CRITICAL",
                     "ua-parser-js was compromised to install cryptominers and password stealers.",
                     "Update to the latest patched version immediately."),
    "node-ipc": ("CWE-506", "Known Malicious Package: node-ipc", "CRITICAL",
                 "node-ipc v10.1.1-10.1.2 contained destructive payload targeting Russian/Belarusian IPs.",
                 "Pin to version 9.2.2 or use an alternative."),
    "colors": ("CWE-506", "Known Malicious Package: colors", "HIGH",
               "colors v1.4.1+ was intentionally broken by its author.",
               "Pin to colors@1.4.0 or use the `chalk` package."),
    # Python
    "pylibmc": ("CWE-1104", "Outdated Dependency: pylibmc", "MEDIUM",
                "pylibmc has known memory safety issues in older versions.",
                "Ensure you are using the latest version and review the changelog."),
}

def _scan_dependency_file(code: str, fname: str) -> List[Dict[str, Any]]:
    findings = []
    lines = code.splitlines()

    for i, line in enumerate(lines, 1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or stripped.startswith("//"):
            continue

        # Check for known bad packages
        for pkg_name, (cwe, title, severity, desc, fix) in KNOWN_BAD_PACKAGES.items():
            if re.search(rf'\b{re.escape(pkg_name)}\b', stripped, re.IGNORECASE):
                findings.append(_finding(cwe, title, severity, i, stripped, desc, fix))

        # Unpinned dependencies (requirements.txt)
        if fname.endswith(".txt") and "requirements" in fname:
            if re.search(r'^[a-zA-Z]', stripped) and not re.search(r'[=<>!~]', stripped):
                findings.append(_finding(
                    "CWE-1104", "Unpinned Dependency", "LOW", i, stripped,
                    f"Package `{stripped}` has no version pin. Future updates may introduce vulnerabilities.",
                    f"Pin the version: `{stripped}==<specific_version>`. Run `pip freeze` to get current versions."
                ))

        # Wildcard versions in package.json
        if fname == "package.json":
            if re.search(r'["\']\s*\*\s*["\']', stripped):
                pkg_match = re.search(r'"([^"]+)"\s*:\s*"\s*\*\s*"', stripped)
                pkg = pkg_match.group(1) if pkg_match else "unknown"
                findings.append(_finding(
                    "CWE-1104", f"Wildcard Version for {pkg}", "MEDIUM", i, stripped,
                    f"Using `*` as the version for `{pkg}` installs any version, including ones with vulnerabilities.",
                    f"Pin to a specific version range: `\"^1.2.3\"` or `\"~1.2.3\"`."
                ))

    return findings


# ---------------------------------------------------------------------------
# Generic Scanner (applies to all file types)
# ---------------------------------------------------------------------------

def _scan_generic(code: str, fname: str) -> List[Dict[str, Any]]:
    findings = []
    lines = code.splitlines()

    for i, line in enumerate(lines, 1):
        stripped = line.strip()
        # Skip comment lines
        if re.match(r'^\s*(//|#|/\*|\*)', line):
            continue

        # --- JWT bypass ---
        if re.search(r'(alg\s*[=:]\s*["\']?none["\']?|algorithms\s*:\s*\[[^\]]*["\']none["\'])', stripped, re.IGNORECASE):
            findings.append(_finding(
                "CWE-347", "JWT Algorithm None Bypass", "CRITICAL", i, stripped,
                "Setting JWT algorithm to 'none' disables signature verification, allowing token forgery.",
                "Always specify a strong algorithm (HS256, RS256) and reject tokens with alg=none."
            ))

        if re.search(r'verify\s*[=:]\s*[Ff]alse', stripped) and re.search(r'jwt|token|decode', stripped, re.IGNORECASE):
            findings.append(_finding(
                "CWE-347", "JWT Signature Verification Disabled", "CRITICAL", i, stripped,
                "Disabling JWT signature verification allows attackers to forge tokens.",
                "Always verify JWT signatures. Remove `verify=False` / `algorithms=['none']`."
            ))

        # --- Hardcoded secrets (tightened regex to cut token/URL/regex/syntax-theme FPs) ---
        secret_pattern = re.compile(
            r'(?<![\'"])\b(password|passwd|api_key|apikey|secret|token|access_key|private_key|auth_token|client_secret)'
            r'\s*[=:]\s*["\']([^"\']{6,})["\']',
            re.IGNORECASE
        )
        match = secret_pattern.search(stripped)
        if match:
            key_name, val = match.group(1), match.group(2).strip()
            val_low = val.lower()
            is_noise = (
                key_name.lower() == "token" and (
                    "/" in stripped and ".replace(" in stripped
                    or val_low in {"token", "tokens", "bearer", "bearer ", "string", "object", "number", "boolean", "undefined", "emptyline", "empty_line", "text"}
                    or val_low.endswith("=")
                    or val_low.startswith(("http://", "https://", "/", "?", "&", "comment.", "keyword.", "string.", "variable.", "support.", "entity.", "constant.", "meta.", "paren.", "punctuation.", "storage.", "markup.", "invalid."))
                    or re.fullmatch(r'[a-z]+(?:\.[a-z_]+)+', val_low)
                    or (re.fullmatch(r'[a-z0-9_.\- ]+', val_low) and len(val_low) < 12 and " " in val_low)
                )
            ) or (
                val_low in {"password", "secret", "changeme", "example", "placeholder", "your_api_key", "none", "null", "true", "false"}
            ) or re.search(
                r'(os\.getenv|os\.environ|process\.env|getenv|env\[|ENV\[|config\[|settings\.|SELECT\s+.*FROM|WHERE\s+|\{\{|\.replace\s*\(\s*/|new\s+RegExp|URLSearchParams)',
                stripped, re.IGNORECASE
            )
            if not is_noise:
                findings.append(_finding(
                    "CWE-312", f"Hardcoded Secret: {key_name}", "HIGH", i, stripped,
                    f"A hardcoded `{key_name}` was detected in source code. "
                    "This exposes credentials in version control.",
                    "Use environment variables: `os.getenv('SECRET_KEY')` or a secrets manager (Vault, AWS Secrets Manager)."
                ))

        # --- Path traversal ---
        if re.search(r'\.\./|\.\.\\', stripped):
            if re.search(r'(open|read|write|include|load|file)', stripped, re.IGNORECASE):
                # Skip static module imports (require("../...")), CSS url("../..."), and EJS static includes
                if not re.search(r'(require\s*\(\s*["\']|url\s*\(\s*["\']?|\bimport\s+|include\s*\(\s*["\'])', stripped):
                    findings.append(_finding(
                        "CWE-22", "Path Traversal (../ in File Operation)", "HIGH", i, stripped,
                        "Using `../` in file paths can allow attackers to access files outside the intended directory.",
                        "Resolve and validate the canonical path. Ensure it starts with the expected base directory."
                    ))

        # --- SSRF (skip ALL_CAPS constant URLs like GOOGLE_USERINFO_URL) ---
        if re.search(r'(fetch|requests\.get|requests\.post|urllib|http\.get|axios)\s*\(', stripped, re.IGNORECASE):
            if re.search(r'(req\.|request\.|params\[|query\[|body\.|\binput\b|\buser_url\b|\buser_input\b|\btarget_url\b)', stripped, re.IGNORECASE):
                findings.append(_finding(
                    "CWE-918", "Server-Side Request Forgery (SSRF)", "HIGH", i, stripped,
                    "Making HTTP requests to user-controlled URLs enables SSRF attacks, "
                    "potentially accessing internal services.",
                    "Validate and whitelist allowed URL schemes and hostnames before making requests."
                ))

        # --- Insecure random for security purposes ---
        if re.search(r'\b(Math\.random|random\.random|rand\(\))\b', stripped):
            if re.search(r'(token|session|password|key|secret|csrf|nonce|salt)', stripped, re.IGNORECASE):
                findings.append(_finding(
                    "CWE-338", "Insecure Pseudo-Random Number Generator for Security", "HIGH", i, stripped,
                    "Using `Math.random()` or `random.random()` for security tokens is predictable.",
                    "Use a cryptographically secure RNG: `crypto.randomBytes(32)` (Node.js) or `secrets.token_hex(32)` (Python)."
                ))

        # --- Prototype pollution ---
        if re.search(r'__proto__', stripped):
            if re.search(r'(req\.|request\.|params|query|body|input)', stripped, re.IGNORECASE):
                findings.append(_finding(
                    "CWE-1321", "Prototype Pollution via User Input", "HIGH", i, stripped,
                    "Merging user-controlled objects without sanitization can pollute Object.prototype.",
                    "Sanitize objects before merging. Use `Object.create(null)` for dictionaries "
                    "or libraries like `lodash.merge` with prototype pollution protection."
                ))
        if re.search(r'\bObject\.assign\s*\(\s*\{\s*\}\s*,\s*req\.(body|query|params)', stripped):
            findings.append(_finding(
                "CWE-1321", "Prototype Pollution Risk (Object.assign from Request)", "MEDIUM", i, stripped,
                "Directly assigning untrusted request objects can copy dangerous keys (`__proto__`, `constructor`).",
                "Allowlist expected fields explicitly instead of calling `Object.assign({}, req.body)`."
            ))

        # --- CORS wildcard with credentials (CWE-942) ---
        window_ctx = " ".join(lines[max(0, i - 2):min(len(lines), i + 4)])
        if re.search(r'(Access-Control-Allow-Origin["\']?\s*[,:]\s*["\']\*["\']|allow_origins\s*=\s*\[\s*["\']\*["\']\s*\])', stripped, re.IGNORECASE):
            if re.search(r'(credentials["\']?\s*[:=,]\s*["\']?true|allow_credentials\s*=\s*True)', window_ctx, re.IGNORECASE):
                findings.append(_finding(
                    "CWE-942", "Permissive CORS Policy (Wildcard Origin with Credentials)", "HIGH", i, stripped,
                    "Combining wildcard `*` CORS origin with credentials enabled exposes authenticated responses to arbitrary sites.",
                    "Restrict `Access-Control-Allow-Origin` / `allow_origins` to explicit trusted origins."
                ))

        # --- Broken Access Control / Missing Auth Hint (CWE-862, LOW/WARN — check global middleware!) ---
        if re.search(r'@(?:app|router)\.(delete|put|patch)\s*\(\s*["\'][^"\']*\{[^}]*id[^}]*\}', stripped, re.IGNORECASE):
            ctx = " ".join(lines[max(0, i - 3):min(len(lines), i + 3)])
            if not re.search(r'(login_required|jwt_required|permission|Depends\s*\([^)]*(?:user|auth|token|admin)|current_user|requires_auth)', ctx, re.IGNORECASE):
                findings.append(_finding(
                    "CWE-862", "IDOR / Missing Auth Hint on Mutating Route", "LOW", i, stripped,
                    "Mutating route targeting an object ID has no visible auth/ownership check nearby (may be enforced globally).",
                    "Verify authentication and object ownership (e.g. `current_user.id == item.owner_id`) before mutating."
                ))
        if re.search(r'\b(?:app|router)\.(delete|put|patch)\s*\(\s*["\'][^"\']*:[^"\']*id', stripped, re.IGNORECASE):
            if not re.search(r'(auth|authenticate|verifyToken|requireAuth|isAuthenticated|ensureAuth|jwt|protect)', stripped, re.IGNORECASE):
                findings.append(_finding(
                    "CWE-862", "Express Mutating Route Missing Inline Auth Middleware", "LOW", i, stripped,
                    "Express mutating `:id` route has no inline auth middleware (verify router-level `router.use(auth)` and ownership checks).",
                    "Attach authentication middleware and verify `req.user.id` owns the target resource."
                ))

        # --- ReDoS: catastrophic nested quantifiers in regex (CWE-1333) ---
        if re.search(r'(re\.compile|re\.match|re\.search|new\s+RegExp|\/[^\/\n]+\/[gimsuy]*)', stripped):
            if re.search(r'\([^()]*[+*][^()]*\)[+*]', stripped):
                findings.append(_finding(
                    "CWE-1333", "Potential ReDoS (Nested Quantifiers in Regex)", "MEDIUM", i, stripped,
                    "Nested quantifiers like `(a+)+` or `(\\w+)*` can cause exponential backtracking on crafted input.",
                    "Rewrite regex without nested quantifiers or use a linear-time engine (e.g., `re2`)."
                ))

        # --- eval with user input (ignore eval(...) inside quoted string literals) ---
        stripped_no_str = re.sub(r"""(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')""", '""', stripped)
        if re.search(r'\beval\s*\(', stripped_no_str):
            if re.search(r'(req\.|request\.|params|query|body|input|user)', stripped_no_str, re.IGNORECASE):
                findings.append(_finding(
                    "CWE-94", "Code Injection via eval() with User Input", "CRITICAL", i, stripped,
                    "Passing user-controlled data to `eval()` enables arbitrary code execution.",
                    "Never use `eval()` with user input. Use a safe expression parser or JSON.parse() for data."
                ))

        # --- XXE (skip DOMParser(..., "text/html") which does not resolve XML external entities) ---
        if re.search(r'(xml\.etree|minidom|lxml|DOMParser|XMLReader|SAXParser)', stripped, re.IGNORECASE):
            if re.search(r'(parse|load|fromstring|parseString)', stripped, re.IGNORECASE):
                is_html_domparser = bool(re.search(r'DOMParser', stripped, re.IGNORECASE) and re.search(r'["\']text/html["\']', stripped, re.IGNORECASE))
                if not is_html_domparser and not re.search(r'(resolve_entities\s*=\s*False|XMLResolver\s*=\s*null|FEATURE_EXTERNAL)', stripped):
                    findings.append(_finding(
                        "CWE-611", "XML External Entity (XXE) Risk", "HIGH", i, stripped,
                        "XML parsers that resolve external entities are vulnerable to XXE attacks.",
                        "Disable external entity resolution: set `resolve_entities=False` (lxml) or "
                        "`parser.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true)` (Java)."
                    ))

        # --- SQL injection (generic, all languages) ---
        if re.search(r'(execute|query|raw|cursor\.execute)\s*\(', stripped, re.IGNORECASE):
            if re.search(r'(f["\']|["\']\s*\+|\.format\s*\(|%\s*\(|string\.Format)', stripped):
                if re.search(r'(SELECT|INSERT|UPDATE|DELETE|WHERE|FROM)', stripped, re.IGNORECASE):
                    findings.append(_finding(
                        "CWE-89", "SQL Injection via String Formatting", "CRITICAL", i, stripped,
                        "Building SQL queries with string formatting or concatenation allows SQL injection.",
                        "Use parameterized queries / prepared statements. Never interpolate user input into SQL."
                    ))

        # --- Insecure deserialization ---
        if re.search(r'(pickle\.loads?|pickle\.load|joblib\.load|marshal\.loads?)', stripped):
            findings.append(_finding(
                "CWE-502", "Insecure Deserialization (pickle/marshal)", "CRITICAL", i, stripped,
                "Deserializing untrusted data with pickle/joblib/marshal executes arbitrary Python code (RCE). "
                "Note: even local ML checkpoints trigger this warning because a tampered .pkl/.joblib file runs code on load.",
                "For untrusted/user/network data, switch to JSON or MessagePack. For trusted local ML checkpoints, "
                "prefer `safetensors`, `ONNX`, or verify a cryptographic signature/SHA-256 hash before loading."
            ))

        # --- Shell injection ---
        if re.search(r'\bos\.system\s*\(', stripped):
            findings.append(_finding(
                "CWE-78", "OS Command Injection via os.system()", "CRITICAL", i, stripped,
                "`os.system()` passes the command to the shell, enabling injection if user input is involved.",
                "Use `subprocess.run(['cmd', arg1, arg2], check=True)` with arguments as a list."
            ))

        if re.search(r'subprocess\.(call|run|Popen)\s*\(', stripped):
            if re.search(r'shell\s*=\s*True', stripped):
                findings.append(_finding(
                    "CWE-78", "Command Injection via subprocess shell=True", "HIGH", i, stripped,
                    "Using `shell=True` passes the command to the shell interpreter, enabling injection.",
                    "Use `shell=False` (default) and pass arguments as a list: `subprocess.run(['ls', path])`."
                ))

    return findings


# ---------------------------------------------------------------------------
# Language Detectors
# ---------------------------------------------------------------------------

def _is_iac_file(fname: str) -> bool:
    return fname.endswith((".yaml", ".yml", ".tf", ".hcl", "dockerfile")) or "dockerfile" in fname

def _is_cpp_file(fname: str) -> bool:
    return fname.endswith((".c", ".cpp", ".h", ".hpp", ".cc", ".cxx"))

def _is_csharp_file(fname: str) -> bool:
    return fname.endswith((".cs", ".aspx", ".cshtml"))

def _is_ruby_file(fname: str) -> bool:
    return fname.endswith((".rb", ".erb", ".rake", "gemfile"))

def _is_java_file(fname: str) -> bool:
    return fname.endswith((".java", ".jsp", ".jar"))

def _is_go_file(fname: str) -> bool:
    return fname.endswith(".go")

def _is_php_file(fname: str) -> bool:
    return fname.endswith(".php")

def _is_rust_file(fname: str) -> bool:
    return fname.endswith(".rs")

def _is_dependency_file(fname: str) -> bool:
    return fname in ["requirements.txt", "package.json", "gemfile", "go.mod", "pom.xml", "cargo.toml"]


def _finding(
    cwe_id: str,
    title: str,
    severity: str,
    line: int,
    content: str,
    description: str,
    fix: str
) -> Dict[str, Any]:
    return {
        "cwe_id": cwe_id,
        "title": title,
        "type": title,          # alias for frontend compatibility
        "severity": severity,
        "line": line,
        "content": content[:200],  # truncate very long lines
        "description": description,
        "fix": fix,
        "source": "rule-engine",
    }
