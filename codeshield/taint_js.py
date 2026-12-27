"""
Cross-File JavaScript/TypeScript Call Graph & Taint Tracer (CodeShield v3.3)
=============================================================================
Lightweight, zero-dependency cross-file source-to-sink taint analyzer for
Node.js / Express / Fastify codebases:
  - Parses imports (`require('./mod')`, `import { fn } from './mod'`)
  - Builds cross-file function definitions & call-graph edges
  - Tracks tainted values from HTTP/request sources (`req.query`, `req.body`,
    `req.params`, `req.headers`) across 2–3+ files into risky sinks:
      * CWE-94  (eval, new Function)
      * CWE-78  (child_process.exec, execSync)
      * CWE-89  (query/execute with template/concat SQL)
      * CWE-79  (res.send / res.write with raw tainted value)
  - Respects common sanitizers (`escapeHtml`, `parseInt`, `Number`, parameterized
    queries with `?` / `$1` placeholders).
"""

import re
from pathlib import Path
from typing import Any, Dict, List, Set, Tuple

SOURCES_RE = re.compile(r"\b(req\.(?:query|body|params|headers|cookies)(?:\.[A-Za-z_]\w*|\[[^\]]+\])?)")
SANITIZER_RE = re.compile(r"\b(escapeHtml|validator\.escape|DOMPurify\.sanitize|parseInt|parseFloat|Number|encodeURIComponent)\s*\(")

SINKS: List[Tuple[str, str, str, str, re.Pattern]] = [
    ("CWE-94", "Code Injection", "CRITICAL", "Avoid eval()/new Function() on request data; use safe parsing.", re.compile(r"\b(?:eval|Function)\s*\(([^)]+)\)")),
    ("CWE-78", "OS Command Injection", "CRITICAL", "Use execFile()/spawn() with an argument array instead of exec().", re.compile(r"\b(?:child_process\.)?(?:exec|execSync)\s*\(([^)]+)\)")),
    ("CWE-89", "SQL Injection", "CRITICAL", "Use parameterized queries (`?` / `$1` placeholders) instead of template/concat SQL.", re.compile(r"\b(?:db|pool|client|conn|connection)?\.?(?:query|execute)\s*\(([^)]+)\)")),
    ("CWE-79", "Reflected XSS", "HIGH", "HTML-encode or return JSON (`res.json`) instead of passing raw input to `res.send`.", re.compile(r"\bres\.(?:send|write)\s*\(([^)]+)\)")),
    ("CWE-918", "SSRF", "HIGH", "Validate URL scheme/hostname against an explicit allowlist before outbound HTTP requests.", re.compile(r"\b(?:fetch|axios\.(?:get|post|put|delete)|https?\.get)\s*\(([^,)]+)")),
]

IMPORT_RE = re.compile(
    r"""(?:const|let|var)\s+\{?\s*([A-Za-z_][\w\s,]*?)\s*\}?\s*=\s*require\(\s*['"](\.{1,2}/[^'"]+)['"]\s*\)|"""
    r"""import\s+\{?\s*([A-Za-z_][\w\s,]*?)\s*\}?\s*from\s*['"](\.{1,2}/[^'"]+)['"]"""
)
FUNC_DEF_RE = re.compile(
    r"""(?:function\s+([A-Za-z_]\w*)\s*\(([^)]*)\)|"""
    r"""(?:const|let|var)\s+([A-Za-z_]\w*)\s*=\s*(?:async\s*)?\(([^)]*)\)\s*=>|"""
    r"""(?:exports\.)([A-Za-z_]\w*)\s*=\s*(?:async\s*)?(?:function\s*)?\(([^)]*)\))"""
)


def _resolve_module(src_file: str, spec: str, known_files: Set[str]) -> str:
    base = Path(src_file).parent
    raw = (base / spec).as_posix()
    norm_parts: List[str] = []
    for part in raw.split("/"):
        if part in ("", "."):
            continue
        if part == "..":
            if norm_parts:
                norm_parts.pop()
        else:
            norm_parts.append(part)
    norm = "/".join(norm_parts)
    for cand in (norm, f"{norm}.js", f"{norm}.ts", f"{norm}.mjs", f"{norm}/index.js", f"{norm}/index.ts"):
        if cand in known_files:
            return cand
    return ""


def _extract_functions(code: str) -> Dict[str, Tuple[int, List[str], str]]:
    """Return {func_name: (start_line, param_names, body_text)}."""
    lines = code.splitlines()
    funcs: Dict[str, Tuple[int, List[str], str]] = {}
    for idx, line in enumerate(lines):
        m = FUNC_DEF_RE.search(line)
        if not m:
            continue
        name = m.group(1) or m.group(3) or m.group(5)
        params_raw = m.group(2) if m.group(1) else (m.group(4) if m.group(3) else m.group(6))
        params = [p.strip().split("=")[0].strip() for p in (params_raw or "").split(",") if p.strip()]
        # Capture balanced brace body (best-effort)
        depth = 0
        started = False
        body_lines: List[str] = []
        for j in range(idx, min(len(lines), idx + 120)):
            ln = lines[j]
            if "{" in ln:
                started = True
            depth += ln.count("{") - ln.count("}")
            body_lines.append(ln)
            if started and depth <= 0:
                break
        funcs[name] = (idx + 1, params, "\n".join(body_lines))
    return funcs


def analyze_js_files(files: Dict[str, str]) -> Dict[str, Any]:
    """Run cross-file JS/TS taint tracking across `{rel_path: source_code}`."""
    known = set(files.keys())
    imports: Dict[str, Dict[str, str]] = {}  # file -> {local_name: target_file}
    all_funcs: Dict[str, Dict[str, Tuple[int, List[str], str]]] = {}
    call_edges: List[Dict[str, str]] = []

    for fpath, code in files.items():
        all_funcs[fpath] = _extract_functions(code)
        fmap: Dict[str, str] = {}
        for m in IMPORT_RE.finditer(code):
            names_raw = m.group(1) or m.group(3) or ""
            spec = m.group(2) or m.group(4) or ""
            target = _resolve_module(fpath, spec, known)
            if target:
                for n in names_raw.split(","):
                    clean = n.strip().split(" as ")[-1].strip()
                    if clean:
                        fmap[clean] = target
        imports[fpath] = fmap

    # Build direct tainted-param seeds from route handlers / sources
    tainted_params: Dict[Tuple[str, str], Set[int]] = {}  # (file, func) -> set(arg_indices)
    worklist: List[Tuple[str, str, int, str]] = []  # (file, func, param_idx, origin_desc)
    origin_map: Dict[Tuple[str, str, int], str] = {}

    def enqueue(target_file: str, target_func: str, idx: int, origin: str):
        key = (target_file, target_func)
        if idx not in tainted_params.get(key, set()):
            tainted_params.setdefault(key, set()).add(idx)
            origin_map[(target_file, target_func, idx)] = origin
            worklist.append((target_file, target_func, idx, origin))

    findings: List[Dict[str, Any]] = []
    seen_findings: Set[Tuple[str, int, str]] = set()

    def check_sinks_in_text(fpath: str, base_line: int, body: str, tainted_vars: Set[str], origin: str):
        for rel_i, ln in enumerate(body.splitlines()):
            if SANITIZER_RE.search(ln):
                continue
            for cwe, label, sev, fix, pat in SINKS:
                m = pat.search(ln)
                if not m:
                    continue
                arg = m.group(1)
                # Ignore parameterized SQL queries (e.g., query("SELECT ... WHERE id = ?", [id]))
                if cwe == "CWE-89" and (re.search(r"\?|\$\d", arg) and "," in arg):
                    continue
                # Check if any tainted var (or direct req.*) reaches this sink argument
                hit_var = next((v for v in tainted_vars if re.search(rf"\b{re.escape(v)}\b", arg)), None)
                if not hit_var and not SOURCES_RE.search(arg):
                    continue
                line_no = base_line + rel_i
                fkey = (fpath, line_no, cwe)
                if fkey in seen_findings:
                    continue
                seen_findings.add(fkey)
                findings.append({
                    "rule_id": f"TAINT-JS-{cwe}",
                    "cwe_id": cwe,
                    "title": f"{label} risk (cross-file JS taint: {hit_var or 'request input'})",
                    "severity": sev,
                    "file": fpath,
                    "line": line_no,
                    "snippet": f"{ln.strip()[:140]} <- {origin}",
                    "message": f"Untrusted input from {origin} propagates to a {label} sink across JS/TS files.",
                    "fix": fix,
                    "source": "js-taint",
                    "action": "WARN",
                })

    # Pass 1: find direct request sources inside every file (both top-level & functions)
    for fpath, code in files.items():
        local_imports = imports.get(fpath, {})
        lines = code.splitlines()
        tainted_vars: Set[str] = set()
        for ln in lines:
            if SANITIZER_RE.search(ln):
                continue
            m_assign = re.search(r"(?:const|let|var)\s+([A-Za-z_]\w*)\s*=\s*(.+)", ln)
            if m_assign:
                lhs, rhs = m_assign.group(1), m_assign.group(2)
                if SOURCES_RE.search(rhs) or any(re.search(rf"\b{re.escape(v)}\b", rhs) for v in tainted_vars):
                    tainted_vars.add(lhs)
        check_sinks_in_text(fpath, 1, code, tainted_vars, "req.*")

        # Propagate tainted variables into imported function calls
        for sym, target_file in local_imports.items():
            for m_call in re.finditer(rf"\b{re.escape(sym)}\s*\(([^)]*)\)", code):
                args = [a.strip() for a in m_call.group(1).split(",") if a.strip()]
                for a_idx, arg in enumerate(args):
                    if SOURCES_RE.search(arg) or any(re.search(rf"\b{re.escape(v)}\b", arg) for v in tainted_vars):
                        call_edges.append({"from": fpath, "to": f"{target_file}:{sym}"})
                        enqueue(target_file, sym, a_idx, f"{fpath} -> {sym}()")

    # Pass 2: BFS propagation across called functions (2-hop, 3-hop, ...)
    while worklist:
        cur_file, cur_func, param_idx, origin = worklist.pop(0)
        fdef = all_funcs.get(cur_file, {}).get(cur_func)
        if not fdef:
            continue
        start_line, params, body = fdef
        if param_idx >= len(params):
            continue
        tainted_vars = {params[param_idx]}
        for ln in body.splitlines():
            if SANITIZER_RE.search(ln):
                continue
            m_assign = re.search(r"(?:const|let|var)\s+([A-Za-z_]\w*)\s*=\s*(.+)", ln)
            if m_assign:
                lhs, rhs = m_assign.group(1), m_assign.group(2)
                if any(re.search(rf"\b{re.escape(v)}\b", rhs) for v in tainted_vars):
                    tainted_vars.add(lhs)

        check_sinks_in_text(cur_file, start_line, body, tainted_vars, origin)

        for sym, target_file in imports.get(cur_file, {}).items():
            for m_call in re.finditer(rf"\b{re.escape(sym)}\s*\(([^)]*)\)", body):
                args = [a.strip() for a in m_call.group(1).split(",") if a.strip()]
                for a_idx, arg in enumerate(args):
                    if any(re.search(rf"\b{re.escape(v)}\b", arg) for v in tainted_vars):
                        call_edges.append({"from": f"{cur_file}:{cur_func}", "to": f"{target_file}:{sym}"})
                        enqueue(target_file, sym, a_idx, f"{origin} -> {sym}()")

    return {"findings": findings, "call_graph_edges": call_edges}
