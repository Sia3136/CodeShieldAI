"""
Cross-File Call Graph & Source-to-Sink Taint Tracer for Python (CodeShield v2.8)
================================================================================
Uses Python's stdlib `ast` module to:
  1. Parse every Python file in a repository and extract functions + imports.
  2. Build a lightweight cross-file call graph (`caller -> callee`).
  3. Identify tainted variables flowing from user-input sources through local
     assignments, f-strings, `+` concatenation, and cross-file function calls.
  4. Report source-to-sink flows reaching sensitive sinks (unless sanitized or
     parameterized), returning the full call chain for explainability.
"""

import ast
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

TAINT_SOURCE_ATTRS = {
    "request.args", "request.form", "request.json", "request.values",
    "request.data", "request.headers", "request.cookies", "request.GET",
    "request.POST", "sys.argv", "os.environ",
}
TAINT_SOURCE_CALLS = {"input"}

SANITIZER_CALLS = {"int", "float", "bool", "shlex.quote", "html.escape", "os.path.basename", "escape"}

SINKS: Dict[str, Tuple[str, str, str]] = {
    "os.system": ("CWE-78", "CRITICAL", "OS Command Injection (tainted input reaches os.system)"),
    "subprocess.call": ("CWE-78", "HIGH", "Command Injection risk (tainted input reaches subprocess.call)"),
    "subprocess.run": ("CWE-78", "HIGH", "Command Injection risk (tainted input reaches subprocess.run)"),
    "subprocess.Popen": ("CWE-78", "HIGH", "Command Injection risk (tainted input reaches subprocess.Popen)"),
    "eval": ("CWE-94", "CRITICAL", "Code Injection (tainted input reaches eval)"),
    "exec": ("CWE-94", "CRITICAL", "Code Injection (tainted input reaches exec)"),
    "pickle.loads": ("CWE-502", "CRITICAL", "Insecure Deserialization (tainted input reaches pickle.loads)"),
    "yaml.load": ("CWE-502", "HIGH", "Insecure YAML Load (tainted input reaches yaml.load)"),
    "cursor.execute": ("CWE-89", "CRITICAL", "SQL Injection (tainted input reaches cursor.execute)"),
    "conn.execute": ("CWE-89", "CRITICAL", "SQL Injection (tainted input reaches conn.execute)"),
    "db.execute": ("CWE-89", "CRITICAL", "SQL Injection (tainted input reaches db.execute)"),
    "open": ("CWE-22", "HIGH", "Path Traversal risk (tainted input reaches open)"),
    "requests.get": ("CWE-918", "HIGH", "SSRF (tainted URL reaches requests.get)"),
    "requests.post": ("CWE-918", "HIGH", "SSRF (tainted URL reaches requests.post)"),
    "requests.put": ("CWE-918", "HIGH", "SSRF (tainted URL reaches requests.put)"),
    "requests.delete": ("CWE-918", "HIGH", "SSRF (tainted URL reaches requests.delete)"),
    "httpx.get": ("CWE-918", "HIGH", "SSRF (tainted URL reaches httpx.get)"),
    "httpx.post": ("CWE-918", "HIGH", "SSRF (tainted URL reaches httpx.post)"),
    "urllib.request.urlopen": ("CWE-918", "HIGH", "SSRF (tainted URL reaches urllib.request.urlopen)"),
}


def _dotted_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = _dotted_name(node.value)
        return f"{parent}.{node.attr}" if parent else node.attr
    return ""


@dataclass
class FuncInfo:
    module: str
    file_path: str
    name: str
    params: List[str]
    node: ast.FunctionDef
    imports: Dict[str, str] = field(default_factory=dict)  # local_alias -> target_module


def _collect_imports(tree: ast.AST) -> Dict[str, str]:
    imports: Dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                key = alias.asname or alias.name.split(".")[0]
                imports[key] = alias.name
        elif isinstance(node, ast.ImportFrom) and node.module:
            for alias in node.names:
                key = alias.asname or alias.name
                imports[key] = f"{node.module}.{alias.name}"
    return imports


def _is_source_expr(node: ast.AST, tainted_vars: Set[str]) -> Optional[str]:
    if isinstance(node, ast.Name):
        return node.id if node.id in tainted_vars else None
    if isinstance(node, ast.Attribute):
        d = _dotted_name(node)
        if any(d == s or d.startswith(s + ".") for s in TAINT_SOURCE_ATTRS):
            return d
        return _is_source_expr(node.value, tainted_vars)
    if isinstance(node, ast.Subscript):
        return _is_source_expr(node.value, tainted_vars)
    if isinstance(node, ast.Call):
        fn_name = _dotted_name(node.func)
        if fn_name in SANITIZER_CALLS:
            return None
        if fn_name in TAINT_SOURCE_CALLS:
            return f"{fn_name}()"
        # e.g. request.args.get("id")
        if any(fn_name.startswith(s + ".") for s in TAINT_SOURCE_ATTRS):
            return fn_name
        # Propagate taint through non-sanitizer string helpers (e.g. .strip(), .format())
        if isinstance(node.func, ast.Attribute) and node.func.attr in ("strip", "lstrip", "rstrip", "lower", "upper", "format", "replace", "get"):
            src = _is_source_expr(node.func.value, tainted_vars)
            if src:
                return src
            for arg in node.args:
                s = _is_source_expr(arg, tainted_vars)
                if s:
                    return s
        return None
    if isinstance(node, ast.JoinedStr):
        for val in node.values:
            if isinstance(val, ast.FormattedValue):
                src = _is_source_expr(val.value, tainted_vars)
                if src:
                    return src
        return None
    if isinstance(node, ast.BinOp):
        return _is_source_expr(node.left, tainted_vars) or _is_source_expr(node.right, tainted_vars)
    return None


def _resolve_callee(call_name: str, caller: FuncInfo, funcs_by_key: Dict[str, FuncInfo]) -> Optional[FuncInfo]:
    # Direct same-module call
    same = f"{caller.module}.{call_name}"
    if same in funcs_by_key:
        return funcs_by_key[same]
    # Imported function (`from db import run_query` -> imports["run_query"] = "db.run_query")
    if call_name in caller.imports:
        target = caller.imports[call_name]
        if target in funcs_by_key:
            return funcs_by_key[target]
        # Suffix fallback for nested package paths
        for k, fi in funcs_by_key.items():
            if k.endswith("." + target) or k == target:
                return fi
    # Module-qualified call (`db.run_query` -> imports["db"] = "db")
    if "." in call_name:
        head, tail = call_name.split(".", 1)
        if head in caller.imports:
            target = f"{caller.imports[head]}.{tail}"
            if target in funcs_by_key:
                return funcs_by_key[target]
            for k, fi in funcs_by_key.items():
                if k.endswith("." + target) or k == target:
                    return fi
    return None


def _is_safe_sink_call(sink_name: str, node: ast.Call) -> bool:
    """Ignore parameterized SQL queries and subprocess calls with shell=False list args."""
    if sink_name.endswith(".execute") and len(node.args) >= 2:
        # Parameterized query: cursor.execute("SELECT ... %s", (uid,))
        if isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str):
            return True
    if sink_name.startswith("subprocess."):
        has_shell_true = any(kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True for kw in node.keywords)
        if not has_shell_true and node.args and isinstance(node.args[0], ast.List):
            return True
    if sink_name == "yaml.load":
        has_safe_loader = any(kw.arg == "Loader" and "Safe" in _dotted_name(kw.value) for kw in node.keywords)
        if has_safe_loader:
            return True
    return False


def analyze_python_files(files: Dict[str, str]) -> Dict[str, Any]:
    """
    Analyze a mapping of `{rel_path: source_code}` for cross-file Python taint flows.
    Returns `{"call_graph_edges": [...], "findings": [...]}`.
    """
    funcs_by_key: Dict[str, FuncInfo] = {}

    for rel_path, code in files.items():
        if not rel_path.endswith(".py"):
            continue
        try:
            tree = ast.parse(code)
        except SyntaxError:
            continue
        mod = rel_path.replace("\\", "/").removesuffix(".py").replace("/", ".")
        imports = _collect_imports(tree)
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                params = [a.arg for a in node.args.args]
                fi = FuncInfo(module=mod, file_path=rel_path, name=node.name, params=params, node=node, imports=imports)
                funcs_by_key[f"{mod}.{node.name}"] = fi

    # Track tainted param indices per function across a fixed-point propagation loop
    tainted_params: Dict[str, Set[int]] = {k: set() for k in funcs_by_key}
    call_edges: List[Tuple[str, str]] = []
    findings: List[Dict[str, Any]] = []
    seen_findings: Set[Tuple[str, int, str]] = set()

    for _ in range(4):  # up to 4 hops across files
        changed = False
        for key, fi in funcs_by_key.items():
            tainted_vars: Set[str] = {fi.params[idx] for idx in tainted_params[key] if idx < len(fi.params)}
            origin: Dict[str, str] = {v: f"param:{fi.name}({v})" for v in tainted_vars}

            # Walk statements in source order
            for stmt in ast.walk(fi.node):
                if isinstance(stmt, ast.Assign):
                    src = _is_source_expr(stmt.value, tainted_vars)
                    if src:
                        for tgt in stmt.targets:
                            if isinstance(tgt, ast.Name):
                                tainted_vars.add(tgt.id)
                                origin[tgt.id] = origin.get(src, src)
                elif isinstance(stmt, ast.Call):
                    cname = _dotted_name(stmt.func)
                    # Check sinks
                    matched_sink = cname if cname in SINKS else (f"cursor.{cname.split('.')[-1]}" if cname.endswith(".execute") else None)
                    if matched_sink and matched_sink in SINKS and not _is_safe_sink_call(cname, stmt):
                        for arg in stmt.args:
                            hit_src = _is_source_expr(arg, tainted_vars)
                            if hit_src:
                                cwe, sev, title = SINKS[matched_sink]
                                fkey = (fi.file_path, stmt.lineno, cwe)
                                if fkey not in seen_findings:
                                    seen_findings.add(fkey)
                                    flow_origin = origin.get(hit_src, hit_src)
                                    # CLI env-var opens are typically lower risk than web-request path traversal
                                    eff_sev = "LOW" if (cwe == "CWE-22" and "os.environ" in flow_origin) else sev
                                    findings.append({
                                        "rule_id": f"TAINT-{cwe}",
                                        "cwe_id": cwe,
                                        "title": f"{title} (cross-file taint)",
                                        "severity": eff_sev,
                                        "file": fi.file_path,
                                        "line": int(stmt.lineno),
                                        "snippet": f"{cname}(...) <- {flow_origin}",
                                        "message": f"Untrusted data from `{flow_origin}` flows into `{cname}` in `{fi.name}()`.",
                                        "fix": "Validate/sanitize input at the boundary or use parameterized/safe APIs.",
                                        "source": "python-taint",
                                        "action": "BLOCK" if eff_sev == "CRITICAL" else "WARN",
                                    })
                                break
                    # Propagate taint across call graph
                    callee = _resolve_callee(cname, fi, funcs_by_key)
                    if callee is not None:
                        callee_key = f"{callee.module}.{callee.name}"
                        edge = (key, callee_key)
                        if edge not in call_edges:
                            call_edges.append(edge)
                        for idx, arg in enumerate(stmt.args):
                            if _is_source_expr(arg, tainted_vars) and idx < len(callee.params):
                                if idx not in tainted_params[callee_key]:
                                    tainted_params[callee_key].add(idx)
                                    changed = True
        if not changed:
            break

    return {"call_graph_edges": call_edges, "findings": findings}
