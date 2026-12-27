"""
Cross-File Go Call Graph & Source-to-Sink Taint Tracer (CodeShield v4.3)
========================================================================
Zero-dependency cross-file taint analyzer for Go web services:
  - Extracts Go function/method definitions (`func Name(...)`, `func (r *T) Name(...)`)
  - Identifies HTTP request sources (`r.FormValue`, `r.URL.Query().Get`, `r.Header.Get`,
    `mux.Vars`, `ps.ByName`, `c.Query`, `c.Param`)
  - Follows tainted values across local assignments, `fmt.Sprintf`, and cross-file
    helper calls into sensitive sinks:
      * CWE-89  (DB.Query / QueryRow / Exec without `?`/`$1` prepared placeholders)
      * CWE-78  (exec.Command / os.StartProcess)
      * CWE-79  (template.HTML)
      * CWE-918 (http.Get / http.Post / http.NewRequest)
      * CWE-22  (os.Open / os.ReadFile / http.ServeFile)
  - Respects common sanitizers (`strconv.Atoi`, `HTMLEscapeString`, `html.EscapeString`,
    `filepath.Clean`, `filepath.Base`).
"""

import re
from typing import Any, Dict, List, Set, Tuple

GO_SOURCE_RE = re.compile(
    r"\b(?:r\.FormValue|r\.PostFormValue|r\.URL\.Query\(\)\.Get|r\.Header\.Get|mux\.Vars|ps\.ByName|c\.Query|c\.Param)\s*\("
)
GO_SANITIZER_RE = re.compile(
    r"\b(?:strconv\.Atoi|strconv\.ParseInt|HTMLEscapeString|html\.EscapeString|filepath\.Base|filepath\.Clean|url\.QueryEscape)\s*\("
)
GO_FUNC_DEF_RE = re.compile(
    r"^\s*func\s+(?:\([^)]*\)\s*)?([A-Za-z_]\w*)\s*\(([^)]*)\)"
)
GO_SINKS: List[Tuple[str, str, str, str, re.Pattern]] = [
    ("CWE-89", "Go SQL Injection (taint)", "CRITICAL", "Use parameterized queries (`db.Prepare` / `?` or `$1` placeholders).", re.compile(r"\.(?:Query|QueryRow|Exec|QueryContext|ExecContext)\s*\(([^)]+)\)")),
    ("CWE-78", "Go Command Injection (taint)", "CRITICAL", "Avoid passing request input directly to `exec.Command`; validate against an allowlist.", re.compile(r"\b(?:exec\.Command|os\.StartProcess)\s*\(([^)]+)\)")),
    ("CWE-79", "Go XSS via template.HTML (taint)", "HIGH", "Do not wrap untrusted input in `template.HTML`; rely on `html/template` escaping.", re.compile(r"\btemplate\.HTML\s*\(([^)]+)\)")),
    ("CWE-918", "Go SSRF (taint)", "HIGH", "Validate URL scheme/host against an explicit allowlist before outbound HTTP calls.", re.compile(r"\bhttp\.(?:Get|Post|NewRequest)\s*\(([^)]+)\)")),
    ("CWE-22", "Go Path Traversal (taint)", "HIGH", "Validate resolved path stays inside the allowed base directory.", re.compile(r"\b(?:http\.ServeFile|os\.Open|os\.ReadFile|ioutil\.ReadFile)\s*\(([^)]+)\)")),
]


def _extract_go_funcs(code: str) -> Dict[str, Tuple[int, List[str], str]]:
    lines = code.splitlines()
    funcs: Dict[str, Tuple[int, List[str], str]] = {}
    for idx, line in enumerate(lines):
        m = GO_FUNC_DEF_RE.match(line)
        if not m:
            continue
        name = m.group(1)
        params = []
        for p in (m.group(2) or "").split(","):
            toks = p.strip().split()
            if toks:
                params.append(toks[0].strip())
        depth = 0
        started = False
        body: List[str] = []
        for j in range(idx, min(len(lines), idx + 150)):
            ln = lines[j]
            if "{" in ln:
                started = True
            depth += ln.count("{") - ln.count("}")
            body.append(ln)
            if started and depth <= 0:
                break
        funcs[name] = (idx + 1, params, "\n".join(body))
    return funcs


def _trace_body(
    file_path: str,
    func_name: str,
    start_line: int,
    body: str,
    initial_tainted: Set[str],
    chain: List[str],
) -> Tuple[List[Dict[str, Any]], List[Tuple[str, List[str], List[str]]]]:
    """Trace taint inside one Go function body. Returns (findings, callee_taint_edges)."""
    tainted = set(initial_tainted)
    findings: List[Dict[str, Any]] = []
    calls_out: List[Tuple[str, List[str], List[str]]] = []
    tainted_assign_re = re.compile(r"^\s*([A-Za-z_]\w*)\s*:?=\s*(.+)$")

    for offset, line in enumerate(body.splitlines()):
        stripped = line.strip()
        if not stripped or stripped.startswith("//") or stripped.startswith("/*"):
            continue
        lineno = start_line + offset

        # Track assignments from HTTP sources or existing tainted variables
        m_as = tainted_assign_re.match(line)
        if m_as:
            lhs, rhs = m_as.group(1), m_as.group(2)
            if GO_SANITIZER_RE.search(rhs):
                tainted.discard(lhs)
            elif GO_SOURCE_RE.search(rhs) or any(re.search(rf"\b{re.escape(v)}\b", rhs) for v in tainted):
                tainted.add(lhs)

        # Check sinks
        for cwe, title, sev, fix, pat in GO_SINKS:
            m_s = pat.search(line)
            if not m_s:
                continue
            args = m_s.group(1).strip()
            if cwe == "CWE-89" and ("?" in args or "$1" in args):
                continue
            if cwe == "CWE-89" and re.search(r"\bstmt\.(?:Query|QueryRow|Exec)\s*\(", line):
                # Parameterized prepared statement execution (db.Prepare(...) -> stmt.QueryRow(args...))
                continue
            if cwe == "CWE-89" and "," in args and not re.search(r"fmt\.Sprintf|\+", args):
                # Multi-arg parameterized call (db.Query(sql, arg)) — skip unless first arg is tainted
                first_arg = args.split(",", 1)[0].strip()
                if first_arg not in tainted:
                    continue
            if GO_SANITIZER_RE.search(args):
                continue
            if GO_SOURCE_RE.search(args) or any(re.search(rf"\b{re.escape(v)}\b", args) for v in tainted):
                findings.append({
                    "rule_id": f"TAINT-GO-{cwe}",
                    "cwe_id": cwe,
                    "title": f"{title} (cross-file taint)",
                    "severity": sev,
                    "file": file_path,
                    "line": lineno,
                    "snippet": stripped[:180],
                    "message": f"Tainted input flows via {' -> '.join(chain)} into `{title}`.",
                    "fix": fix,
                    "source": "go-taint",
                    "action": "BLOCK" if sev == "CRITICAL" else "WARN",
                })

        # Detect outgoing function calls carrying tainted variables
        for m_call in re.finditer(r"(?:\b[A-Za-z_]\w*\.)?([A-Za-z_]\w*)\s*\(([^()]*)\)", line):
            callee = m_call.group(1)
            if callee == func_name or callee in {"if", "for", "switch", "return", "make", "len", "append", "Sprintf", "Printf", "Println"}:
                continue
            arg_list = [a.strip() for a in m_call.group(2).split(",") if a.strip()]
            tainted_idxs = [
                str(idx) for idx, a in enumerate(arg_list)
                if (GO_SOURCE_RE.search(a) or any(re.search(rf"\b{re.escape(v)}\b", a) for v in tainted))
                and not GO_SANITIZER_RE.search(a)
            ]
            if tainted_idxs:
                calls_out.append((callee, tainted_idxs, chain + [callee]))

    return findings, calls_out


def analyze_go_files(files: Dict[str, str]) -> Dict[str, Any]:
    """Run lightweight cross-file Go taint tracking across `{rel_path: source_code}`."""
    index: Dict[str, List[Tuple[str, int, List[str], str]]] = {}
    for fpath, code in files.items():
        for fname, (sline, params, body) in _extract_go_funcs(code).items():
            index.setdefault(fname, []).append((fpath, sline, params, body))

    findings: List[Dict[str, Any]] = []
    seen = set()
    worklist: List[Tuple[str, str, int, List[str], str, Set[str], List[str]]] = []

    for fpath, code in files.items():
        for fname, (sline, params, body) in _extract_go_funcs(code).items():
            if GO_SOURCE_RE.search(body):
                worklist.append((fpath, fname, sline, params, body, set(), [f"{fpath}:{fname}"]))

    visited = set()
    steps = 0
    while worklist and steps < 200:
        steps += 1
        fpath, fname, sline, params, body, init_taint, chain = worklist.pop(0)
        state_key = (fpath, fname, tuple(sorted(init_taint)))
        if state_key in visited or len(chain) > 5:
            continue
        visited.add(state_key)

        f_hits, out_edges = _trace_body(fpath, fname, sline, body, init_taint, chain)
        for h in f_hits:
            fk = (h["file"], h["line"], h["cwe_id"])
            if fk not in seen:
                seen.add(fk)
                findings.append(h)

        for callee, t_idxs, next_chain in out_edges:
            for c_path, c_line, c_params, c_body in index.get(callee, []):
                c_taint = {c_params[int(i)] for i in t_idxs if int(i) < len(c_params)}
                if c_taint:
                    worklist.append((c_path, callee, c_line, c_params, c_body, c_taint, next_chain[:-1] + [f"{c_path}:{callee}"]))

    return {"findings": findings, "functions_indexed": sum(len(v) for v in index.values())}
