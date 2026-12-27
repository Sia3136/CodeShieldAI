"""
Regression Suite for CodeShield v4.3 (Go/Rust AST, Go Taint, Deep SSRF, CORS/Proto/ReDoS)
========================================================================================
Verifies:
  1. tree-sitter-go & tree-sitter-rust function/method AST parsing with exact 1-based lines
  2. Cross-file Go taint (`taint_go.py`): 2-file SQLi + SSRF detected, prepared SQL & sanitizer ignored
  3. Deep SSRF taint sinks in Python (`taint_python.py`) and JS/TS (`taint_js.py`)
  4. CORS wildcard+credentials (`CWE-942`), Prototype Pollution (`CWE-1321`), and ReDoS (`CWE-1333`)
"""

import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(REPO_ROOT))
sys.path.insert(0, str(REPO_ROOT / "backend"))
sys.path.insert(0, str(REPO_ROOT / "ml"))

from codeshield.fixes import get_fix_template
from codeshield.taint_go import analyze_go_files
from codeshield.taint_js import analyze_js_files
from codeshield.taint_python import analyze_python_files
from hybrid_detection import _scan_generic
from parser_treesitter import parse_functions_from_code


def test_go_and_rust_ast_parsers():
    go_src = "package main\nfunc hello(x int) int {\n  return x + 1\n}\nfunc (s *Srv) Handle() {\n}\n"
    go_fns = parse_functions_from_code(go_src, "main.go")
    assert [(f.func_name, f.start_line, f.parsed_by_ast) for f in go_fns] == [("hello", 2, True), ("Handle", 5, True)], go_fns

    rs_src = "pub fn safe_add(a: i32, b: i32) -> i32 {\n    a + b\n}\nfn helper() {}\n"
    rs_fns = parse_functions_from_code(rs_src, "lib.rs")
    assert [(f.func_name, f.start_line, f.parsed_by_ast) for f in rs_fns] == [("safe_add", 1, True), ("helper", 4, True)], rs_fns
    print("[PASS] tree-sitter-go & tree-sitter-rust AST parsing with exact line numbers")


def test_go_cross_file_taint():
    files = {
        "handler.go": """package app
func GetUser(w http.ResponseWriter, r *http.Request) {
    id := r.FormValue("id")
    fetchUser(id)
}
func GetSafe(w http.ResponseWriter, r *http.Request) {
    id := strconv.Atoi(r.FormValue("id"))
    fetchUser(id)
}
func FetchURL(w http.ResponseWriter, r *http.Request) {
    target := r.URL.Query().Get("url")
    http.Get(target)
}
""",
        "repo.go": """package app
func fetchUser(id string) {
    q := fmt.Sprintf("SELECT * FROM users WHERE id=%s", id)
    db.Query(q)
}
func fetchSafe(id string) {
    stmt.Query("SELECT * FROM users WHERE id=?", id)
    stmt.QueryRow(id)
}
""",
    }
    res = analyze_go_files(files)
    cwes = {h["cwe_id"] for h in res["findings"]}
    assert "CWE-89" in cwes and "CWE-918" in cwes, res
    assert all("fetchSafe" not in h["message"] for h in res["findings"]), res
    print("[PASS] Cross-file Go taint detects SQLi + SSRF and ignores sanitized/prepared paths")


def test_python_and_js_ssrf_taint():
    py_res = analyze_python_files({
        "routes.py": "from svc import call_url\ndef view(request):\n    u = request.args.get('url')\n    return call_url(u)\n",
        "svc.py": "import requests\ndef call_url(u):\n    return requests.get(u)\n",
    })
    assert any(f["cwe_id"] == "CWE-918" for f in py_res["findings"]), py_res

    js_res = analyze_js_files({
        "routes.js": "const { proxy } = require('./svc');\nfunction handler(req, res) {\n  const u = req.query.url;\n  return proxy(u);\n}\n",
        "svc.js": "const axios = require('axios');\nfunction proxy(u) {\n  return axios.get(u);\n}\n",
    })
    assert any(f["cwe_id"] == "CWE-918" for f in js_res["findings"]), js_res
    print("[PASS] Deep cross-file SSRF taint works in both Python and JS/TS")


def test_cors_proto_and_redos_rules():
    cors_py = 'app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_credentials=True)'
    assert any(h["cwe_id"] == "CWE-942" for h in _scan_generic(cors_py, "app.py"))
    assert not any(h["cwe_id"] == "CWE-942" for h in _scan_generic('app.add_middleware(CORSMiddleware, allow_origins=["https://ok.com"], allow_credentials=True)', "app.py"))

    assert any(h["cwe_id"] == "CWE-1321" for h in _scan_generic("const cfg = Object.assign({}, req.body);", "api.js"))
    assert any(h["cwe_id"] == "CWE-1333" for h in _scan_generic('const rx = new RegExp("(a+)+$");', "re.js"))
    assert not any(h["cwe_id"] == "CWE-1333" for h in _scan_generic('const rx = new RegExp("^[a-z0-9]+$");', "re.js"))
    assert "allowlist" in get_fix_template("CWE-918").lower() or "trusted" in get_fix_template("CWE-942").lower()
    print("[PASS] CORS (CWE-942), Prototype Pollution (CWE-1321), ReDoS (CWE-1333) rules verified")


if __name__ == "__main__":
    test_go_and_rust_ast_parsers()
    test_go_cross_file_taint()
    test_python_and_js_ssrf_taint()
    test_cors_proto_and_redos_rules()
    print("\nALL v4.3 AST, TAINT & RULE TESTS PASSED!")
