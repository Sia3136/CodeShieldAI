"""
Regression Suite for CodeShield v4.1 Fixes & Smart Automation
=============================================================
Verifies every bug fix and real-repo FP reduction from docs/v4-plan.md:
  1. Nested offline OSV schema compatibility (deps.py <-> update_offline_osv.py)
  2. TAR/TGZ archive traversal & symlink blocking (inspect_tar_safe)
  3. Inline suppression comments (`# codeshield: ignore` / `// codeshield: ignore`)
  4. Express FPs: string-literal eval, static .ejs includes, --skip-tests / --skip-examples
  5. vulnerable-node FP: DOMParser(..., "text/html") ignored while XML parser stays flagged
  6. DVWA FP: PHP static DDL with $GLOBALS["___mysqli_ston"] ignored, dynamic SQL caught
  7. cJSON nuance: literal strcpy downgraded to MEDIUM/WARN; variable strcpy stays CRITICAL/BLOCK
  8. flask nuance: os.environ.get -> open() downgraded to LOW
  9. Non-blocking `codeshield init` (pre-commit only by default; pre-push ML opt-in)
"""

import io
import json
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(REPO_ROOT))
sys.path.insert(0, str(REPO_ROOT / "backend"))

from codeshield.cli import cmd_init
from codeshield.deps import (
    parse_build_gradle,
    parse_cargo_toml,
    parse_composer_json,
    parse_gemfile,
    parse_go_mod,
    parse_pom_xml,
    parse_pyproject_toml,
    scan_dependencies,
    version_matches_advisory,
)
from codeshield.gates import inspect_tar_safe
from codeshield.scanner import run_scan
from codeshield.taint_python import analyze_python_files
from hybrid_detection import _scan_cpp, _scan_generic, _scan_php


def test_nested_osv_schema():
    with tempfile.TemporaryDirectory() as td:
        db = Path(td) / "offline_osv.json"
        db.write_text(
            json.dumps({"ecosystems": {"pypi": {"flask": [{"id": "GHSA-test-1", "summary": "Test advisory"}]}}}),
            encoding="utf-8",
        )
        hits = scan_dependencies("flask==1.0.0\n", "requirements.txt", osv_db_path=db, allowlist_path=None)
        assert any(h["rule_id"] == "GHSA-test-1" and h["source"] == "offline-osv" for h in hits), hits
    print("[PASS] Nested offline OSV schema matches update_offline_osv.py")


def test_tar_archive_gate():
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        data = b"echo pwned\n"
        ti = tarfile.TarInfo("../../evil.sh")
        ti.size = len(data)
        tf.addfile(ti, io.BytesIO(data))
        sym = tarfile.TarInfo("escape_link")
        sym.type = tarfile.SYMTYPE
        sym.linkname = "/etc/passwd"
        tf.addfile(sym)
    buf.seek(0)
    hits = inspect_tar_safe(buf, "bad.tar.gz")
    rids = {h["rule_id"] for h in hits}
    assert "CS-ARCH-TRAV" in rids and "CS-ARCH-SYMLINK" in rids, hits
    print("[PASS] TAR/GZ gate blocks path traversal & symlinks")


def test_inline_ignore_and_skip_flags():
    with tempfile.TemporaryDirectory() as td:
        db = Path(td) / "h.sqlite"
        res = run_scan(
            mode="all",
            repo_root=Path(td),
            db_path=db,
            skip_tests=True,
            skip_examples=True,
            targets_override=[
                ("app.js", b"const x = eval(req.body.expr); // codeshield: ignore\n"),
                ("test/foo.js", b"const y = eval(req.body.expr);\n"),
                ("examples/demo.js", b"const z = eval(req.body.expr);\n"),
            ],
        )
        assert len(res["findings"]) == 0, res
        assert res["suppressed_count"] >= 1, res
    print("[PASS] Inline `codeshield: ignore` + --skip-tests/--skip-examples")


def test_real_repo_fp_fixes():
    # Express string-literal eval & .ejs static include
    assert not any(h["cwe_id"] == "CWE-94" for h in _scan_generic("var xss = 'javascript:eval(req.body.x)';", "test.js"))
    assert not any(h["cwe_id"] == "CWE-22" for h in _scan_generic("<%- include('../header') -%>", "index.ejs"))
    assert any(h["cwe_id"] == "CWE-94" for h in _scan_generic("const x = eval(req.body.x);", "route.js"))

    # vulnerable-node DOMParser text/html vs real XML parser
    assert not any(h["cwe_id"] == "CWE-611" for h in _scan_generic('new DOMParser().parseFromString(html, "text/html");', "app.js"))
    assert any(h["cwe_id"] == "CWE-611" for h in _scan_generic("lxml.etree.fromstring(data)", "app.py"))

    # DVWA PHP static DDL with $GLOBALS["___mysqli_ston"] vs dynamic SQLi
    static_php = 'mysqli_query($GLOBALS["___mysqli_ston"], $create_db);'
    dyn_php = 'mysqli_query($GLOBALS["___mysqli_ston"], "SELECT * FROM u WHERE id=" . $_GET["id"]);'
    assert not _scan_php(static_php), _scan_php(static_php)
    assert any(h["cwe_id"] == "CWE-89" for h in _scan_php(dyn_php))

    # cJSON literal-source strcpy -> MEDIUM vs variable-source strcpy -> CRITICAL
    lit_hits = _scan_cpp('strcpy((char*)output, "null");')
    var_hits = _scan_cpp("strcpy(Buffer2S, Input);")
    assert lit_hits and lit_hits[0]["severity"] == "MEDIUM", lit_hits
    assert var_hits and var_hits[0]["severity"] == "CRITICAL", var_hits

    # flask os.environ.get -> open() downgraded to LOW
    t = analyze_python_files({"cli.py": "import os\ndef f():\n    p = os.environ.get('CFG')\n    return open(p)\n"})
    assert t["findings"] and t["findings"][0]["severity"] == "LOW", t
    print("[PASS] Express, vulnerable-node, DVWA, cJSON & flask FP fixes verified")


def test_non_blocking_init():
    with tempfile.TemporaryDirectory() as td:
        repo = Path(td)
        subprocess.run(["git", "init", "-q"], cwd=str(repo), check=True)
        assert cmd_init(repo, with_push_ml=False) == 0
        assert (repo / ".git" / "hooks" / "pre-commit").exists()
        assert not (repo / ".git" / "hooks" / "pre-push").exists()
        assert cmd_init(repo, with_push_ml=True) == 0
        assert (repo / ".git" / "hooks" / "pre-push").exists()
    print("[PASS] Non-blocking `codeshield init` (pre-commit default, pre-push ML opt-in)")


def test_deps_manifests_and_version_ranges():
    adv = {"id": "OSV-TEST-1", "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "1.0.0"}, {"fixed": "2.3.1"}]}]}
    assert version_matches_advisory("1.5.0", adv) is True
    assert version_matches_advisory("2.3.1", adv) is False
    assert version_matches_advisory("0.9.0", adv) is False
    assert parse_pom_xml('<project><dependencies><dependency><groupId>org.apache.logging.log4j</groupId><artifactId>log4j-core</artifactId><version>2.14.1</version></dependency></dependencies></project>')[0]["name"] == "org.apache.logging.log4j:log4j-core"
    assert parse_build_gradle("implementation 'org.springframework:spring-core:5.3.0'")[0]["name"] == "org.springframework:spring-core"
    assert parse_go_mod("module example.com/app\nrequire (\n\tgithub.com/gin-gonic/gin v1.9.0\n)")[0]["name"] == "github.com/gin-gonic/gin"
    assert parse_cargo_toml('[dependencies]\ntokio = { version = "1.20" }')[0]["name"] == "tokio"
    assert parse_pyproject_toml('[project]\ndependencies = [\n  "requests>=2.28.0",\n]')[0]["name"] == "requests"
    assert parse_gemfile('gem "rails", "6.1.0"')[0]["name"] == "rails"
    assert parse_composer_json('{"require": {"php": "^8.1", "symfony/http-foundation": "5.4.0"}}')[0]["name"] == "symfony/http-foundation"
    print("[PASS] Multi-ecosystem manifests & OSV version-range matching")


def test_java_ast_parser():
    sys.path.insert(0, str(REPO_ROOT / "ml"))
    from parser_treesitter import parse_functions_from_code
    try:
        import tree_sitter_java  # noqa: F401
    except ImportError:
        print("[SKIP] tree-sitter-java not installed in this environment")
        return
    src = "public class A {\n  public A() {}\n  public void run(String x) { System.out.println(x); }\n}\n"
    fns = parse_functions_from_code(src, "A.java", language="java")
    assert [(f.func_name, f.start_line, f.parsed_by_ast) for f in fns] == [("A", 2, True), ("run", 3, True)], fns
    print("[PASS] Java AST constructor & method parsing with exact lines")


def test_bundled_wheel_sync():
    pairs = [
        (REPO_ROOT / "backend" / "hybrid_detection.py", REPO_ROOT / "codeshield" / "_bundled" / "hybrid_detection.py"),
        (REPO_ROOT / "ml" / "scan_cache.py", REPO_ROOT / "codeshield" / "_bundled" / "scan_cache.py"),
        (REPO_ROOT / "ml" / "windowing.py", REPO_ROOT / "codeshield" / "_bundled" / "windowing.py"),
        (REPO_ROOT / "ml" / "parser_treesitter.py", REPO_ROOT / "codeshield" / "_bundled" / "parser_treesitter.py"),
        (REPO_ROOT / "config" / "thresholds.json", REPO_ROOT / "codeshield" / "_bundled" / "thresholds.json"),
    ]
    for src, dst in pairs:
        assert dst.exists() and src.read_bytes() == dst.read_bytes(), f"Drift detected: {src} vs {dst}"
    print("[PASS] Standalone wheel _bundled/ files match source copies")


if __name__ == "__main__":
    test_nested_osv_schema()
    test_tar_archive_gate()
    test_inline_ignore_and_skip_flags()
    test_real_repo_fp_fixes()
    test_non_blocking_init()
    test_deps_manifests_and_version_ranges()
    test_java_ast_parser()
    test_bundled_wheel_sync()
    print("\nALL v4.1 REGRESSION TESTS PASSED!")
