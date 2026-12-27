"""
Regression Suite for CodeShield v4.5 (Lockfiles, Deep IaC, --file Taint & --triage Scaffold)
===========================================================================================
Verifies:
  1. Transitive lockfile parsing: package-lock.json (v2/v3 + v1), poetry.lock, Cargo.lock, go.sum
  2. Deep IaC rules: exposed DB port on 0.0.0.0, wildcard IAM Action/Resource, Dockerfile chmod 777
  3. Single-file `--file` mode now executes intra-file Python/JS/Go taint
  4. FP-triage reranker prompt builder & safety invariant (never downgrades confirmed secrets)
"""

import json
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(REPO_ROOT))
sys.path.insert(0, str(REPO_ROOT / "backend"))

from codeshield.deps import (
    parse_cargo_lock,
    parse_go_sum,
    parse_package_lock_json,
    parse_poetry_lock,
    scan_dependencies,
)
from codeshield.scanner import run_scan
from codeshield.triage import FpTriageReranker, build_triage_prompt
from hybrid_detection import _scan_iac


def test_lockfile_parsers():
    pkg_lock_v2 = json.dumps({
        "lockfileVersion": 3,
        "packages": {
            "": {"name": "app", "version": "1.0.0"},
            "node_modules/lodash": {"version": "4.17.20"},
            "node_modules/foo/node_modules/event-stream": {"version": "3.3.6"},
        },
    })
    p2 = parse_package_lock_json(pkg_lock_v2)
    assert {(d["name"], d["version"]) for d in p2} == {("lodash", "4.17.20"), ("event-stream", "3.3.6")}, p2

    pkg_lock_v1 = json.dumps({
        "lockfileVersion": 1,
        "dependencies": {"a": {"version": "1.0.0", "dependencies": {"event-stream": {"version": "3.3.6"}}}},
    })
    assert any(d["name"] == "event-stream" for d in parse_package_lock_json(pkg_lock_v1))

    poetry = '[[package]]\nname = "requests"\nversion = "2.25.0"\n\n[[package]]\nname = "flask"\nversion = "2.0.0"\n'
    assert [(d["name"], d["version"]) for d in parse_poetry_lock(poetry)] == [("requests", "2.25.0"), ("flask", "2.0.0")]

    cargo = '[[package]]\nname = "openssl"\nversion = "0.10.45"\n'
    assert [(d["name"], d["version"]) for d in parse_cargo_lock(cargo)] == [("openssl", "0.10.45")]

    gosum = "golang.org/x/net v0.10.0 h1:abc\ngolang.org/x/net v0.10.0/go.mod h1:def\n"
    assert [(d["name"], d["version"]) for d in parse_go_sum(gosum)] == [("golang.org/x/net", "v0.10.0")]

    # Malicious transitive dep caught in package-lock.json
    hits = scan_dependencies(pkg_lock_v2, "package-lock.json", osv_db_path=None, allowlist_path=None)
    assert any(h["rule_id"] == "CS-DEP-MALICIOUS" and "event-stream" in h["title"] for h in hits), hits
    print("[PASS] Transitive lockfile parsers (package-lock, poetry.lock, Cargo.lock, go.sum) verified")


def test_deep_iac_rules():
    compose = '    ports:\n      - "0.0.0.0:5432:5432"\n'
    assert any(h["cwe_id"] == "CWE-284" for h in _scan_iac(compose, "docker-compose.yml"))

    tf = 'actions = ["*"]\nresources = ["*"]\n'
    tf_hits = _scan_iac(tf, "iam.tf")
    assert sum(1 for h in tf_hits if h["cwe_id"] == "CWE-250") == 2, tf_hits

    df = "FROM alpine:3.19\nRUN chmod -R 777 /app\n"
    assert any(h["cwe_id"] == "CWE-732" for h in _scan_iac(df, "dockerfile"))
    print("[PASS] Deep IaC rules (exposed DB port, wildcard IAM, chmod 777) verified")


def test_single_file_intra_file_taint():
    with tempfile.TemporaryDirectory() as td:
        js_code = (
            "function handler(req, res) {\n"
            "  const cmd = req.query.cmd;\n"
            "  child_process.exec(cmd);\n"
            "}\n"
        ).encode("utf-8")
        res = run_scan(
            mode="file",
            repo_root=Path(td),
            db_path=Path(td) / "h.sqlite",
            targets_override=[("handler.js", js_code)],
        )
        assert any(f["source"] == "js-taint" and f["cwe_id"] == "CWE-78" for f in res["findings"]), res
    print("[PASS] Single-file `--file` mode executes intra-file taint")


def test_triage_prompt_and_safety_invariant():
    p = build_triage_prompt("c_cpp", "CWE-120", "strcpy", "strcpy(b, s);", "int f() {\n  strcpy(b, s);\n}\n", 2)
    assert "LANG: c_cpp" in p and ">>    2 |   strcpy(b, s);" in p and "TRUE vulnerability (1)" in p

    rr = FpTriageReranker(model_dir=Path("nonexistent_dir"), threshold=0.5)
    assert rr.ensure_loaded() is False and rr.load_error

    # Stub session to verify safety invariant: secrets NEVER downgraded, low-prob rule hits downgraded BLOCK -> WARN
    rr._sess = True
    rr.ensure_loaded = lambda: True
    rr.score_prompt = lambda prompt, max_len=768: 0.05
    sample = [
        {"source": "secret-scan", "cwe_id": "CWE-798", "file": "a.py", "line": 1, "action": "BLOCK", "title": "AWS Key", "snippet": "AKIA***"},
        {"source": "rule-engine", "cwe_id": "CWE-120", "file": "a.c", "line": 1, "action": "BLOCK", "title": "strcpy", "snippet": "strcpy(b, s)"},
        {"source": "rule-engine", "cwe_id": "CWE-94", "file": "a.js", "line": 1, "action": "BLOCK", "title": "eval", "snippet": "eval(x)"},
    ]
    out = rr.rerank_findings(sample, {"a.py": "x=1", "a.c": "strcpy(b, s);", "a.js": "eval(x);"})
    assert out[0]["action"] == "BLOCK" and "triage_prob" not in out[0]
    assert out[1]["action"] == "WARN" and out[1]["triage_verdict"] == "likely_fp"
    # Out-of-domain JS skipped by default
    assert out[2]["action"] == "BLOCK" and "triage_prob" not in out[2]
    # Opt-in all_langs=True scores JS
    out_all = rr.rerank_findings([dict(sample[2])], {"a.js": "eval(x);"}, all_langs=True)
    assert out_all[0]["action"] == "WARN" and out_all[0]["triage_verdict"] == "likely_fp"
    print("[PASS] FP-triage prompt format, in-domain gating & safety invariant verified")


def test_offline_osv_dedup():
    with tempfile.TemporaryDirectory() as td:
        osv_db = {
            "ecosystems": {
                "go": {
                    "github.com/gin-gonic/gin": [
                        {"id": "GHSA-2c4m-59x9-fr2g", "severity": "HIGH", "summary": "test", "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "1.9.1"}]}]}
                    ]
                }
            }
        }
        osv_path = Path(td) / "offline_osv.json"
        osv_path.write_text(json.dumps(osv_db), encoding="utf-8")
        go_mod = "module ex\nrequire github.com/gin-gonic/gin v1.6.3\n".encode("utf-8")
        go_sum = "github.com/gin-gonic/gin v1.6.3 h1:abc\n".encode("utf-8")
        import codeshield.scanner as sc
        orig = sc.scan_dependencies
        sc.scan_dependencies = lambda code, path: orig(code, path, osv_db_path=osv_path, allowlist_path=None)
        try:
            res = run_scan(
                mode="all",
                repo_root=Path(td),
                db_path=Path(td) / "h.sqlite",
                targets_override=[("go.mod", go_mod), ("go.sum", go_sum)],
            )
        finally:
            sc.scan_dependencies = orig
        osv_hits = [f for f in res["findings"] if f["source"] == "offline-osv"]
        assert len(osv_hits) == 1, osv_hits
    print("[PASS] Manifest + lockfile duplicate offline-osv hits deduplicated")


if __name__ == "__main__":
    test_lockfile_parsers()
    test_deep_iac_rules()
    test_single_file_intra_file_taint()
    test_triage_prompt_and_safety_invariant()
    test_offline_osv_dedup()
    print("\nALL v4.5 LOCKFILE, IAC, FILE-TAINT & TRIAGE TESTS PASSED!")
