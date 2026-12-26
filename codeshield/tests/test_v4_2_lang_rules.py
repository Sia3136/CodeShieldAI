"""
Regression Suite for CodeShield v4.2 (Go, Rust, Java SQLi, Gate & CWE-312 Fixes)
================================================================================
Verifies every gap discovered in the 19-repo Wave 4 benchmark (docs/LIMITATIONS.md):
  1. Go rules: multi-line fmt.Sprintf SQLi vs prepared statement, non-literal template.HTML XSS,
     InsecureSkipVerify, weak crypto, and path traversal.
  2. Rust rules: high-risk unsafe ops, Command::new("sh"), sqlx format! SQLi, TLS bypass, MD5.
  3. Java SQLi rules: inline + tracked String concat / StringBuilder SQLi vs PreparedStatement.
  4. Gate & skip fixes: `-min.js` / `-min.css`, `.adoc` AsciiDoc docs, Maven `src/it/` tests.
  5. Tightened CWE-312 secret noise (regex `token=`, URLSearchParams, placeholders) while
     keeping real hardcoded secrets flagged.
"""

import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(REPO_ROOT))
sys.path.insert(0, str(REPO_ROOT / "backend"))

from codeshield.gates import should_skip_path
from codeshield.scanner import _has_dir_segment, _TEST_DIRS, run_scan
from hybrid_detection import _scan_generic, _scan_go, _scan_java, _scan_rust


def test_go_rules():
    vuln_go = """
    func UnsafeGet(db *sql.DB, uid string) {
        getProfileSql := fmt.Sprintf(`SELECT * FROM users WHERE id=%s`, uid)
        db.Query(getProfileSql)
    }
    func SafeGet(db *sql.DB, uid string) {
        stmt, _ := db.Prepare("SELECT * FROM users WHERE id=?")
        stmt.QueryRow(uid)
    }
    func Render(w http.ResponseWriter, r *http.Request) {
        term := r.FormValue("term")
        x := template.HTML(term)
        y := template.HTML("<p>Static OK</p>")
        http.ServeFile(w, r, r.FormValue("f"))
        _ = tls.Config{InsecureSkipVerify: true}
        _ = md5.New()
    }
    """
    hits = _scan_go(vuln_go)
    cwes = [h["cwe_id"] for h in hits]
    assert cwes.count("CWE-89") == 1, f"Expected 1 Go SQLi hit, got: {hits}"
    assert cwes.count("CWE-79") == 1, f"Expected 1 Go XSS hit (non-literal only), got: {hits}"
    assert "CWE-295" in cwes and "CWE-327" in cwes and "CWE-22" in cwes, hits
    print("[PASS] Go rules catch real SQLi/XSS/TLS/crypto/traversal without flagging safe Prepare or literals")


def test_rust_rules():
    vuln_rs = """
    fn bad(input: &str) {
        unsafe {
            let v: i64 = std::mem::transmute(1.0f64);
        }
        std::process::Command::new("sh").arg("-c").arg(input);
        let q = sqlx::query(&format!("SELECT * FROM users WHERE name = '{}'", input));
        let client = reqwest::Client::builder().danger_accept_invalid_certs(true).build();
        let h = Md5::new();
    }
    fn clean(a: i32, b: i32) -> i32 {
        a + b
    }
    """
    hits = _scan_rust(vuln_rs)
    cwes = {h["cwe_id"] for h in hits}
    assert {"CWE-787", "CWE-78", "CWE-89", "CWE-295", "CWE-327"}.issubset(cwes), hits
    print("[PASS] Rust rules catch risky unsafe, shell Command, sqlx format!, TLS bypass, and MD5")


def test_java_sqli_rules():
    vuln_java = """
    public ResultSet bad(Connection conn, String user) throws Exception {
        String query = "SELECT * FROM users WHERE name = '" + user + "'";
        Statement stmt = conn.createStatement();
        return stmt.executeQuery(query);
    }
    public ResultSet safe(Connection conn, String user) throws Exception {
        PreparedStatement ps = conn.prepareStatement("SELECT * FROM users WHERE name = ?");
        ps.setString(1, user);
        return ps.executeQuery();
    }
    """
    hits = _scan_java(vuln_java)
    sqli = [h for h in hits if h["cwe_id"] == "CWE-89"]
    assert len(sqli) == 1, f"Expected 1 Java SQLi hit (bad only), got: {sqli}"
    print("[PASS] Java SQLi rule catches tracked concat SQLi without flagging PreparedStatement")


def test_gates_and_cwe312_noise():
    assert should_skip_path("public/js/jquery-3.2.1-min.js") is True
    assert should_skip_path("assets/style-min.css") is True
    assert should_skip_path("src/app.js") is False
    assert _has_dir_segment("src/it/java/org/owasp/webgoat/Test.java", _TEST_DIRS) is True
    assert _has_dir_segment("src/main/java/org/owasp/webgoat/App.java", _TEST_DIRS) is False

    # .adoc docs skipped from code rules
    with tempfile.TemporaryDirectory() as td:
        res = run_scan(
            mode="all",
            repo_root=Path(td),
            db_path=Path(td) / "h.sqlite",
            targets_override=[("docs/guide.adoc", b'password = "supersecretvalue"\n')],
        )
        assert not any(f["source"] == "rule-engine" for f in res["findings"]), res

    # Tightened CWE-312 noise vs real secret
    assert not any(h["cwe_id"] == "CWE-312" for h in _scan_generic("x.replace(/token=.*/, 'token=' + tok);", "a.js"))
    assert not any(h["cwe_id"] == "CWE-312" for h in _scan_generic("body: new URLSearchParams({ username: 'u', password: 'abc' })", "a.js"))
    assert any(h["cwe_id"] == "CWE-312" for h in _scan_generic('const api_key = "sk_live_9876543210abcdef";', "a.js"))
    assert not any(h["cwe_id"] == "CWE-312" for h in _scan_generic('debug.append("Token: ").append("\\n");', "A.java"))
    assert not any(h["cwe_id"] == "CWE-312" for h in _scan_generic('token : "comment.doc",', "mode.js"))
    assert should_skip_path("src/main/resources/webgoat/static/js/libs/ace.js") is True
    assert not any(h["cwe_id"] == "CWE-79" for h in _scan_go('data["m"] = template.HTML("<div class=\\"alert\\">ok</div>")'))
    print("[PASS] -min.js, .adoc, Maven src/it/, static libs, template.HTML escapes & tightened CWE-312 passed")


def test_git_history_secret_scan():
    import subprocess
    from codeshield.scanner import scan_git_history_secrets
    with tempfile.TemporaryDirectory() as td:
        repo = Path(td)
        subprocess.run(["git", "init", "-q"], cwd=str(repo), check=True)
        subprocess.run(["git", "config", "user.email", "t@example.com"], cwd=str(repo), check=True)
        subprocess.run(["git", "config", "user.name", "Tester"], cwd=str(repo), check=True)
        fake_key = "AKIA" + "IOSFODNN7EXAMPLE"
        (repo / "cfg.py").write_text(f'AWS_KEY = "{fake_key}"\n', encoding="utf-8")
        subprocess.run(["git", "add", "cfg.py"], cwd=str(repo), check=True)
        subprocess.run(["git", "commit", "-q", "-m", "leak"], cwd=str(repo), check=True)
        # Delete the secret in a later commit — --history MUST still catch it!
        (repo / "cfg.py").write_text("# removed\n", encoding="utf-8")
        subprocess.run(["git", "add", "cfg.py"], cwd=str(repo), check=True)
        subprocess.run(["git", "commit", "-q", "-m", "remove leak"], cwd=str(repo), check=True)
        res = scan_git_history_secrets(repo, max_commits=10)
        assert res["decision"] == "BLOCK" and len(res["findings"]) >= 1, res
        assert fake_key not in str(res["findings"]), "Secret must be redacted!"
    print("[PASS] `codeshield scan --history` catches deleted secret leaks from earlier commits (redacted)")


if __name__ == "__main__":
    test_go_rules()
    test_rust_rules()
    test_java_sqli_rules()
    test_gates_and_cwe312_noise()
    test_git_history_secret_scan()
    print("\nALL v4.2 LANGUAGE RULE TESTS PASSED!")
