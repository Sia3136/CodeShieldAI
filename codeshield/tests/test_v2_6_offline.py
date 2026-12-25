"""
End-to-End Offline Verification Suite for CodeShield v2.6
=========================================================
Tests every v2.6 requirement strictly offline with zero network calls:
  1. Secret scanning + strict redaction (never prints plaintext secrets)
  2. Binary magic-byte detection (never executes)
  3. Safe ZIP inspection (Zip-Slip traversal + symlink blocking)
  4. Offline dependency check (known malicious + invented package list)
  5. Staged Git blob scanning (reads git index, not working tree!)
  6. Decision policy (BLOCK vs WARN vs PASS)
  7. SQLite history & false-alarm suppression requiring written reason
  8. Report formats: terminal, JSON, SARIF 2.1.0, PDF 1.4
  9. `codeshield init` hook installation
"""

import io
import json
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(REPO_ROOT))

from codeshield.cli import cmd_init
from codeshield.deps import scan_dependencies
from codeshield.gates import detect_binary_signature, inspect_zip_safe
from codeshield.reports import format_json, format_pdf_bytes, format_sarif, format_terminal
from codeshield.scanner import decide_action, run_scan
from codeshield.secrets import scan_secrets_in_text
from codeshield.store import LocalStore, finding_fingerprint


def test_secrets_redacted():
    # Construct fake AWS/GitHub tokens dynamically so scanners don't flag this test file
    fake_gh = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6"
    code = f"TOKEN = '{fake_gh}'\n"
    hits = scan_secrets_in_text(code, "config.py")
    assert len(hits) == 1 and hits[0]["action"] == "BLOCK"
    assert fake_gh not in hits[0]["snippet"], "Plaintext secret leaked!"
    assert "****" in hits[0]["snippet"]
    print("[PASS] Secret scan + strict redaction")


def test_binary_and_archive_gates():
    assert detect_binary_signature(b"MZ\x90\x00") == "PE/Windows Executable"
    assert detect_binary_signature(b"\x7fELF\x02\x01") == "ELF Executable/Library"
    assert detect_binary_signature(b"hello\x00world") == "Binary Data (NUL bytes)"
    assert detect_binary_signature(b"int main() { return 0; }") is None

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("../../evil.sh", "echo pwned")
        zi = zipfile.ZipInfo("link")
        zi.external_attr = (0o120777) << 16
        zf.writestr(zi, "/etc/passwd")
    buf.seek(0)
    arch_hits = inspect_zip_safe(buf, "bad.zip")
    rule_ids = {h["rule_id"] for h in arch_hits}
    assert "CS-ARCH-TRAV" in rule_ids and "CS-ARCH-SYMLINK" in rule_ids
    print("[PASS] Binary magic signatures + Zip-Slip/symlink archive gate")


def test_offline_deps():
    with tempfile.TemporaryDirectory() as td:
        allow = Path(td) / "pkgs.json"
        allow.write_text(json.dumps({"pypi": ["requests", "numpy"]}), encoding="utf-8")
        hits = scan_dependencies("requests==2.31.0\ntotally-fake-ai-pkg==0.1.0\n", "requirements.txt", allowlist_path=allow)
        assert any(h["rule_id"] == "CS-DEP-UNKNOWN" and "totally-fake-ai-pkg" in h["title"] for h in hits)
        mal = scan_dependencies('{"dependencies": {"event-stream": "3.3.6"}}', "package.json")
        assert any(h["rule_id"] == "CS-DEP-MALICIOUS" and h["action"] == "BLOCK" for h in mal)
    print("[PASS] Offline dependency check (malicious + invented package)")


def test_staged_git_blob_not_disk_and_init():
    with tempfile.TemporaryDirectory() as td:
        repo = Path(td)
        subprocess.run(["git", "init", "-q"], cwd=str(repo), check=True)
        subprocess.run(["git", "config", "user.email", "test@local"], cwd=str(repo), check=True)
        subprocess.run(["git", "config", "user.name", "Test"], cwd=str(repo), check=True)

        assert cmd_init(repo, with_push_ml=True) == 0
        assert (repo / ".git" / "hooks" / "pre-commit").exists()
        assert (repo / ".git" / "hooks" / "pre-push").exists()

        # Stage a CRITICAL bug (`strcpy`), then replace working-tree file with clean code!
        src = repo / "app.c"
        src.write_text("void f(char *s) { char b[8]; strcpy(b, s); }\n", encoding="utf-8")
        subprocess.run(["git", "add", "app.c"], cwd=str(repo), check=True)
        src.write_text("int ok(void) { return 0; }\n", encoding="utf-8")

        db = repo / ".codeshield" / "history.sqlite"
        res = run_scan(mode="staged", repo_root=repo, use_model=False, db_path=db)
        assert res["decision"] == "BLOCK", f"Expected BLOCK on staged blob, got {res}"
        assert any(f["cwe_id"] == "CWE-120" for f in res["findings"])

        # Suppress with empty reason must fail
        store = LocalStore(db)
        try:
            store.add_suppression(res["findings"][0]["fingerprint"], "   ")
            raise AssertionError("Empty reason should raise ValueError")
        except ValueError:
            pass

        # Suppress with real reason -> re-scan passes
        store.add_suppression(res["findings"][0]["fingerprint"], "Intentional test fixture")
        store.close()
        res2 = run_scan(mode="staged", repo_root=repo, use_model=False, db_path=db)
        assert res2["decision"] == "PASS" and res2["suppressed_count"] >= 1
    print("[PASS] Staged Git blob scanning + hook install + suppression w/ reason")


def test_reports_and_policy():
    res = {
        "mode": "staged",
        "decision": "BLOCK",
        "files_scanned": 1,
        "findings": [{
            "rule_id": "RULE-CWE-120", "cwe_id": "CWE-120", "title": "Unsafe strcpy()",
            "severity": "CRITICAL", "file": "a.c", "line": 3, "snippet": "strcpy(b, s);",
            "message": "Buffer overflow", "fix": "Use strncpy", "source": "rule-engine",
            "action": "BLOCK", "fingerprint": "abc123def4567890",
        }],
        "suppressed_count": 0,
        "unscanned": [],
        "duration_s": 0.05,
    }
    assert "BLOCK" in format_terminal(res)
    assert json.loads(format_json(res))["decision"] == "BLOCK"
    sarif = json.loads(format_sarif(res))
    assert sarif["version"] == "2.1.0" and len(sarif["runs"][0]["results"]) == 1
    assert format_pdf_bytes(res).startswith(b"%PDF-1.4")
    assert decide_action([{"action": "BLOCK"}, {"action": "WARN"}]) == "BLOCK"
    assert decide_action([{"action": "WARN"}]) == "WARN"
    assert decide_action([]) == "PASS"
    print("[PASS] Report exporters (terminal/JSON/SARIF/PDF) + decision policy")


if __name__ == "__main__":
    test_secrets_redacted()
    test_binary_and_archive_gates()
    test_offline_deps()
    test_staged_git_blob_not_disk_and_init()
    test_reports_and_policy()
    print("\nALL v2.6 OFFLINE TESTS PASSED!")
