"""
Cross-File JS/TS Taint & v3.3 Verification Suite
================================================
Tests:
  1. 2-file Express SQLi (routes.js -> db.js)
  2. 3-file Command Injection (api.js -> service.js -> runner.js)
  3. 2-file Safe Parameterized SQL (must NOT flag)
  4. Sanitized XSS with escapeHtml (must NOT flag)
"""

import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(REPO_ROOT))

from codeshield.taint_js import analyze_js_files


def test_2file_sqli():
    files = {
        "routes.js": (
            "const { findUser } = require('./db');\n"
            "app.get('/user', (req, res) => {\n"
            "  const id = req.query.id;\n"
            "  return findUser(id);\n"
            "});\n"
        ),
        "db.js": (
            "function findUser(userId) {\n"
            "  return db.query(`SELECT * FROM users WHERE id = ${userId}`);\n"
            "}\n"
        ),
    }
    res = analyze_js_files(files)
    assert any(f["cwe_id"] == "CWE-89" for f in res["findings"]), f"Expected CWE-89, got {res}"
    print("[PASS] 2-file JS SQLi taint flow")


def test_3file_cmdi():
    files = {
        "api.js": (
            "import { runPing } from './service';\n"
            "app.post('/ping', (req, res) => {\n"
            "  const host = req.body.host;\n"
            "  return runPing(host);\n"
            "});\n"
        ),
        "service.js": (
            "import { execCmd } from './runner';\n"
            "export const runPing = (target) => {\n"
            "  const cmd = 'ping -c 1 ' + target;\n"
            "  return execCmd(cmd);\n"
            "};\n"
        ),
        "runner.js": (
            "const { exec } = require('child_process');\n"
            "function execCmd(command) {\n"
            "  return exec(command);\n"
            "}\n"
        ),
    }
    res = analyze_js_files(files)
    assert any(f["cwe_id"] == "CWE-78" for f in res["findings"]), f"Expected CWE-78, got {res}"
    print("[PASS] 3-file JS/TS command injection taint flow")


def test_safe_parameterized_sql():
    files = {
        "routes.js": (
            "const { findUserSafe } = require('./db');\n"
            "app.get('/user', (req, res) => {\n"
            "  return findUserSafe(req.query.id);\n"
            "});\n"
        ),
        "db.js": (
            "function findUserSafe(userId) {\n"
            "  return db.query('SELECT * FROM users WHERE id = ?', [userId]);\n"
            "}\n"
        ),
    }
    res = analyze_js_files(files)
    assert not res["findings"], f"Unexpected finding on safe SQL: {res}"
    print("[PASS] 2-file safe parameterized JS SQL ignored")


def test_sanitized_xss():
    files = {
        "page.js": (
            "app.get('/hi', (req, res) => {\n"
            "  const name = escapeHtml(req.query.name);\n"
            "  res.send('<h1>' + name + '</h1>');\n"
            "});\n"
        ),
    }
    res = analyze_js_files(files)
    assert not res["findings"], f"Unexpected finding on sanitized XSS: {res}"
    print("[PASS] Sanitized JS XSS ignored")


if __name__ == "__main__":
    test_2file_sqli()
    test_3file_cmdi()
    test_safe_parameterized_sql()
    test_sanitized_xss()
    print("\nALL v3.3 JS/TS TAINT TESTS PASSED!")
