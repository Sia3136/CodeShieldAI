"""
Regression Suite for CodeShield v4.4 (Java Spring ORM SQLi, IDOR/Authz & FP-Triage)
===================================================================================
Verifies:
  1. Java Spring @Query & JdbcTemplate string-concat SQLi (parameterized queries ignored)
  2. Mutating route missing-auth hints (`CWE-862`, LOW) for Spring, FastAPI/Flask, and Express
  3. Protected routes with auth decorators/middleware stay clean (no false hints)
  4. CWE-862 / CWE-639 remediation templates exist
"""

import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(REPO_ROOT))
sys.path.insert(0, str(REPO_ROOT / "backend"))

from codeshield.fixes import get_fix_template
from hybrid_detection import _scan_generic, _scan_java


def test_java_spring_orm_sqli():
    bad = """
    @Query("SELECT u FROM User u WHERE u.name = '" + name + "'")
    List<User> findBad(String name);
    jdbcTemplate.query("SELECT * FROM users WHERE id = " + id, mapper);
    """
    good = """
    @Query("SELECT u FROM User u WHERE u.name = :name")
    List<User> findGood(@Param("name") String name);
    jdbcTemplate.query("SELECT * FROM users WHERE id = ?", mapper, id);
    """
    bad_hits = [h for h in _scan_java(bad) if h["cwe_id"] == "CWE-89"]
    good_hits = [h for h in _scan_java(good) if h["cwe_id"] == "CWE-89"]
    assert len(bad_hits) == 2, bad_hits
    assert len(good_hits) == 0, good_hits
    print("[PASS] Java Spring @Query & JdbcTemplate SQLi rules verified")


def test_idor_missing_auth_hints():
    # Java Spring
    unprot_java = '@DeleteMapping("/users/{id}")\npublic void del(@PathVariable Long id) {}'
    prot_java = '@PreAuthorize("hasRole(\'ADMIN\')")\n@DeleteMapping("/users/{id}")\npublic void del(@PathVariable Long id) {}'
    assert any(h["cwe_id"] == "CWE-862" and h["severity"] == "LOW" for h in _scan_java(unprot_java))
    assert not any(h["cwe_id"] == "CWE-862" for h in _scan_java(prot_java))

    # Python FastAPI
    unprot_py = '@router.delete("/items/{item_id}")\ndef delete_item(item_id: int):\n    pass'
    prot_py = '@router.delete("/items/{item_id}")\ndef delete_item(item_id: int, user=Depends(get_current_user)):\n    pass'
    assert any(h["cwe_id"] == "CWE-862" and h["severity"] == "LOW" for h in _scan_generic(unprot_py, "routes.py"))
    assert not any(h["cwe_id"] == "CWE-862" for h in _scan_generic(prot_py, "routes.py"))

    # Express JS
    unprot_js = 'router.delete("/users/:id", deleteUser);'
    prot_js = 'router.delete("/users/:id", requireAuth, deleteUser);'
    assert any(h["cwe_id"] == "CWE-862" and h["severity"] == "LOW" for h in _scan_generic(unprot_js, "api.js"))
    assert not any(h["cwe_id"] == "CWE-862" for h in _scan_generic(prot_js, "api.js"))

    assert "ownership" in get_fix_template("CWE-639").lower() or "idor" in get_fix_template("CWE-639").lower()
    assert "authentication" in get_fix_template("CWE-862").lower()
    print("[PASS] IDOR / missing-auth route hints verified across Java, Python, and Express")


if __name__ == "__main__":
    test_java_spring_orm_sqli()
    test_idor_missing_auth_hints()
    print("\nALL v4.4 ORM & IDOR TESTS PASSED!")
