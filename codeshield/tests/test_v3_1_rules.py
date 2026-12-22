"""
Regression Tests for CodeShield v3.1 Rules, Gates & Fix Templates
=================================================================
Covers every real-repo fix verified across PyGoat, NodeGoat, DVCP,
vulnserver, and vulnerable-c-and-cpp.
"""

import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(REPO_ROOT))
sys.path.insert(0, str(REPO_ROOT / "backend"))

from codeshield.fixes import get_fix_template
from codeshield.gates import should_skip_path
from codeshield.scanner import _run_rule_engine
from hybrid_detection import _scan_cpp


def test_gates_skip_build_and_vendor_artifacts():
    assert should_skip_path("libAFL/proj/target/release/deps/syn-123.d") is True
    assert should_skip_path("foo/target/debug/app.c") is True
    assert should_skip_path("src/build/output.d") is True
    assert should_skip_path("app/assets/vendor/chart/morris-0.4.3.min.js") is True
    assert should_skip_path("src/imgRead.c") is False
    print("[PASS] Gate skips target/, .d depfiles, vendor/, and minified assets")


def test_cpp_false_positives_cleared():
    # 1. const char[] literal format string (vulnserver.c)
    vulnserver_fmt = '''
    int main(int argc, char *argv[]) {
        const char Usage[94] = "Usage: %s [port]\\n";
        printf(Usage, argv[0]);
        fprintf(stderr, "err: %s\\n", argv[0]);
        return 0;
    }
    '''
    hits = _scan_cpp(vulnserver_fmt)
    assert not any(h["cwe_id"] == "CWE-134" for h in hits), f"Unexpected CWE-134: {hits}"

    # 2. Safe pointer initialization `= NULL` (vulnserver.c)
    ptr_init = "void f() { struct addrinfo *result = NULL, hints; }\n"
    hits = _scan_cpp(ptr_init)
    assert not any(h["cwe_id"] == "CWE-476" for h in hits), f"Unexpected CWE-476: {hits}"

    # 3. Constant-only malloc(10 * sizeof(int)) (vulnerable-c-and-cpp program1.c)
    const_malloc = "void alloc() { int *ptr = (int *)malloc(10 * sizeof(int)); }\n"
    hits = _scan_cpp(const_malloc)
    assert not any(h["cwe_id"] == "CWE-190" for h in hits), f"Unexpected CWE-190: {hits}"

    # 4. Properly nulled free() and guarded division
    safe_c = '''
    void safe_fn(struct Image *img) {
        if (img->height == 0) return;
        int sz = img->width / img->height;
        char *b = (char *)malloc(16);
        free(b);
        b = NULL;
        free(b);
    }
    '''
    hits = _scan_cpp(safe_c)
    cwes = {h["cwe_id"] for h in hits}
    assert "CWE-369" not in cwes, f"Unexpected CWE-369: {hits}"
    assert "CWE-415" not in cwes, f"Unexpected CWE-415: {hits}"
    print("[PASS] C/C++ false positives cleared (const fmt, NULL init, const malloc, guarded div, free+NULL)")


def test_cpp_real_bugs_detected():
    dvcp_like = '''
    void stack_operation() {
        char buff[0x1000];
        while (1) {
            stack_operation();
        }
    }

    int ProcessImage(struct Image img) {
        int size1 = img.width + img.height;
        char *buff1 = (char *)malloc(size1);
        memcpy(buff1, img.data, sizeof(img.data));
        free(buff1);
        if (size1 % 2 == 0) {
            free(buff1);
        } else {
            buff1[0] = 'a';
        }
        int size3 = img.width / img.height;
        char *buff5;
        do {
            buff5 = (char *)malloc(size3);
        } while (buff5);
        return 0;
    }
    '''
    hits = _run_rule_engine(dvcp_like, "dvcp.c")
    cwes = {h["cwe_id"] for h in hits}
    for expected in ("CWE-674", "CWE-190", "CWE-787", "CWE-415", "CWE-416", "CWE-369", "CWE-400"):
        assert expected in cwes, f"Missing {expected} in {cwes}"
    print(f"[PASS] C/C++ real bugs detected: {sorted(cwes)}")


def test_cpp_fix_templates_present():
    for cwe in ("CWE-120", "CWE-134", "CWE-190", "CWE-369", "CWE-400", "CWE-401", "CWE-415", "CWE-416", "CWE-476", "CWE-674", "CWE-787"):
        tip = get_fix_template(cwe, fallback="")
        assert tip, f"Missing fix template for {cwe}"
    assert "memcpy" in get_fix_template("CWE-120").lower()
    print("[PASS] All C/C++ remediation fix templates present")


def test_docs_and_minified_rules_skipped():
    assert _run_rule_engine("eval(req.body.x)", "docs/tutorial.md") == []
    assert _run_rule_engine("<code>eval(x)</code>", "views/a1.html") == []
    assert _run_rule_engine("eval(req.body.x)", "app/routes/calc.js") != []
    print("[PASS] Code rules skip docs/HTML while running on JS")


if __name__ == "__main__":
    test_gates_skip_build_and_vendor_artifacts()
    test_cpp_false_positives_cleared()
    test_cpp_real_bugs_detected()
    test_cpp_fix_templates_present()
    test_docs_and_minified_rules_skipped()
    print("\nALL v3.1 REGRESSION TESTS PASSED!")
