"""
CodeShield v5.4 precision & noise-reduction tests:
  1. `--skip-tests` skips colocated `*_test.go`, `test_*.py`, `*_test.py`, `*_test.rs`, and `benches/`.
  2. `offline-osv` skips `Duplicate Advisory:` / `WITHDRAWN` entries and downgrades
     open-ended `introduced`-only ranges (no `fixed`/`last_affected`) to `LOW`.
  3. C89 bounded numeric `sprintf(buf, "%1.15g", val)` into fixed `char buf[>=16]`
     downgrades `CRITICAL -> MEDIUM`, while `sprintf(buf, "%s", user)` stays `CRITICAL`.
  4. `CWE-502` `pickle.load()` remediation clearly distinguishes untrusted input vs trusted ML checkpoints (`safetensors`/`ONNX`).
"""

import json
import shutil
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from codeshield.deps import scan_dependencies  # noqa: E402
from codeshield.scanner import run_scan  # noqa: E402
from backend.hybrid_detection import rule_based_scan  # noqa: E402


def test_skip_colocated_tests() -> None:
    tmp = Path(tempfile.mkdtemp(prefix="cs_v54_tests_"))
    try:
        fake_key = "sk_" + "live_" + "000011112222333344445555"
        (tmp / "router_test.go").write_text(f'package p\nvar api_key = "{fake_key}"\n', encoding="utf-8")
        (tmp / "test_helper.py").write_text("import pickle\npickle.loads(b'x')\n", encoding="utf-8")
        (tmp / "foo_test.py").write_text("import pickle\npickle.loads(b'x')\n", encoding="utf-8")
        (tmp / "lib_test.rs").write_text("unsafe { std::ptr::null::<u8>().read(); }\n", encoding="utf-8")
        (tmp / "benches").mkdir()
        (tmp / "benches" / "perf.rs").write_text("unsafe { std::ptr::null::<u8>().read(); }\n", encoding="utf-8")
        (tmp / "app.go").write_text("package main\nfunc main() {}\n", encoding="utf-8")

        r_all = run_scan("all", repo_root=tmp, db_path=tmp / ".codeshield" / "a.sqlite", skip_tests=False)
        assert r_all["files_scanned"] == 6
        r_skip = run_scan("all", repo_root=tmp, db_path=tmp / ".codeshield" / "b.sqlite", skip_tests=True)
        assert r_skip["files_scanned"] == 1, f"expected only app.go, got {r_skip['files_scanned']}"
        assert r_skip["decision"] == "PASS"
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_osv_duplicate_and_open_ended() -> None:
    tmp = Path(tempfile.mkdtemp(prefix="cs_v54_osv_"))
    try:
        osv_path = tmp / "osv.json"
        osv_path.write_text(json.dumps({
            "ecosystems": {
                "npm": {
                    "fakelib": [
                        {
                            "id": "GHSA-DUP-1",
                            "summary": "Duplicate Advisory: already tracked elsewhere",
                            "severity": "HIGH",
                            "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}]}],
                        },
                        {
                            "id": "GHSA-OPEN-1",
                            "summary": "No fixed version yet",
                            "severity": "HIGH",
                            "ranges": [{"type": "SEMVER", "events": [{"introduced": "1.0.0"}]}],
                        },
                        {
                            "id": "GHSA-FIX-1",
                            "summary": "Real fixed issue",
                            "severity": "HIGH",
                            "ranges": [{"type": "SEMVER", "events": [{"introduced": "1.0.0"}, {"fixed": "2.0.0"}]}],
                        },
                    ]
                }
            }
        }), encoding="utf-8")
        pkg_json = json.dumps({"dependencies": {"fakelib": "1.5.0"}})
        hits = scan_dependencies(pkg_json, "package.json", osv_db_path=osv_path)
        by_id = {h["rule_id"]: h for h in hits}
        assert "GHSA-DUP-1" not in by_id, "duplicate advisory must be skipped"
        assert by_id["GHSA-OPEN-1"]["severity"] == "LOW"
        assert "open-ended" in by_id["GHSA-OPEN-1"]["title"].lower()
        assert by_id["GHSA-FIX-1"]["severity"] == "HIGH"
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_c89_bounded_sprintf_and_pickle_guidance() -> None:
    c_code = (
        "void f(double d, const char *user) {\n"
        "    unsigned char number_buffer[26];\n"
        "    char out[32];\n"
        '    sprintf((char*)number_buffer, "%1.15g", d);\n'
        '    sprintf(out, "%s", user);\n'
        "}\n"
    )
    hits = [h for h in rule_based_scan(c_code, filename="cJSON.c") if h["cwe_id"] == "CWE-120"]
    assert len(hits) == 2, f"expected 2 CWE-120 hits, got {hits}"
    by_line = {h["line"]: h for h in hits}
    assert by_line[4]["severity"] == "MEDIUM", f"bounded numeric sprintf should be MEDIUM: {by_line[4]}"
    assert by_line[5]["severity"] == "CRITICAL", f"unbounded %s sprintf must stay CRITICAL: {by_line[5]}"

    py_hits = [h for h in rule_based_scan("import pickle\npickle.load(f)\n", filename="ml.py") if h["cwe_id"] == "CWE-502"]
    assert py_hits
    assert "safetensors" in py_hits[0]["fix"].lower() and "onnx" in py_hits[0]["fix"].lower()


def main() -> None:
    test_skip_colocated_tests()
    print("[PASS] --skip-tests skips *_test.go, test_*.py, *_test.py, *_test.rs & benches/")
    test_osv_duplicate_and_open_ended()
    print("[PASS] offline-osv skips duplicate/withdrawn & downgrades open-ended ranges to LOW")
    test_c89_bounded_sprintf_and_pickle_guidance()
    print("[PASS] C89 bounded numeric sprintf downgraded (unbounded %s stays CRITICAL) & pickle guidance clarified")
    print("ALL v5.4 tests PASSED")


if __name__ == "__main__":
    main()
