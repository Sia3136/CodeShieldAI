"""
CodeShield v5.3 offline tests:
  1. Large (>5 MB) real source file streams in 1 MB overlapping chunks and catches
     a secret placed near the end with the exact line number.
  2. Large (>5 MB) minified single-line file is skipped cleanly as `unscanned` (`minified`).
  3. Repeat `--all` scan hits SQLite `file_scan_cache` (`cache_hits > 0`) with identical findings.
  4. `time_limit_s=0` never times out and `workers=4` matches `workers=1` deterministically.
  5. Large (>5 MB) in-memory blob (e.g. from `--staged` / `--range`) also streams cleanly.
"""

import shutil
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from codeshield.scanner import run_scan  # noqa: E402


def _make_fake_aws_key() -> str:
    return "AK" + "IA" + "IOSFODNN7EXAMPLE"


def test_large_source_streaming_and_exact_line() -> None:
    tmp = Path(tempfile.mkdtemp(prefix="cs_v53_stream_"))
    try:
        lines = [f"# filler line {i} for large source file padding test\n" for i in range(120_000)]
        # ~6.2 MB total; put fake AWS key on line 119_500
        key_line_idx = 119_499  # 0-based -> line 119500 (1-based)
        lines[key_line_idx] = f'AWS_KEY = "{_make_fake_aws_key()}"\n'
        big_file = tmp / "huge_config.py"
        big_file.write_text("".join(lines), encoding="utf-8")
        assert big_file.stat().st_size > 5 * 1024 * 1024

        res = run_scan("all", repo_root=tmp, db_path=tmp / ".cs" / "h.sqlite", use_cache=True)
        assert res["decision"] == "BLOCK", f"expected BLOCK, got {res}"
        assert res["streamed_large_files"] == 1
        hits = [f for f in res["findings"] if f["file"] == "huge_config.py" and f["source"] != "rule-engine"]
        assert hits, f"expected secret hit in huge_config.py, got {res['findings']}"
        assert hits[0]["line"] == key_line_idx + 1, f"expected line {key_line_idx + 1}, got {hits[0]['line']}"
        assert _make_fake_aws_key() not in hits[0]["snippet"], "secret value must be redacted!"

        # Also test in-memory blob path (staged/range)
        raw_blob = big_file.read_bytes()
        res_mem = run_scan(
            "staged",
            repo_root=tmp,
            db_path=tmp / ".cs" / "h2.sqlite",
            targets_override=[("huge_config.py", raw_blob)],
        )
        assert res_mem["decision"] == "BLOCK"
        assert res_mem["streamed_large_files"] == 1
        mem_hits = [f for f in res_mem["findings"] if f["file"] == "huge_config.py" and f["source"] != "rule-engine"]
        assert mem_hits and mem_hits[0]["line"] == key_line_idx + 1
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_large_minified_skipped_cleanly() -> None:
    tmp = Path(tempfile.mkdtemp(prefix="cs_v53_min_"))
    try:
        # Use a plain `.js` name (without `.min.js`) so the >5 MB smart peek handles it
        min_file = tmp / "generated_bundle.js"
        min_file.write_text("var a=1;" * 800_000, encoding="utf-8")  # >6 MB single line
        assert min_file.stat().st_size > 5 * 1024 * 1024

        res = run_scan("all", repo_root=tmp, db_path=tmp / ".codeshield" / "h.sqlite")
        assert res["streamed_large_files"] == 0
        reasons = [u["reason"] for u in res["unscanned"] if u["file"] == "generated_bundle.js"]
        assert reasons and "minified" in reasons[0], f"expected minified skip, got {res['unscanned']}"
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_sqlite_file_scan_cache_and_parallel_equivalence() -> None:
    tmp = Path(tempfile.mkdtemp(prefix="cs_v53_cache_"))
    try:
        for i in range(40):
            (tmp / f"mod_{i}.py").write_text(
                f"def fn_{i}(x):\n    return x + {i}\n" + ("# padding\n" * 5),
                encoding="utf-8",
            )
        (tmp / "vuln.py").write_text(
            'import pickle\ndef load(raw):\n    return pickle.loads(raw)\n',
            encoding="utf-8",
        )
        (tmp / "leak.env").write_text(f"AWS_ACCESS_KEY_ID={_make_fake_aws_key()}\n", encoding="utf-8")

        db = tmp / ".codeshield" / "h.sqlite"
        # Cold scan, 1 worker
        r1 = run_scan("all", repo_root=tmp, db_path=db, workers=1, use_cache=True, time_limit_s=0.0)
        assert r1["cache_hits"] == 0
        assert r1["files_scanned"] == 42
        assert r1["decision"] == "BLOCK"
        fps_1 = sorted(f["fingerprint"] for f in r1["findings"])

        # Warm repeat scan, 1 worker -> 100% cache hits
        r2 = run_scan("all", repo_root=tmp, db_path=db, workers=1, use_cache=True, time_limit_s=0.0)
        assert r2["cache_hits"] == 42, f"expected 42 cache hits, got {r2['cache_hits']}"
        assert sorted(f["fingerprint"] for f in r2["findings"]) == fps_1

        # Cold scan, 4 workers (no cache) -> identical fingerprints
        r4 = run_scan("all", repo_root=tmp, db_path=tmp / ".codeshield" / "h4.sqlite", workers=4, use_cache=False, time_limit_s=0.0)
        assert r4["cache_hits"] == 0
        assert sorted(f["fingerprint"] for f in r4["findings"]) == fps_1

        # Modify 1 file -> 41 cache hits, 1 fresh scan
        (tmp / "mod_0.py").write_text("import pickle\ndef fn_0(x):\n    return pickle.loads(x)\n", encoding="utf-8")
        r3 = run_scan("all", repo_root=tmp, db_path=db, workers=4, use_cache=True, time_limit_s=0.0)
        assert r3["cache_hits"] == 41, f"expected 41 cache hits after editing 1 file, got {r3['cache_hits']}"
        assert any(f["file"] == "mod_0.py" for f in r3["findings"])
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def main() -> None:
    test_large_source_streaming_and_exact_line()
    print("[PASS] large >5 MB source streaming (disk + in-memory) & exact line numbers")
    test_large_minified_skipped_cleanly()
    print("[PASS] large >5 MB minified single-line skipped as unscanned")
    test_sqlite_file_scan_cache_and_parallel_equivalence()
    print("[PASS] SQLite file_scan_cache hits, invalidation on edit, workers=4 == workers=1")
    print("ALL v5.3 tests PASSED")


if __name__ == "__main__":
    main()
