"""
CodeShield v5.5 streaming Git history tests:
  1. Full streaming history across branches catches both deleted (`still_in_head=False`)
     and active (`still_in_head=True`) leaked secrets, ALWAYS redacted.
  2. `(rule_id, sha256)` dedup reports the same secret once with `occurrences >= 2`.
  3. Incremental SQLite checkpoint scans `0` commits when HEAD unchanged, then only
     new commits after advancing HEAD.
  4. Shallow clone emits a clear warning in `unscanned` and does not advance checkpoint.
  5. CLI `--all --with-history` combines working-tree + history passes cleanly.
"""

import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from codeshield.scanner import scan_git_history_secrets  # noqa: E402


def _git(args, cwd: Path) -> None:
    p = subprocess.run(["git"] + args, cwd=str(cwd), capture_output=True, text=True)
    assert p.returncode == 0, f"git {args} failed: {p.stderr}"


def _fake_aws(suffix: str) -> str:
    return "AK" + "IA" + suffix


def _init_repo(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True)
    _git(["init", "-b", "main"], path)
    _git(["config", "user.email", "test@example.com"], path)
    _git(["config", "user.name", "Tester"], path)


def test_streaming_history_dedup_and_incremental() -> None:
    tmp = Path(tempfile.mkdtemp(prefix="cs_v55_hist_"))
    try:
        repo = tmp / "repo"
        db = tmp / ".codeshield" / "h.sqlite"
        _init_repo(repo)

        k_deleted = _fake_aws("ZZZZ111122223333")
        k_active = _fake_aws("YYYY444455556666")
        k_branch = _fake_aws("XXXX777788889999")

        # Commit 1: leak k_deleted
        (repo / "old.env").write_text(f"AWS_ACCESS_KEY_ID={k_deleted}\n", encoding="utf-8")
        _git(["add", "old.env"], repo)
        _git(["commit", "-m", "add old env"], repo)

        # Commit 2: copy exact same k_deleted into another file (tests dedup!)
        (repo / "copy.env").write_text(f"AWS_ACCESS_KEY_ID={k_deleted}\n", encoding="utf-8")
        _git(["add", "copy.env"], repo)
        _git(["commit", "-m", "copy old env"], repo)

        # Commit 3: delete both files + add active secret on main
        (repo / "old.env").unlink()
        (repo / "copy.env").unlink()
        (repo / "active.env").write_text(f"AWS_ACCESS_KEY_ID={k_active}\n", encoding="utf-8")
        _git(["add", "-A"], repo)
        _git(["commit", "-m", "rotate partially"], repo)

        # Separate branch carrying a secret (caught because --all!)
        _git(["checkout", "-b", "feature/leak"], repo)
        (repo / "feat.env").write_text(f"AWS_ACCESS_KEY_ID={k_branch}\n", encoding="utf-8")
        _git(["add", "feat.env"], repo)
        _git(["commit", "-m", "branch leak"], repo)
        _git(["checkout", "main"], repo)

        # First full streaming scan
        r1 = scan_git_history_secrets(repo, max_commits=0, db_path=db, incremental=True)
        assert r1["decision"] == "BLOCK"
        assert r1["unique_secrets"] == 3, f"expected 3 unique secrets (deduped), got {r1['findings']}"
        assert not r1["shallow_clone"]

        # Verify redaction + still_in_head + occurrences
        raw_dump = json.dumps(r1)
        for raw_k in (k_deleted, k_active, k_branch):
            assert raw_k not in raw_dump, "raw secret leaked in history scan output!"
        by_file = {f["file"]: f for f in r1["findings"]}
        # `git log` walks newest-first, so commit 2 (`copy.env`) is seen first and dedups `old.env`
        deleted_hits = [f for f in r1["findings"] if f["file"] in ("old.env", "copy.env")]
        assert len(deleted_hits) == 1
        assert deleted_hits[0]["still_in_head"] is False
        assert deleted_hits[0]["occurrences"] == 2
        assert by_file["active.env"]["still_in_head"] is True

        # Second incremental scan with unchanged HEAD -> 0 commits scanned
        r2 = scan_git_history_secrets(repo, max_commits=0, db_path=db, incremental=True)
        assert r2["files_scanned"] == 0 and r2["unique_secrets"] == 0
        assert r2["incremental_from"] is not None

        # Add 1 new commit with a new secret -> scans ONLY 1 commit
        k_new = _fake_aws("WWWW000011112222")
        (repo / "new.env").write_text(f"AWS_ACCESS_KEY_ID={k_new}\n", encoding="utf-8")
        _git(["add", "new.env"], repo)
        _git(["commit", "-m", "new leak"], repo)

        r3 = scan_git_history_secrets(repo, max_commits=0, db_path=db, incremental=True)
        assert r3["files_scanned"] == 1, f"expected 1 incremental commit, got {r3['files_scanned']}"
        assert r3["unique_secrets"] == 1
        assert r3["findings"][0]["still_in_head"] is True

        # Shallow clone warning check
        shallow = tmp / "shallow"
        _git(["clone", "--depth", "1", f"file://{repo.as_posix()}", str(shallow)], tmp)
        rs = scan_git_history_secrets(shallow, max_commits=0, db_path=tmp / ".codeshield" / "s.sqlite")
        assert rs["shallow_clone"] is True
        assert any("shallow clone" in u["reason"] for u in rs["unscanned"])

        # CLI --all --with-history smoke check
        cli_proc = subprocess.run(
            [
                sys.executable, "-m", "codeshield", "scan", "--all", "--with-history",
                "--no-incremental-history", "--repo", str(repo),
                "--db", str(tmp / ".codeshield" / "cli.sqlite"),
                "--format", "json",
            ],
            cwd=str(ROOT), capture_output=True, text=True,
        )
        assert cli_proc.returncode == 1, f"expected BLOCK exit 1, got {cli_proc.returncode}: {cli_proc.stderr}"
        payload = json.loads(cli_proc.stdout)
        assert payload["decision"] == "BLOCK"
        assert "history_summary" in payload and payload["history_summary"]["unique_secrets"] >= 3
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def main() -> None:
    test_streaming_history_dedup_and_incremental()
    print("[PASS] streaming full-history (--all), dedup, still_in_head, incremental checkpoint, shallow warning & --with-history")
    print("ALL v5.5 tests PASSED")


if __name__ == "__main__":
    main()
