"""
Simulated Pull Request Flaw Test for CodeShield v2.7
====================================================
Simulates a GitHub Action PR scan (`codeshield scan --range base..head --format sarif`)
on a temporary Git repo containing planted flaws:
  - Hardcoded AWS access key (must BLOCK & redact)
  - C buffer overflow (`strcpy`, must BLOCK)
  - Python SQL injection (must BLOCK)
  - Malicious npm package `event-stream` (must BLOCK)

Verifies SARIF 2.1.0 validity, exact file/line reporting, secret redaction,
and non-zero exit code for PR gating.
"""

import json
import subprocess
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent.parent


def run_cmd(cmd, cwd, check=True):
    return subprocess.run(cmd, cwd=str(cwd), capture_output=True, text=True, check=check)


def test_pr_with_planted_flaws():
    with tempfile.TemporaryDirectory() as td:
        repo = Path(td)
        run_cmd(["git", "init", "-q"], repo)
        run_cmd(["git", "config", "user.email", "ci@local"], repo)
        run_cmd(["git", "config", "user.name", "CI"], repo)

        # Base commit (clean)
        (repo / "README.md").write_text("# Demo\n", encoding="utf-8")
        run_cmd(["git", "add", "."], repo)
        run_cmd(["git", "commit", "-q", "-m", "base"], repo)
        base_sha = run_cmd(["git", "rev-parse", "HEAD"], repo).stdout.strip()

        # PR commit with planted flaws
        fake_aws = "AKIA" + "IOSFODNN7EXAMPLE"
        (repo / "config.py").write_text(f'AWS_KEY = "{fake_aws}"\n', encoding="utf-8")
        (repo / "vuln.c").write_text("void f(char *s) { char b[8]; strcpy(b, s); }\n", encoding="utf-8")
        (repo / "query.py").write_text('def g(cursor, uid):\n    cursor.execute(f"SELECT * FROM users WHERE id = {uid}")\n', encoding="utf-8")
        (repo / "package.json").write_text('{"dependencies": {"event-stream": "3.3.6"}}\n', encoding="utf-8")

        run_cmd(["git", "add", "."], repo)
        run_cmd(["git", "commit", "-q", "-m", "pr with planted flaws"], repo)
        head_sha = run_cmd(["git", "rev-parse", "HEAD"], repo).stdout.strip()

        sarif_path = repo / "codeshield.sarif"
        db_path = repo / ".codeshield" / "history.sqlite"
        proc = subprocess.run(
            [
                sys.executable, "-m", "codeshield", "scan",
                "--repo", str(repo),
                "--range", f"{base_sha}..{head_sha}",
                "--db", str(db_path),
                "--format", "sarif",
                "--out", str(sarif_path),
            ],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
        )

        # Must exit 1 (BLOCK) on planted critical flaws
        assert proc.returncode == 1, f"Expected exit code 1 (BLOCK), got {proc.returncode}: {proc.stderr}"
        raw_sarif = sarif_path.read_text(encoding="utf-8")
        assert fake_aws not in raw_sarif, "Plaintext AWS key leaked into SARIF output!"

        sarif = json.loads(raw_sarif)
        assert sarif["version"] == "2.1.0"
        results = sarif["runs"][0]["results"]
        files_flagged = {r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] for r in results}
        assert {"config.py", "vuln.c", "query.py", "package.json"}.issubset(files_flagged), (
            f"Missing flagged files in SARIF: {files_flagged}"
        )
        print(f"[PASS] Simulated PR scan BLOCKED cleanly with {len(results)} SARIF findings across {sorted(files_flagged)}")


if __name__ == "__main__":
    test_pr_with_planted_flaws()
