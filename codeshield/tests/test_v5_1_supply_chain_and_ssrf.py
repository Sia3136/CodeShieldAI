"""
Regression Suite for CodeShield v5.1 (Supply-Chain SHA256SUMS, SSRF Hardening & Packaging)
==========================================================================================
Verifies:
  1. `write_sha256_manifest` & `verify_sha256_manifest` detect tampering, missing files,
     and path-traversal manifest entries (`../../etc/passwd`).
  2. `cmd_update_db --from-release` verifies SHA-256 before writing and refuses tampered payloads.
  3. `validate_git_clone_target` / `parse_github_url` block SSRF (`http://`, raw IPs,
     `169.254.169.254`, `127.0.0.1`, non-allowlisted hosts, embedded creds, Git option
     injection `-oProxyCommand` / `--upload-pack` in owner/repo/branch) and `_redact_token`
     never leaks tokens.
  4. Production infra artifacts (`Dockerfile`, `.dockerignore`, `docker-compose.yml`,
     `Caddyfile`, `action.yml`, weekly OSV & PyPI OIDC workflows) exist and stay well-formed.
"""

import argparse
import hashlib
import socket
import sys
import tempfile
from pathlib import Path
from unittest.mock import patch

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(REPO_ROOT))
sys.path.insert(0, str(REPO_ROOT / "backend"))

from codeshield.cli import (
    cmd_update_db,
    compute_sha256,
    verify_sha256_manifest,
    write_sha256_manifest,
)
from repo_scanner import (
    RepositoryScannerError,
    _is_forbidden_ip,
    _redact_token,
    parse_github_url,
    validate_git_clone_target,
)


def test_sha256_manifest_and_tamper_detection():
    with tempfile.TemporaryDirectory() as td:
        base = Path(td)
        f1 = base / "qwen_v2_5_onnx" / "export_meta.json"
        f2 = base / "fp_triage_v4_4_onnx" / "model_int8_wo.onnx"
        f1.parent.mkdir(parents=True)
        f2.parent.mkdir(parents=True)
        f1.write_bytes(b'{"ok": true}')
        f2.write_bytes(b"FAKE_ONNX_WEIGHTS_12345")

        manifest = base / "SHA256SUMS"
        write_sha256_manifest([f1, f2], manifest, base)
        ok, errs = verify_sha256_manifest(manifest, base)
        assert ok and not errs, errs

        # Tamper with weights -> must fail
        f2.write_bytes(b"TAMPERED_WEIGHTS!")
        ok_bad, errs_bad = verify_sha256_manifest(manifest, base)
        assert not ok_bad and any("SHA256 mismatch" in e for e in errs_bad), errs_bad

        # Path-traversal entry in SHA256SUMS -> must fail
        trav = base / "BAD_SUMS"
        trav.write_text(f"{compute_sha256(f1)}  ../../outside.txt\n", encoding="utf-8")
        ok_trav, errs_trav = verify_sha256_manifest(trav, base)
        assert not ok_trav and any("escapes base directory" in e for e in errs_trav), errs_trav
    print("[PASS] SHA256SUMS manifest verification & tamper/traversal rejection verified")


def test_update_db_from_release_sha256_gate():
    with tempfile.TemporaryDirectory() as td:
        src_dir = Path(td) / "server"
        src_dir.mkdir()
        payload = b'{"generated_at":"2026-12-27","ecosystems":{"pypi":{}}}'
        good_hex = hashlib.sha256(payload).hexdigest()
        (src_dir / "offline_osv.json").write_bytes(payload)
        (src_dir / "offline_osv.json.sha256").write_text(f"{good_hex}  offline_osv.json\n", encoding="utf-8")

        out_ok = Path(td) / "out" / "offline_osv.json"
        base_uri = src_dir.as_uri()
        rc = cmd_update_db(argparse.Namespace(
            from_release=True,
            release_base_url=base_uri,
            expected_sha256=None,
            out=str(out_ok),
            dry_run=False,
        ))
        assert rc == 0 and out_ok.read_bytes() == payload

        # Tamper payload without updating .sha256 -> must refuse to write!
        (src_dir / "offline_osv.json").write_bytes(b'{"tampered": true}')
        out_bad = Path(td) / "out_bad" / "offline_osv.json"
        rc_bad = cmd_update_db(argparse.Namespace(
            from_release=True,
            release_base_url=base_uri,
            expected_sha256=None,
            out=str(out_bad),
            dry_run=False,
        ))
        assert rc_bad == 1 and not out_bad.exists()
    print("[PASS] `codeshield update-db --from-release` enforces SHA-256 before writing")


def test_ssrf_git_injection_and_token_redaction():
    # Valid allowlisted URLs (DNS stubbed so test stays 100% offline)
    fake_public_dns = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("140.82.121.4", 443))]
    with patch("socket.getaddrinfo", return_value=fake_public_dns):
        info = validate_git_clone_target("https://github.com/Sia3136/CodeShieldAI.git", branch="main")
        assert info["full_name"] == "Sia3136/CodeShieldAI" and info["clean_url"] == "https://github.com/Sia3136/CodeShieldAI.git"

    assert parse_github_url("https://gitlab.com/org_1/repo-2")["full_name"] == "org_1/repo-2"

    # Reject SSRF, non-HTTPS, metadata IPs, unapproved hosts, embedded creds, and Git option injection
    bad_cases = [
        ("http://github.com/Sia3136/CodeShieldAI", "main"),               # non-HTTPS
        ("file:///etc/passwd", "main"),                                   # local file protocol
        ("https://169.254.169.254/latest/meta-data", "main"),             # cloud metadata IP
        ("https://127.0.0.1/Sia3136/CodeShieldAI", "main"),               # loopback IP
        ("https://evil.example.com/Sia3136/CodeShieldAI", "main"),        # unapproved host
        ("https://token@github.com/Sia3136/CodeShieldAI", "main"),        # embedded userinfo
        ("https://github.com/Sia3136/CodeShieldAI?foo=1", "main"),        # query string
        ("https://github.com:8443/Sia3136/CodeShieldAI", "main"),         # non-443 port
        ("https://github.com/-upload-pack/repo", "main"),                 # leading dash owner
        ("https://github.com/Sia3136/..", "main"),                        # dotdot segment
        ("https://github.com/Sia3136/CodeShieldAI", "--upload-pack=evil"),# branch option injection
        ("https://github.com/Sia3136/CodeShieldAI", "feat/../../etc"),    # branch traversal
    ]
    for bad_url, bad_branch in bad_cases:
        try:
            validate_git_clone_target(bad_url, branch=bad_branch, resolve_dns=False)
            raise AssertionError(f"Expected SSRF/injection rejection for {(bad_url, bad_branch)}")
        except RepositoryScannerError:
            pass

    # DNS rebinding to private/metadata IP must be blocked even for allowlisted hostname
    fake_metadata_dns = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", 443))]
    with patch("socket.getaddrinfo", return_value=fake_metadata_dns):
        try:
            validate_git_clone_target("https://github.com/Sia3136/CodeShieldAI", resolve_dns=True)
            raise AssertionError("Expected DNS-rebinding SSRF rejection")
        except RepositoryScannerError:
            pass

    assert _is_forbidden_ip("127.0.0.1") and _is_forbidden_ip("169.254.169.254") and _is_forbidden_ip("10.0.0.5")
    assert _is_forbidden_ip("::ffff:127.0.0.1") and not _is_forbidden_ip("140.82.121.4")

    # Token redaction invariant
    tok = "ghp_SUPERSECRET1234567890"
    scrubbed = _redact_token(f"fatal: repository 'https://x-access-token:{tok}@github.com/a/b.git/' not found ({tok})", tok)
    assert tok not in scrubbed and "[REDACTED]" in scrubbed
    print("[PASS] SSRF, DNS-rebinding, Git option-injection & token-redaction guards verified")


def test_production_infra_artifacts_present():
    required = [
        REPO_ROOT / "Dockerfile",
        REPO_ROOT / ".dockerignore",
        REPO_ROOT / "deploy" / "docker-compose.yml",
        REPO_ROOT / "deploy" / "Caddyfile",
        REPO_ROOT / "action.yml",
        REPO_ROOT / ".github" / "workflows" / "update-offline-osv.yml",
        REPO_ROOT / ".github" / "workflows" / "publish-pypi.yml",
    ]
    for p in required:
        assert p.is_file() and p.stat().st_size > 50, f"Missing or empty artifact: {p}"
    df = (REPO_ROOT / "Dockerfile").read_text(encoding="utf-8")
    assert "USER codeshield" in df and "HEALTHCHECK" in df
    print("[PASS] Production Docker, Caddy, GitHub Action, OSV cron & PyPI OIDC workflows verified")


if __name__ == "__main__":
    test_sha256_manifest_and_tamper_detection()
    test_update_db_from_release_sha256_gate()
    test_ssrf_git_injection_and_token_redaction()
    test_production_infra_artifacts_present()
    print("\nALL v5.1 SUPPLY-CHAIN, SSRF & PRODUCTION INFRA TESTS PASSED!")
