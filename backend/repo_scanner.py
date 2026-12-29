"""
Hardened Repository Scanner Module (CodeShield v5.1)
====================================================
Handles cloning, scanning, and analyzing remote Git repositories safely:
  - SSRF protection: strict `https://` allowlist (`github.com`, `gitlab.com`),
    no raw IP literals, DNS resolution check rejecting loopback/private/link-local/
    cloud-metadata (`169.254.169.254`) addresses.
  - Git argument/hook injection protection: strict `<owner>/<repo>` & `branch`
    validation (no leading `-`, `..`, `@`, query/fragment), `GIT_TERMINAL_PROMPT=0`,
    `GIT_LFS_SKIP_SMUDGE=1`, `core.hooksPath=/dev/null`, `protocol.file.allow=never`,
    `submodule.recurse=false`.
  - Secret hygiene: `access_token` is NEVER printed to logs or leaked in exceptions.
  - Disk-exhaustion cap: aborts & wipes clones exceeding `CODESHIELD_MAX_REPO_MB` (default 50 MB).
"""

import fnmatch
import ipaddress
import os
import re
import shutil
import socket
import tempfile
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Set
from urllib.parse import urlparse

try:
    from git import GitCommandError, Repo
except ImportError:  # Allows pure URL/SSRF validation tests without GitPython installed
    GitCommandError = RuntimeError  # type: ignore
    Repo = None  # type: ignore

_SEGMENT_RE = re.compile(r"^[A-Za-z0-9._-]{1,100}$")
_BRANCH_RE = re.compile(r"^[A-Za-z0-9._/-]{1,120}$")
DEFAULT_ALLOWED_GIT_HOSTS = {"github.com", "gitlab.com"}


class RepositoryScannerError(Exception):
    """Custom exception for repository scanning errors."""
    pass


def _allowed_git_hosts() -> Set[str]:
    raw = os.getenv("CODESHIELD_ALLOWED_GIT_HOSTS", "").strip()
    if not raw:
        return set(DEFAULT_ALLOWED_GIT_HOSTS)
    return {h.strip().lower() for h in raw.split(",") if h.strip()}


def _is_forbidden_ip(ip_str: str) -> bool:
    addr = ipaddress.ip_address(ip_str)
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
        addr = addr.ipv4_mapped
    return (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
    )


def _redact_token(text: str, token: Optional[str]) -> str:
    if not text:
        return text
    out = re.sub(r"https://[^@\s/]+@", "https://[REDACTED]@", text)
    if token:
        out = out.replace(token, "[REDACTED]")
    return out


def validate_git_clone_target(
    repo_url: str,
    branch: str = "main",
    resolve_dns: bool = True,
) -> Dict[str, str]:
    """
    Validate `repo_url` and `branch` against SSRF, local-file access, and Git option injection.
    Returns `{'host', 'owner', 'repo', 'full_name', 'clean_url', 'branch'}`.
    """
    raw = (repo_url or "").strip()
    if not raw or any(ch.isspace() for ch in raw) or "\\" in raw:
        raise RepositoryScannerError("Invalid repository URL.")

    parsed = urlparse(raw)
    if parsed.scheme != "https":
        raise RepositoryScannerError("Only https:// repository URLs are allowed.")
    if parsed.username or parsed.password:
        raise RepositoryScannerError("Credentials must not be embedded directly in repo_url.")
    if parsed.query or parsed.fragment:
        raise RepositoryScannerError("Query strings and fragments are not allowed in repo_url.")
    if parsed.port not in (None, 443):
        raise RepositoryScannerError("Non-standard HTTPS ports are not allowed.")

    host = (parsed.hostname or "").lower()
    if not host:
        raise RepositoryScannerError("Missing repository hostname.")
    try:
        ipaddress.ip_address(host)
        raise RepositoryScannerError("Direct IP literals are forbidden in repo_url (SSRF guard).")
    except ValueError:
        pass

    allowed_hosts = _allowed_git_hosts()
    if host not in allowed_hosts:
        raise RepositoryScannerError(
            f"Host '{host}' is not in allowed Git hosts ({', '.join(sorted(allowed_hosts))})."
        )

    path = parsed.path.strip("/")
    if path.endswith(".git"):
        path = path[:-4]
    parts = [p for p in path.split("/") if p]
    if len(parts) != 2:
        raise RepositoryScannerError("URL path must match https://<host>/<owner>/<repo>.")
    owner, repo = parts
    for label, seg in (("owner", owner), ("repo", repo)):
        if seg in {".", ".."} or seg.startswith("-") or not _SEGMENT_RE.match(seg):
            raise RepositoryScannerError(f"Invalid repository {label}: '{seg}'.")

    br = (branch or "main").strip()
    if br.startswith("-") or ".." in br or "//" in br or not _BRANCH_RE.match(br):
        raise RepositoryScannerError(f"Invalid branch name: '{br}'.")

    if resolve_dns:
        try:
            infos = socket.getaddrinfo(host, 443, proto=socket.IPPROTO_TCP)
        except socket.gaierror as exc:
            raise RepositoryScannerError(f"DNS resolution failed for '{host}': {exc}") from exc
        if not infos:
            raise RepositoryScannerError(f"DNS resolution returned no records for '{host}'.")
        for info in infos:
            ip_str = info[4][0]
            if _is_forbidden_ip(ip_str):
                raise RepositoryScannerError(f"Blocked non-public IP resolution for '{host}' (SSRF guard).")

    return {
        "host": host,
        "owner": owner,
        "repo": repo,
        "full_name": f"{owner}/{repo}",
        "clean_url": f"https://{host}/{owner}/{repo}.git",
        "branch": br,
    }


def parse_github_url(repo_url: str) -> Dict[str, str]:
    """Validate and parse an allowlisted repository URL (SSRF-hardened)."""
    info = validate_git_clone_target(repo_url, branch="main", resolve_dns=False)
    return {
        "owner": info["owner"],
        "repo": info["repo"],
        "full_name": info["full_name"],
    }


def _dir_size_bytes(root: Path) -> int:
    total = 0
    for dirpath, _, filenames in os.walk(root):
        for fn in filenames:
            fp = os.path.join(dirpath, fn)
            try:
                if not os.path.islink(fp):
                    total += os.path.getsize(fp)
            except OSError:
                pass
    return total


class RepositoryScanner:
    """Handles hardened repository cloning and file enumeration."""

    def __init__(self, temp_dir: Optional[str] = None, max_repo_mb: Optional[float] = None):
        self.temp_dir = temp_dir or tempfile.gettempdir()
        self.max_repo_mb = float(max_repo_mb if max_repo_mb is not None else os.getenv("CODESHIELD_MAX_REPO_MB", "50"))
        self.clone_path: Optional[str] = None

    def clone_repository(
        self,
        repo_url: str,
        branch: str = "main",
        depth: int = 1,
        access_token: Optional[str] = None,
    ) -> str:
        target = validate_git_clone_target(repo_url, branch=branch, resolve_dns=True)
        clean_url = target["clean_url"]
        safe_branch = target["branch"]
        safe_depth = max(1, min(int(depth or 1), 5))

        timestamp = datetime.utcnow().strftime("%Y%m%d_%H%M%S_%f")
        clone_dir = os.path.join(self.temp_dir, f"codeshield_{target['repo']}_{timestamp}")
        self.clone_path = clone_dir

        auth_url = clean_url
        if access_token:
            tok = access_token.strip()
            if any(ch.isspace() or ch in "@/\\" for ch in tok):
                raise RepositoryScannerError("Invalid characters in access_token.")
            auth_url = clean_url.replace("https://", f"https://x-access-token:{tok}@", 1)

        # Never log auth_url (redacted security invariant)
        print(f"[CLONE] Cloning {clean_url} (branch: {safe_branch}, depth: {safe_depth})")

        safe_env = {
            "GIT_TERMINAL_PROMPT": "0",
            "GIT_LFS_SKIP_SMUDGE": "1",
            "GIT_ASKPASS": "echo",
            # Pass hardened Git config via env (Git >= 2.31) — works on GitPython 3.2+
            # without needing allow_unsafe_options=True for `-c` flags.
            "GIT_CONFIG_COUNT": "4",
            "GIT_CONFIG_KEY_0": "core.hooksPath",
            "GIT_CONFIG_VALUE_0": "/dev/null",
            "GIT_CONFIG_KEY_1": "protocol.file.allow",
            "GIT_CONFIG_VALUE_1": "never",
            "GIT_CONFIG_KEY_2": "submodule.recurse",
            "GIT_CONFIG_VALUE_2": "false",
            "GIT_CONFIG_KEY_3": "core.symlinks",
            "GIT_CONFIG_VALUE_3": "false",
        }

        try:
            Repo.clone_from(
                auth_url,
                clone_dir,
                branch=safe_branch,
                depth=safe_depth,
                single_branch=True,
                env=safe_env,
            )
            size_mb = _dir_size_bytes(Path(clone_dir)) / (1024 * 1024)
            if size_mb > self.max_repo_mb:
                self.cleanup()
                raise RepositoryScannerError(
                    f"Cloned repository exceeds size cap ({size_mb:.1f} MB > {self.max_repo_mb:.1f} MB)."
                )
            print(f"[CLONE] Cloned {target['full_name']} ({size_mb:.1f} MB) -> {clone_dir}")
            return clone_dir
        except RepositoryScannerError:
            self.cleanup()
            raise
        except GitCommandError as exc:
            self.cleanup()
            raise RepositoryScannerError(
                f"Failed to clone repository: {_redact_token(str(exc), access_token)}"
            ) from None
        except Exception as exc:
            self.cleanup()
            raise RepositoryScannerError(
                f"Unexpected error during clone: {_redact_token(str(exc), access_token)}"
            ) from None

    def get_files_by_pattern(
        self,
        clone_path: str,
        patterns: List[str] = None,
        exclude_patterns: List[str] = None,
        max_files: int = 500,
    ) -> List[Dict[str, Any]]:
        if patterns is None:
            patterns = [
                "*.py", "*.js", "*.ts", "*.jsx", "*.tsx", "*.java", "*.php", "*.rb",
                "*.go", "*.rs", "*.ipynb", "*.c", "*.cpp", "*.h", "*.hpp", "*.cs", "*.sh",
            ]
        if exclude_patterns is None:
            exclude_patterns = [
                "*test*", "*Test*", "*spec*", "*.min.js", "*.min.css",
                "node_modules/*", ".git/*", "venv/*", "__pycache__/*",
                "dist/*", "build/*", ".next/*", "coverage/*",
            ]
        files = []
        repo_path = Path(clone_path)
        try:
            for file_path in repo_path.rglob("*"):
                if not file_path.is_file() or file_path.is_symlink():
                    continue
                relative_str = file_path.relative_to(repo_path).as_posix()
                if any(fnmatch.fnmatch(relative_str, p) for p in exclude_patterns):
                    continue
                if any(fnmatch.fnmatch(relative_str, p) for p in patterns):
                    files.append({
                        "path": relative_str,
                        "absolute_path": str(file_path),
                        "size": file_path.stat().st_size,
                        "extension": file_path.suffix,
                    })
                    if len(files) >= max_files:
                        break
            return files
        except Exception as exc:
            raise RepositoryScannerError(f"Failed to scan files: {exc}") from exc

    def read_file_content(self, file_path: str, max_size: int = 1024 * 1024) -> Optional[str]:
        try:
            if os.path.getsize(file_path) > max_size:
                return None
            with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
                return f.read()
        except Exception:
            return None

    def cleanup(self):
        if self.clone_path and os.path.exists(self.clone_path):
            try:
                shutil.rmtree(self.clone_path, ignore_errors=True)
            finally:
                self.clone_path = None

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        self.cleanup()
