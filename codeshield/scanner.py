"""
Core Offline Scanner & Decision Policy (CodeShield v2.6)
========================================================
Pipeline:
  1. File gate (skips unsafe paths; flags binaries & checks archives safely).
  2. Secret scan (Gitleaks + built-in redacted patterns & entropy).
  3. Parser (Tree-sitter C/C++ function splitter with line numbers).
  4. Rules (keyword-gated multi-language rules from backend/hybrid_detection.py).
  5. Model (offline ONNX MatMulNBits INT8 — only on --range / --all with --use-model).
  6. Dependency check (offline known-malicious + optional OSV & package-name list).
  7. Suppression filter (written reason required in SQLite).
  8. Decision policy:
       - BLOCK on confirmed secrets or CRITICAL rule hits (low model score NEVER cancels them!).
       - WARN on HIGH/MEDIUM/model-only findings.
       - PASS otherwise.
"""

import hashlib
import io
import os
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from . import DEFAULT_MODEL_VERSION, JAVA_MODEL_VERSION, RULES_VERSION
from .deps import scan_dependencies
from .fixes import get_fix_template
from .gates import (
    ARCHIVE_EXTS,
    MAX_FILE_BYTES,
    detect_binary_signature,
    inspect_tar_safe,
    inspect_zip_safe,
    is_minified_text,
    iter_text_chunks,
    screen_binary_optional_tools,
    should_skip_path,
)

# Risk keywords for 2-stage `--smart-ml` funnel (runs ML only on error-prone functions)
_ML_RISK_KEYWORDS_CPP = (
    "malloc", "calloc", "realloc", "free(", "memcpy", "memmove", "strcpy", "strcat",
    "sprintf", "gets(", "scanf", "recv(", "read(", "fread(", "socket", "system(", "popen(", "printf(",
)
_ML_RISK_KEYWORDS_JAVA = (
    "runtime.getruntime", "processbuilder", "statement", "executequery", "objectinputstream",
    "documentbuilder", "xmlinputfactory", "request", "getparameter", "file(", "paths.get",
    "cipher", "messagedigest", "sql", "class.forname",
)
_TEST_DIRS = {"test", "tests", "__tests__", "spec", "benches"}
_EXAMPLE_DIRS = {"example", "examples", "demo", "demos", "sample", "samples"}


def _has_dir_segment(rel_path: str, names: set) -> bool:
    norm = rel_path.replace("\\", "/").lower()
    parts = norm.split("/")[:-1]
    if any(p in names for p in parts):
        return True
    # Also treat Maven standard integration-test tree `src/it/` as test code
    if names is _TEST_DIRS and "src/it/" in f"/{norm}":
        return True
    return False


def _is_test_file(rel_path: str) -> bool:
    """Match test directories plus colocated test files (`*_test.go`, `test_*.py`, `*_test.py`, `*_test.rs`)."""
    if _has_dir_segment(rel_path, _TEST_DIRS):
        return True
    name = Path(rel_path).name.lower()
    if name.endswith(("_test.go", "_test.py", "_test.rs")):
        return True
    if name.startswith("test_") and name.endswith(".py"):
        return True
    return False


def _is_inline_suppressed(code: str, line_no: int) -> bool:
    lines = code.splitlines()
    for idx in (line_no - 1, line_no - 2):
        if 0 <= idx < len(lines):
            if "codeshield: ignore" in lines[idx].lower() or "codeshield:ignore" in lines[idx].lower():
                return True
    return False
from .model_onnx import OfflineOnnxModel
from .secrets import run_gitleaks_if_available, scan_secrets_in_text
from .store import LocalStore, cache_key, file_cache_key, finding_fingerprint


def _git_stdout(args: List[str], cwd: Path) -> str:
    proc = subprocess.run(["git"] + args, cwd=str(cwd), capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        raise RuntimeError(f"git {' '.join(args)} failed: {proc.stderr.strip()}")
    return proc.stdout


def _git_bytes(args: List[str], cwd: Path) -> bytes:
    proc = subprocess.run(["git"] + args, cwd=str(cwd), capture_output=True, check=False)
    if proc.returncode != 0:
        raise RuntimeError(f"git {' '.join(args)} failed: {proc.stderr.decode('utf-8', errors='ignore').strip()}")
    return proc.stdout


def scan_git_history_secrets(
    repo_root: Path,
    max_commits: int = 0,
    db_path: Optional[Path] = None,
    incremental: bool = True,
    all_branches: bool = True,
) -> Dict[str, Any]:
    """
    Stream-scan Git history for leaked secrets using `git log --no-merges -p -U0 --diff-filter=AM`
    directly from `stdout` (flat RAM on large repos).
      - `max_commits=0` scans FULL history (no silent 100-commit cap).
      - Supports incremental SQLite checkpoint (`last_commit..HEAD`), safely resetting if history was rewritten.
      - Deduplicates identical secrets by `(rule_id, sha256)` (never stores plaintext secrets).
      - Flags `still_in_head` and warns loudly on shallow clones.
    """
    t0 = time.perf_counter()
    repo_root = repo_root.resolve()
    unscanned: List[Dict[str, Any]] = []

    # Detect shallow clone so users are never misled by truncated history
    shallow_proc = subprocess.run(
        ["git", "rev-parse", "--is-shallow-repository"],
        cwd=str(repo_root), capture_output=True, text=True, check=False,
    )
    is_shallow = shallow_proc.returncode == 0 and shallow_proc.stdout.strip().lower() == "true"
    if is_shallow:
        msg = "shallow clone — older commits not fetched (run `git fetch --unshallow` for complete audit)"
        print(f"[codeshield] warning: {msg}", file=sys.stderr)
        unscanned.append({"file": ".git", "reason": msg})

    head_proc = subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=str(repo_root), capture_output=True, text=True, check=False,
    )
    head_sha = head_proc.stdout.strip() if head_proc.returncode == 0 else ""

    store: Optional[LocalStore] = None
    repo_key = str(repo_root)
    incremental_from: Optional[str] = None
    if db_path is not None and incremental and head_sha:
        store = LocalStore(db_path)
        prev = store.get_history_checkpoint(repo_key)
        if prev:
            if prev == head_sha:
                store.close()
                return {
                    "mode": "history",
                    "decision": "PASS",
                    "files_scanned": 0,
                    "findings": [],
                    "suppressed_count": 0,
                    "unscanned": unscanned,
                    "shallow_clone": is_shallow,
                    "incremental_from": prev,
                    "unique_secrets": 0,
                    "duration_s": round(time.perf_counter() - t0, 3),
                }
            anc = subprocess.run(
                ["git", "merge-base", "--is-ancestor", prev, head_sha],
                cwd=str(repo_root), capture_output=True, check=False,
            )
            if anc.returncode == 0:
                incremental_from = prev

    cmd = ["git", "log"]
    if all_branches and not incremental_from:
        cmd.append("--all")
    cmd.append("--no-merges")
    if max_commits and max_commits > 0:
        cmd.append(f"-n{max_commits}")
    cmd.extend([
        "--format=@@@%H\t%h %s",
        "-p",
        "--no-color",
        "--no-textconv",
        "--no-ext-diff",
        "--unified=0",
        "--diff-filter=AM",
    ])
    if incremental_from:
        cmd.append(f"{incremental_from}..{head_sha}")

    proc = subprocess.Popen(
        cmd,
        cwd=str(repo_root),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="ignore",
    )

    findings_by_key: Dict[Tuple[str, str], Dict[str, Any]] = {}
    head_secret_cache: Dict[str, Set[Tuple[str, str]]] = {}
    cur_commit = ""
    cur_sha = ""
    cur_file = ""
    commits_seen = 0

    def _head_secrets_for(rel_path: str) -> Set[Tuple[str, str]]:
        if rel_path in head_secret_cache:
            return head_secret_cache[rel_path]
        keys: Set[Tuple[str, str]] = set()
        disk = repo_root / rel_path
        if disk.exists() and disk.is_file():
            try:
                if disk.stat().st_size <= MAX_FILE_BYTES:
                    txt = disk.read_text(encoding="utf-8", errors="ignore")
                    for hh in scan_secrets_in_text(txt, rel_path):
                        keys.add((hh.get("rule_id", ""), hh.get("snippet", "")))
            except OSError:
                pass
        head_secret_cache[rel_path] = keys
        return keys

    assert proc.stdout is not None
    for raw_line in proc.stdout:
        line = raw_line.rstrip("\r\n")
        if line.startswith("@@@"):
            rest = line[3:]
            if "\t" in rest:
                cur_sha, cur_commit = rest.split("\t", 1)
            else:
                cur_sha, cur_commit = "", rest
            cur_commit = cur_commit.strip()[:80]
            commits_seen += 1
            cur_file = ""
            continue
        if line.startswith("+++ b/"):
            cur_file = line[6:].strip()
            continue
        if line.startswith("+") and not line.startswith("+++") and cur_file and not should_skip_path(cur_file):
            added = line[1:]
            # Cheap skip for very short or empty added lines
            if len(added) < 12:
                continue
            for h in scan_secrets_in_text(added, cur_file):
                # Hash line+rule one-way (NEVER store raw secret value)
                sec_hash = hashlib.sha256(f"{h.get('rule_id', '')}:{added.strip()}".encode("utf-8", errors="ignore")).hexdigest()[:24]
                dedup_key = (h.get("rule_id", ""), sec_hash)
                if dedup_key in findings_by_key:
                    findings_by_key[dedup_key]["occurrences"] += 1
                    continue
                in_head = (h.get("rule_id", ""), h.get("snippet", "")) in _head_secrets_for(cur_file)
                status_note = "STILL IN HEAD" if in_head else "deleted later, still in Git history"
                h["commit"] = cur_sha[:12] if cur_sha else cur_commit.split(" ", 1)[0]
                h["occurrences"] = 1
                h["still_in_head"] = in_head
                h["message"] = (
                    f"Committed in `{cur_commit}` ({status_note}): {h['message']} "
                    f"(Rotate credential AND rewrite history!)"
                )
                h["source"] = "git-history-secret"
                h["fingerprint"] = finding_fingerprint(h)
                findings_by_key[dedup_key] = h

    stderr_out = proc.stderr.read() if proc.stderr is not None else ""
    rc = proc.wait()
    if rc != 0:
        if store is not None:
            store.close()
        raise RuntimeError(f"git log failed (exit {rc}): {stderr_out.strip()}")

    if store is not None:
        # Only advance checkpoint on full (unbounded) non-shallow scans
        if head_sha and (not max_commits or max_commits <= 0) and not is_shallow:
            store.set_history_checkpoint(repo_key, head_sha)
        store.close()

    findings = list(findings_by_key.values())
    return {
        "mode": "history",
        "decision": decide_action(findings),
        "files_scanned": commits_seen,
        "findings": findings,
        "suppressed_count": 0,
        "unscanned": unscanned,
        "shallow_clone": is_shallow,
        "incremental_from": incremental_from,
        "unique_secrets": len(findings),
        "duration_s": round(time.perf_counter() - t0, 3),
    }


def collect_staged_targets(repo_root: Path) -> List[Tuple[str, bytes]]:
    """Read STAGED Git blobs (`git show :path`), NOT just files on disk."""
    out = _git_stdout(["diff", "--cached", "--name-only", "--diff-filter=ACMR"], cwd=repo_root)
    targets: List[Tuple[str, bytes]] = []
    for rel in out.splitlines():
        rel = rel.strip()
        if not rel or should_skip_path(rel):
            continue
        blob = _git_bytes(["show", f":{rel}"], cwd=repo_root)
        targets.append((rel, blob))
    return targets


def collect_range_targets(repo_root: Path, rev_range: str) -> List[Tuple[str, bytes]]:
    """Read files modified in `<base>..<head>` from the `<head>` revision."""
    out = _git_stdout(["diff", "--name-only", "--diff-filter=ACMR", rev_range], cwd=repo_root)
    head_ref = rev_range.split("..")[-1] or "HEAD"
    targets: List[Tuple[str, bytes]] = []
    for rel in out.splitlines():
        rel = rel.strip()
        if not rel or should_skip_path(rel):
            continue
        try:
            blob = _git_bytes(["show", f"{head_ref}:{rel}"], cwd=repo_root)
        except RuntimeError:
            disk = repo_root / rel
            if not disk.exists():
                continue
            blob = disk.read_bytes()
        targets.append((rel, blob))
    return targets


def collect_all_paths(repo_root: Path) -> List[Tuple[str, Path]]:
    """Enumerate repository files lazily (no eager full-file reads, handles >5 MB files)."""
    entries: List[Tuple[str, Path]] = []
    for dirpath, dirnames, filenames in os.walk(repo_root):
        dirnames[:] = [d for d in dirnames if not should_skip_path(f"{d}/placeholder")]
        for fn in filenames:
            full = Path(dirpath) / fn
            rel = str(full.relative_to(repo_root)).replace("\\", "/")
            if should_skip_path(rel):
                continue
            entries.append((rel, full))
    return entries


def collect_all_targets(repo_root: Path) -> List[Tuple[str, bytes]]:
    targets: List[Tuple[str, bytes]] = []
    for rel, full in collect_all_paths(repo_root):
        try:
            if full.stat().st_size > MAX_FILE_BYTES:
                continue
            targets.append((rel, full.read_bytes()))
        except OSError:
            continue
    return targets


def _scan_large_text_streaming(path: Path, rel_path: str) -> List[Dict[str, Any]]:
    """Stream-scan a >5 MB text/code file in 1 MB overlapping chunks with flat RAM."""
    findings: List[Dict[str, Any]] = []
    seen: Set[Tuple[str, int, str]] = set()
    for chunk_text, line_offset in iter_text_chunks(path):
        for hit in scan_secrets_in_text(chunk_text, rel_path):
            adj = dict(hit)
            adj["line"] = int(hit.get("line", 1)) + line_offset - 1
            key = (adj.get("rule_id", ""), adj["line"], adj.get("snippet", ""))
            if key not in seen:
                seen.add(key)
                findings.append(adj)
        for hit in _run_rule_engine(chunk_text, rel_path):
            adj = dict(hit)
            adj["line"] = int(hit.get("line", 1)) + line_offset - 1
            key = (adj.get("rule_id", ""), adj["line"], adj.get("snippet", ""))
            if key not in seen:
                seen.add(key)
                findings.append(adj)
    return findings


def _scan_text_deterministic(code: str, rel_path: str) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    out.extend(scan_secrets_in_text(code, rel_path))
    out.extend(run_gitleaks_if_available(code, rel_path))
    out.extend(scan_dependencies(code, rel_path))
    out.extend(_run_rule_engine(code, rel_path))
    return out


def _run_rule_engine(code: str, rel_path: str) -> List[Dict[str, Any]]:
    from ._bundled.hybrid_detection import rule_based_scan
    from ._bundled.scan_cache import matching_rule_categories
    from .secrets import redact_secret
    import re as _re

    ext = Path(rel_path).suffix.lower()
    # Skip prose/markup/CSS/notebook and IDE build-project XML files for code rules (secrets still run on all files!)
    if ext in {
        ".md", ".rst", ".adoc", ".html", ".htm", ".css", ".ipynb",
        ".vcxproj", ".filters", ".vcproj", ".sln", ".qpg", ".props",
    }:
        return []

    # Keyword gate: skip rule engine if no risky keywords exist in file
    if not matching_rule_categories(code) and not rel_path.lower().endswith(
        (".yaml", ".yml", ".tf", ".hcl", "dockerfile", ".txt", "package.json")
    ):
        return []

    raw_hits = rule_based_scan(code, filename=rel_path)
    out: List[Dict[str, Any]] = []
    for h in raw_hits:
        sev = str(h.get("severity", "LOW")).upper()
        cwe = str(h.get("cwe_id", "CWE-000"))
        snippet = str(h.get("content", ""))[:180]
        # Never expose plaintext hardcoded secrets from rule-engine hits
        if cwe == "CWE-312":
            snippet = _re.sub(
                r"""([=:]\s*["'])([^"']{6,})(["'])""",
                lambda m: f"{m.group(1)}{redact_secret(m.group(2))}{m.group(3)}",
                snippet,
            )
        action = "BLOCK" if sev == "CRITICAL" else "WARN"
        out.append({
            "rule_id": f"RULE-{cwe}",
            "cwe_id": cwe,
            "title": h.get("title", "Rule finding"),
            "severity": sev,
            "file": rel_path,
            "line": int(h.get("line", 1)),
            "snippet": snippet,
            "message": h.get("description", ""),
            "fix": h.get("fix") or get_fix_template(cwe),
            "source": "rule-engine",
            "action": action,
        })
    return out


def decide_action(findings: List[Dict[str, Any]]) -> str:
    """
    Decision policy:
      - BLOCK on confirmed secret patterns, Zip-Slip/symlink archive escapes, or CRITICAL rule hits.
      - WARN on HIGH/MEDIUM/model-only findings.
      - PASS otherwise.
    """
    if any(f.get("action") == "BLOCK" for f in findings):
        return "BLOCK"
    if any(f.get("action") == "WARN" for f in findings):
        return "WARN"
    return "PASS"


def run_scan(
    mode: str,
    repo_root: Path = Path("."),
    rev_range: Optional[str] = None,
    use_model: bool = False,
    smart_ml: bool = False,
    skip_tests: bool = False,
    skip_examples: bool = False,
    model_dir: Path = Path("models/qwen_v2_5_onnx"),
    db_path: Path = Path(".codeshield/history.sqlite"),
    time_limit_s: float = 0.0,
    strict_threshold: bool = False,
    triage: bool = False,
    triage_model_dir: Path = Path("models/fp_triage_v4_4_onnx"),
    triage_threshold: float = 0.425,
    triage_all_langs: bool = False,
    workers: int = 0,
    use_cache: bool = True,
    show_progress: bool = False,
    targets_override: Optional[List[Tuple[str, bytes]]] = None,
) -> Dict[str, Any]:
    t0 = time.perf_counter()
    deadline = (t0 + time_limit_s) if (time_limit_s and time_limit_s > 0) else None
    repo_root = repo_root.resolve()
    if not repo_root.exists():
        raise FileNotFoundError(f"Repository path does not exist: {repo_root}")
    store = LocalStore(db_path)
    suppressions = store.get_suppressions()

    # For `all` mode on disk, enumerate paths lazily so >5 MB files stream cleanly with flat RAM.
    lazy_paths: Optional[List[Tuple[str, Path]]] = None
    blob_targets: Optional[List[Tuple[str, bytes]]] = None
    if targets_override is not None:
        blob_targets = targets_override
    elif mode == "staged":
        blob_targets = collect_staged_targets(repo_root)
    elif mode == "range":
        if not rev_range:
            raise ValueError("--range <base>..<head> is required for range mode.")
        blob_targets = collect_range_targets(repo_root, rev_range)
    else:
        lazy_paths = collect_all_paths(repo_root)

    model: Optional[OfflineOnnxModel] = OfflineOnnxModel(model_dir, language="c_cpp") if use_model else None
    java_model: Optional[OfflineOnnxModel] = (
        OfflineOnnxModel(Path("models/qwen_v3_2_java_onnx"), language="java")
        if use_model and Path("models/qwen_v3_2_java_onnx/model_int8_wo.onnx").exists()
        else None
    )
    all_findings: List[Dict[str, Any]] = []
    unscanned: List[Dict[str, Any]] = []
    py_files_for_taint: Dict[str, str] = {}
    js_files_for_taint: Dict[str, str] = {}
    go_files_for_taint: Dict[str, str] = {}
    file_texts: Dict[str, str] = {}
    ml_candidates: List[Tuple[str, str, str]] = []  # (rel_path, ext, code)
    pending_text_work: List[Tuple[str, str, str]] = []  # (rel_path, ckey, code)
    cache_rows_to_save: List[Tuple[str, List[Dict[str, Any]], str]] = []
    files_scanned = 0
    cache_hits = 0
    streamed_large = 0
    suppressed_count = 0
    warned_whole_file = False

    def _timed_out() -> bool:
        return deadline is not None and time.perf_counter() >= deadline

    def _handle_binary(rel_path: str, ext: str, blob_or_prefix: bytes, disk_path: Optional[Path]) -> None:
        if ext in ARCHIVE_EXTS and blob_or_prefix.startswith(b"PK\x03\x04"):
            src = io.BytesIO(blob_or_prefix) if disk_path is None or len(blob_or_prefix) >= disk_path.stat().st_size else disk_path
            all_findings.extend(inspect_zip_safe(src, source_name=rel_path))
        elif ext in {".tar", ".tgz", ".gz"}:
            src = io.BytesIO(blob_or_prefix) if disk_path is None or len(blob_or_prefix) >= disk_path.stat().st_size else disk_path
            all_findings.extend(inspect_tar_safe(src, source_name=rel_path))
        else:
            opt = screen_binary_optional_tools(disk_path or (repo_root / rel_path))
            sig = detect_binary_signature(blob_or_prefix) or "binary"
            for alert in opt["alerts"]:
                all_findings.append({
                    "rule_id": "CS-BIN-MALWARE",
                    "cwe_id": "CWE-506",
                    "title": "Binary flagged by local scanner",
                    "severity": "CRITICAL",
                    "file": rel_path,
                    "line": 1,
                    "snippet": sig,
                    "message": alert,
                    "fix": "Remove suspicious binary from repository.",
                    "source": "binary-gate",
                    "action": "BLOCK",
                })
            unscanned.append({"file": rel_path, "reason": f"binary ({sig})"})

    raw_items: List[Tuple[str, Optional[bytes], Optional[Path]]] = (
        [(rel, None, full) for rel, full in lazy_paths]
        if lazy_paths is not None
        else [(rel, blob, None) for rel, blob in (blob_targets or [])]
    )
    total_items = len(raw_items)

    for idx, (rel_path, blob, disk_path) in enumerate(raw_items, 1):
        if skip_tests and _is_test_file(rel_path):
            continue
        if skip_examples and _has_dir_segment(rel_path, _EXAMPLE_DIRS):
            continue
        if _timed_out():
            unscanned.append({"file": rel_path, "reason": "timeout"})
            continue

        ext = Path(rel_path).suffix.lower()
        try:
            if disk_path is not None:
                fsize = disk_path.stat().st_size
                if fsize > MAX_FILE_BYTES:
                    with disk_path.open("rb") as fh:
                        prefix = fh.read(8192)
                    if detect_binary_signature(prefix) is not None:
                        _handle_binary(rel_path, ext, prefix, disk_path)
                    elif is_minified_text(prefix):
                        unscanned.append({"file": rel_path, "reason": f"minified ({fsize // (1024*1024)}MB)"})
                    else:
                        files_scanned += 1
                        streamed_large += 1
                        all_findings.extend(_scan_large_text_streaming(disk_path, rel_path))
                    continue
                blob = disk_path.read_bytes()
            elif blob is not None and len(blob) > MAX_FILE_BYTES:
                if detect_binary_signature(blob[:8192]) is not None:
                    _handle_binary(rel_path, ext, blob, None)
                elif is_minified_text(blob[:8192]):
                    unscanned.append({"file": rel_path, "reason": f"minified ({len(blob) // (1024*1024)}MB)"})
                else:
                    # Stream-scan in-memory >5 MB text blob via overlapping 1 MB slices
                    files_scanned += 1
                    streamed_large += 1
                    seen_mem: Set[Tuple[str, int, str]] = set()
                    carry = b""
                    line_off = 1
                    for pos in range(0, len(blob), 1024 * 1024):
                        raw_part = blob[pos:pos + 1024 * 1024]
                        txt = (carry + raw_part).decode("utf-8", errors="ignore")
                        adj_base = max(1, line_off - carry.decode("utf-8", errors="ignore").count("\n"))
                        for hit in scan_secrets_in_text(txt, rel_path) + _run_rule_engine(txt, rel_path):
                            adj = dict(hit)
                            adj["line"] = int(hit.get("line", 1)) + adj_base - 1
                            k = (adj.get("rule_id", ""), adj["line"], adj.get("snippet", ""))
                            if k not in seen_mem:
                                seen_mem.add(k)
                                all_findings.append(adj)
                        line_off += raw_part.decode("utf-8", errors="ignore").count("\n")
                        carry = (carry + raw_part)[-4096:]
                continue

            if blob is None:
                continue
            bin_sig = detect_binary_signature(blob)
            if bin_sig is not None:
                _handle_binary(rel_path, ext, blob, disk_path)
                continue

            code = blob.decode("utf-8", errors="ignore")
            file_texts[rel_path] = code
            files_scanned += 1
            if ext == ".py":
                py_files_for_taint[rel_path] = code
            elif ext in {".js", ".ts", ".mjs", ".cjs"}:
                js_files_for_taint[rel_path] = code
            elif ext == ".go":
                go_files_for_taint[rel_path] = code

            if model is not None and ext in {".c", ".cpp", ".cc", ".cxx", ".h", ".hpp"}:
                ml_candidates.append((rel_path, ext, code))
            elif java_model is not None and ext == ".java":
                ml_candidates.append((rel_path, ext, code))

            if use_cache:
                digest = hashlib.sha256(blob).hexdigest()
                ck_file = file_cache_key(rel_path, digest, RULES_VERSION)
                cached = store.get_cached_file_findings(ck_file)
                if cached is not None:
                    cache_hits += 1
                    all_findings.extend(cached)
                    continue
            else:
                ck_file = ""

            pending_text_work.append((rel_path, ck_file, code))
        except Exception as exc:
            unscanned.append({"file": rel_path, "reason": f"error: {exc}"})

        if show_progress and (idx % 200 == 0 or idx == total_items):
            print(f"[codeshield] queued {idx}/{total_items} files ({cache_hits} cached)...", file=sys.stderr, flush=True)

    # Default to 1 worker for regex-heavy CPU scans (avoids CPython GIL contention);
    # users can opt into `--workers N` for I/O-bound network drives or free-threaded Python.
    n_workers = workers if workers > 0 else 1
    if n_workers <= 1 or len(pending_text_work) <= 1:
        for idx, (rel_path, ck_file, code) in enumerate(pending_text_work, 1):
            if _timed_out():
                unscanned.append({"file": rel_path, "reason": "timeout"})
                continue
            try:
                f_hits = _scan_text_deterministic(code, rel_path)
                all_findings.extend(f_hits)
                if use_cache and ck_file:
                    cache_rows_to_save.append((ck_file, f_hits, RULES_VERSION))
            except Exception as exc:
                unscanned.append({"file": rel_path, "reason": f"error: {exc}"})
            if show_progress and (idx % 100 == 0 or idx == len(pending_text_work)):
                print(f"[codeshield] scanned {idx}/{len(pending_text_work)} files...", file=sys.stderr, flush=True)
    else:
        with ThreadPoolExecutor(max_workers=n_workers) as pool:
            futs = {
                pool.submit(_scan_text_deterministic, code, rel_path): (rel_path, ck_file)
                for rel_path, ck_file, code in pending_text_work
            }
            done = 0
            for fut in as_completed(futs):
                rel_path, ck_file = futs[fut]
                done += 1
                if _timed_out():
                    unscanned.append({"file": rel_path, "reason": "timeout"})
                    continue
                try:
                    f_hits = fut.result()
                    all_findings.extend(f_hits)
                    if use_cache and ck_file:
                        cache_rows_to_save.append((ck_file, f_hits, RULES_VERSION))
                except Exception as exc:
                    unscanned.append({"file": rel_path, "reason": f"error: {exc}"})
                if show_progress and (done % 100 == 0 or done == len(pending_text_work)):
                    print(f"[codeshield] scanned {done}/{len(pending_text_work)} files ({n_workers} workers)...", file=sys.stderr, flush=True)

    if use_cache and cache_rows_to_save:
        store.put_cached_file_findings_many(cache_rows_to_save)

    # 4. Optional offline ML models (C/C++ & Java via Tree-sitter, SQLite-cached!)
    for rel_path, ext, code in ml_candidates:
        if _timed_out():
            unscanned.append({"file": rel_path, "reason": "timeout"})
            continue
        if model is not None and ext in {".c", ".cpp", ".cc", ".cxx", ".h", ".hpp"}:
            if model.ensure_loaded():
                from ._bundled.parser_treesitter import parse_functions_from_code
                funcs = parse_functions_from_code(code, file_path=rel_path)
                thresh = model.strict_threshold if strict_threshold else model.warn_threshold
                for fn in funcs:
                    if not fn.parsed_by_ast and not warned_whole_file:
                        print(
                            "[codeshield] warning: tree-sitter C/C++ parser unavailable or found no functions; "
                            "falling back to whole-file ML scoring. Install tree-sitter, tree-sitter-c, tree-sitter-cpp.",
                            file=sys.stderr,
                        )
                        warned_whole_file = True
                    if smart_ml and not any(kw in fn.code.lower() for kw in _ML_RISK_KEYWORDS_CPP):
                        continue
                    if _timed_out():
                        unscanned.append({"file": f"{rel_path}:{fn.start_line}", "reason": "timeout"})
                        break
                    ck = cache_key(fn.code, DEFAULT_MODEL_VERSION, RULES_VERSION)
                    score = store.get_cached_score(ck)
                    if score is None:
                        pred = model.score_function(fn.code)
                        score = float(pred["score"])
                        store.put_cached_score(ck, score, DEFAULT_MODEL_VERSION)
                    if score >= thresh:
                        all_findings.append({
                            "rule_id": "ML-QWEN-V2.4",
                            "cwe_id": "CWE-ML",
                            "title": f"ML risk warning in `{fn.func_name}` (score={score:.2f})",
                            "severity": "MEDIUM" if score < model.strict_threshold else "HIGH",
                            "file": rel_path,
                            "line": fn.start_line,
                            "snippet": f"function {fn.func_name} (lines {fn.start_line}-{fn.end_line})",
                            "message": f"Offline Qwen2.5-Coder INT8 scored {score:.3f} >= {thresh:.3f} (calibrated T={model.temperature}).",
                            "fix": "Manually inspect data flow in this function for memory safety or input handling issues.",
                            "source": "ml-onnx-int8",
                            "action": "WARN",
                        })
            else:
                unscanned.append({"file": rel_path, "reason": f"model unavailable: {model.load_error}"})

        if java_model is not None and ext == ".java":
            if java_model.ensure_loaded():
                from ._bundled.parser_treesitter import parse_functions_from_code
                funcs = parse_functions_from_code(code, file_path=rel_path, language="java")
                thresh = java_model.strict_threshold if strict_threshold else java_model.warn_threshold
                for fn in funcs:
                    if not fn.parsed_by_ast and not warned_whole_file:
                        print(
                            "[codeshield] warning: tree-sitter Java parser unavailable or found no methods; "
                            "falling back to whole-file ML scoring. Install tree-sitter-java.",
                            file=sys.stderr,
                        )
                        warned_whole_file = True
                    if smart_ml and not any(kw in fn.code.lower() for kw in _ML_RISK_KEYWORDS_JAVA):
                        continue
                    if _timed_out():
                        unscanned.append({"file": f"{rel_path}:{fn.start_line}", "reason": "timeout"})
                        break
                    ck = cache_key(fn.code, JAVA_MODEL_VERSION, RULES_VERSION)
                    score = store.get_cached_score(ck)
                    if score is None:
                        pred = java_model.score_function(fn.code)
                        score = float(pred["score"])
                        store.put_cached_score(ck, score, JAVA_MODEL_VERSION)
                    if score >= thresh:
                        all_findings.append({
                            "rule_id": "ML-QWEN-V3.2-JAVA",
                            "cwe_id": "CWE-ML",
                            "title": f"Java ML risk warning in `{fn.func_name}` (score={score:.2f})",
                            "severity": "MEDIUM" if score < java_model.strict_threshold else "HIGH",
                            "file": rel_path,
                            "line": fn.start_line,
                            "snippet": f"method {fn.func_name} (lines {fn.start_line}-{fn.end_line})",
                            "message": f"Offline Qwen2.5-Coder Java INT8 scored {score:.3f} >= {thresh:.3f} (calibrated T={java_model.temperature}).",
                            "fix": "Manually inspect input validation, SQL/command construction, deserialization, and authorization in this Java method.",
                            "source": "ml-onnx-int8-java",
                            "action": "WARN",
                        })
            else:
                unscanned.append({"file": rel_path, "reason": f"java model unavailable: {java_model.load_error}"})

    # 5. Cross-file & intra-file (`--file`) Python, JS/TS, and Go taint analysis
    if len(py_files_for_taint) >= 1 and mode in ("range", "all", "file"):
        from .taint_python import analyze_python_files
        taint_res = analyze_python_files(py_files_for_taint)
        all_findings.extend(taint_res["findings"])
    if len(js_files_for_taint) >= 1 and mode in ("range", "all", "file"):
        from .taint_js import analyze_js_files
        js_taint_res = analyze_js_files(js_files_for_taint)
        all_findings.extend(js_taint_res["findings"])
    if len(go_files_for_taint) >= 1 and mode in ("range", "all", "file"):
        from .taint_go import analyze_go_files
        go_taint_res = analyze_go_files(go_files_for_taint)
        all_findings.extend(go_taint_res["findings"])

    # Attach fingerprints, dedup manifest+lockfile OSV hits, and filter suppressions
    active_findings: List[Dict[str, Any]] = []
    seen_osv: Set[Tuple[str, str]] = set()
    for f in all_findings:
        if f.get("source") == "offline-osv":
            osv_key = (f.get("rule_id", ""), f.get("title", ""))
            if osv_key in seen_osv:
                continue
            seen_osv.add(osv_key)
        fp = finding_fingerprint(f)
        f["fingerprint"] = fp
        src_text = file_texts.get(f.get("file", ""), "")
        if fp in suppressions or (src_text and _is_inline_suppressed(src_text, int(f.get("line", 1)))):
            suppressed_count += 1
            continue
        active_findings.append(f)

    # 6. Optional FP-triage reranker on ACTIVE rule-engine hits (after suppression filter
    #    so suppressed findings never waste CPU; never downgrades secrets/archives/deps)
    if triage:
        from .triage import FpTriageReranker
        reranker = FpTriageReranker(model_dir=triage_model_dir, threshold=triage_threshold)
        if reranker.ensure_loaded():
            active_findings = reranker.rerank_findings(active_findings, file_texts, all_langs=triage_all_langs)
        else:
            print(f"[codeshield] warning: --triage skipped ({reranker.load_error})", file=sys.stderr)

    # Sort BLOCK first, then by severity
    sev_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
    active_findings.sort(key=lambda f: (0 if f["action"] == "BLOCK" else 1, sev_order.get(f["severity"], 4)))

    result = {
        "mode": mode,
        "decision": decide_action(active_findings),
        "files_scanned": files_scanned,
        "cache_hits": cache_hits,
        "streamed_large_files": streamed_large,
        "findings": active_findings,
        "suppressed_count": suppressed_count,
        "unscanned": unscanned,
        "duration_s": round(time.perf_counter() - t0, 3),
    }
    store.record_scan(result)
    store.close()
    return result
