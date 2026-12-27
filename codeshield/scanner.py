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

import io
import os
import subprocess
import sys
import time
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
_TEST_DIRS = {"test", "tests", "__tests__", "spec"}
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


def _is_inline_suppressed(code: str, line_no: int) -> bool:
    lines = code.splitlines()
    for idx in (line_no - 1, line_no - 2):
        if 0 <= idx < len(lines):
            if "codeshield: ignore" in lines[idx].lower() or "codeshield:ignore" in lines[idx].lower():
                return True
    return False
from .model_onnx import OfflineOnnxModel
from .secrets import run_gitleaks_if_available, scan_secrets_in_text
from .store import LocalStore, cache_key, finding_fingerprint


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


def scan_git_history_secrets(repo_root: Path, max_commits: int = 100) -> Dict[str, Any]:
    """
    Scan added lines across the last `max_commits` Git commits for leaked secrets
    (catches leaks from previous pushes or bypassed `--no-verify` commits, even if
    deleted in a later commit!). Values are ALWAYS redacted.
    """
    t0 = time.perf_counter()
    raw = _git_stdout(
        ["log", f"-n{max_commits}", "--format=@@@%h %s", "-p", "--no-color", "--unified=0"],
        cwd=repo_root,
    )
    findings: List[Dict[str, Any]] = []
    seen = set()
    cur_commit = ""
    cur_file = ""
    commits_seen = 0
    for line in raw.splitlines():
        if line.startswith("@@@"):
            cur_commit = line[3:].strip()[:80]
            commits_seen += 1
            cur_file = ""
            continue
        if line.startswith("+++ b/"):
            cur_file = line[6:].strip()
            continue
        if line.startswith("+") and not line.startswith("+++") and cur_file and not should_skip_path(cur_file):
            added = line[1:]
            for h in scan_secrets_in_text(added, cur_file):
                key = (cur_file, h.get("rule_id", ""), h.get("snippet", ""))
                if key in seen:
                    continue
                seen.add(key)
                h["message"] = f"Previously committed in `{cur_commit}`: {h['message']} (Rotate credential AND rewrite history!)"
                h["source"] = "git-history-secret"
                h["fingerprint"] = finding_fingerprint(h)
                findings.append(h)
    return {
        "mode": "history",
        "decision": decide_action(findings),
        "files_scanned": commits_seen,
        "findings": findings,
        "suppressed_count": 0,
        "unscanned": [],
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


def collect_all_targets(repo_root: Path) -> List[Tuple[str, bytes]]:
    targets: List[Tuple[str, bytes]] = []
    for dirpath, dirnames, filenames in os.walk(repo_root):
        dirnames[:] = [d for d in dirnames if not should_skip_path(f"{d}/placeholder")]
        for fn in filenames:
            full = Path(dirpath) / fn
            rel = str(full.relative_to(repo_root)).replace("\\", "/")
            if should_skip_path(rel):
                continue
            try:
                if full.stat().st_size > MAX_FILE_BYTES:
                    continue
                targets.append((rel, full.read_bytes()))
            except OSError:
                continue
    return targets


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
    time_limit_s: float = 120.0,
    strict_threshold: bool = False,
    triage: bool = False,
    triage_model_dir: Path = Path("models/fp_triage_v4_4_onnx"),
    triage_threshold: float = 0.425,
    triage_all_langs: bool = False,
    targets_override: Optional[List[Tuple[str, bytes]]] = None,
) -> Dict[str, Any]:
    t0 = time.perf_counter()
    repo_root = repo_root.resolve()
    if not repo_root.exists():
        raise FileNotFoundError(f"Repository path does not exist: {repo_root}")
    store = LocalStore(db_path)
    suppressions = store.get_suppressions()

    if targets_override is not None:
        targets = targets_override
    elif mode == "staged":
        targets = collect_staged_targets(repo_root)
    elif mode == "range":
        if not rev_range:
            raise ValueError("--range <base>..<head> is required for range mode.")
        targets = collect_range_targets(repo_root, rev_range)
    else:
        targets = collect_all_targets(repo_root)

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
    files_scanned = 0
    suppressed_count = 0
    warned_whole_file = False

    for rel_path, blob in targets:
        if skip_tests and _has_dir_segment(rel_path, _TEST_DIRS):
            continue
        if skip_examples and _has_dir_segment(rel_path, _EXAMPLE_DIRS):
            continue
        if time.perf_counter() - t0 >= time_limit_s:
            unscanned.append({"file": rel_path, "reason": "timeout"})
            continue

        if len(blob) > MAX_FILE_BYTES:
            unscanned.append({"file": rel_path, "reason": f"exceeds {MAX_FILE_BYTES // (1024*1024)}MB limit"})
            continue

        ext = Path(rel_path).suffix.lower()
        bin_sig = detect_binary_signature(blob)
        if bin_sig is not None:
            if ext in ARCHIVE_EXTS and blob.startswith(b"PK\x03\x04"):
                all_findings.extend(inspect_zip_safe(io.BytesIO(blob), source_name=rel_path))
            elif ext in {".tar", ".tgz", ".gz"}:
                all_findings.extend(inspect_tar_safe(io.BytesIO(blob), source_name=rel_path))
            else:
                # Flag binary, optionally run local ClamAV / YARA (never execute!)
                opt = screen_binary_optional_tools(repo_root / rel_path)
                for alert in opt["alerts"]:
                    all_findings.append({
                        "rule_id": "CS-BIN-MALWARE",
                        "cwe_id": "CWE-506",
                        "title": "Binary flagged by local scanner",
                        "severity": "CRITICAL",
                        "file": rel_path,
                        "line": 1,
                        "snippet": bin_sig,
                        "message": alert,
                        "fix": "Remove suspicious binary from repository.",
                        "source": "binary-gate",
                        "action": "BLOCK",
                    })
                unscanned.append({"file": rel_path, "reason": f"binary ({bin_sig})"})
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

        # 1. Secrets (built-in redacted + optional local gitleaks)
        all_findings.extend(scan_secrets_in_text(code, rel_path))
        all_findings.extend(run_gitleaks_if_available(code, rel_path))

        # 2. Dependencies (requirements.txt, package.json)
        all_findings.extend(scan_dependencies(code, rel_path))

        # 3. Keyword-gated deterministic rules
        all_findings.extend(_run_rule_engine(code, rel_path))

        # 4. Optional offline ML model (C/C++ functions via Tree-sitter, cached!)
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
                    if time.perf_counter() - t0 >= time_limit_s:
                        unscanned.append({"file": f"{rel_path}:{fn.start_line}", "reason": "timeout"})
                        break
                    ck = cache_key(fn.code, DEFAULT_MODEL_VERSION, RULES_VERSION)
                    score = store.get_cached_score(ck)
                    if score is None:
                        pred = model.score_function(fn.code)
                        score = float(pred["score"])
                        store.put_cached_score(ck, score, DEFAULT_MODEL_VERSION)
                    if score >= thresh:
                        # Model-only findings ALWAYS warn (never block alone per plan.md)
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

        # 4b. Optional offline Java ML model (method-level via tree-sitter-java)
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
                    if time.perf_counter() - t0 >= time_limit_s:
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
        "findings": active_findings,
        "suppressed_count": suppressed_count,
        "unscanned": unscanned,
        "duration_s": round(time.perf_counter() - t0, 3),
    }
    store.record_scan(result)
    store.close()
    return result
