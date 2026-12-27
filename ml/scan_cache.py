"""
Fast Offline Scan Primitives for CodeShield v2.5
================================================
Provides reusable helpers for laptop-speed offline scanning:
  1. ScanCache: SQLite hash cache keyed by sha256(code + model_version + rules_version).
  2. keyword_filter_rules: runs rule packs only when their trigger keywords appear in code.
  3. run_functions_with_timeout: scans functions within a wall-clock budget and
     explicitly reports any functions left unscanned.
"""

import hashlib
import sqlite3
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple


def compute_cache_key(code: str, model_version: str, rules_version: str) -> str:
    payload = f"{model_version}\n{rules_version}\n{code}".encode("utf-8", errors="ignore")
    return hashlib.sha256(payload).hexdigest()


class ScanCache:
    """Persistent SQLite cache mapping code+version hashes to scan results."""

    def __init__(self, db_path: Path = Path(".codeshield_cache.sqlite")):
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(self.db_path))
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS scan_cache (
                cache_key TEXT PRIMARY KEY,
                score REAL NOT NULL,
                risk_level TEXT NOT NULL,
                created_at REAL NOT NULL
            )
            """
        )
        self._conn.commit()

    def get(self, key: str) -> Optional[Dict[str, Any]]:
        row = self._conn.execute(
            "SELECT score, risk_level FROM scan_cache WHERE cache_key = ?", (key,)
        ).fetchone()
        if row is None:
            return None
        return {"score": float(row[0]), "risk_level": row[1], "cached": True}

    def put(self, key: str, score: float, risk_level: str) -> None:
        self._conn.execute(
            "INSERT OR REPLACE INTO scan_cache (cache_key, score, risk_level, created_at) VALUES (?, ?, ?, ?)",
            (key, float(score), risk_level, time.time()),
        )
        self._conn.commit()

    def close(self) -> None:
        self._conn.close()


# Trigger keywords per rule category — skip regexes if no trigger keyword appears.
RULE_KEYWORDS: Dict[str, Tuple[str, ...]] = {
    "sql_injection": ("select", "insert", "update", "delete", "execute", "query", "sqlcommand", "sqlx::", "rusqlite"),
    "command_injection": ("os.system", "subprocess", "popen", "exec", "shell_exec", "runtime.getruntime", "processbuilder", "system(", "command::new"),
    "code_injection": ("eval(", "exec(", "assert(", "constantize", "literal_eval"),
    "deserialization": ("pickle", "yaml.load", "marshal", "binaryformatter", "objectinputstream", "joblib"),
    "buffer_overflow": ("strcpy", "strcat", "gets(", "sprintf", "scanf", "vsprintf", "wcscpy", "wcscat", "memcpy", "memmove"),
    "memory_safety": ("malloc", "calloc", "realloc", "free(", "unsafe", "transmute", "from_raw_parts", "set_len", "get_unchecked"),
    "format_string": ("printf", "fprintf", "syslog"),
    "secrets": ("password", "passwd", "api_key", "apikey", "secret", "token", "private_key", "client_secret"),
    "jwt": ("jwt", "alg", "verify"),
    "xxe": ("xml", "minidom", "lxml", "domparser", "documentbuilder", "saxparser"),
    "ssrf": ("fetch(", "requests.", "urllib", "http.get", "axios", "http.newrequest"),
    "xss_tls": ("template.html", "insecureskipverify", "danger_accept_invalid_certs", "md5", "sha1"),
    "authz_idor": ("@preauthorize", "@deletemapping", "@putmapping", "@patchmapping", ".delete(", ".put(", ".patch(", "@app.delete", "@router.delete", "@app.put", "@router.put", "@query(", "jdbctemplate"),
    "cors_proto_redos": ("access-control-allow-origin", "allow_origins", "__proto__", "constructor", "prototype", "re.compile", "new regexp", "object.assign"),
    "path_traversal": ("../", "..\\"),
    "iac_k8s": ("privileged", "hostnetwork", "hostpid", "hostipc", "docker.sock", "runasuser", "allowprivilegeescalation"),
}


def matching_rule_categories(code: str) -> List[str]:
    """Return only rule categories whose trigger keywords actually appear in `code`."""
    lower = code.lower()
    matched = []
    for cat, keywords in RULE_KEYWORDS.items():
        if any(kw in lower for kw in keywords):
            matched.append(cat)
    return matched


def run_functions_with_timeout(
    items: List[Dict[str, Any]],
    score_fn: Callable[[str], float],
    time_limit_s: float = 30.0,
    cache: Optional[ScanCache] = None,
    model_version: str = "qwen-v2.4.2-int8",
    rules_version: str = "rules-v2",
) -> Dict[str, Any]:
    """
    Scan items until `time_limit_s` is reached. Explicitly reports every item
    left unscanned so a timeout never silently masquerades as a clean scan.
    """
    t0 = time.perf_counter()
    results: List[Dict[str, Any]] = []
    unscanned: List[Dict[str, Any]] = []
    cache_hits = 0

    for item in items:
        elapsed = time.perf_counter() - t0
        if elapsed >= time_limit_s:
            unscanned.append({"file": item.get("file", "<unknown>"), "name": item.get("name", "<unknown>"), "reason": "timeout"})
            continue

        code = item.get("code", "")
        key = compute_cache_key(code, model_version, rules_version)
        cached = cache.get(key) if cache is not None else None
        if cached is not None:
            cache_hits += 1
            results.append({**item, "score": cached["score"], "cached": True})
            continue

        score = float(score_fn(code))
        if cache is not None:
            risk = "HIGH" if score >= 0.82 else ("MEDIUM" if score >= 0.745 else "LOW")
            cache.put(key, score, risk)
        results.append({**item, "score": score, "cached": False})

    return {
        "scanned": results,
        "unscanned": unscanned,
        "cache_hits": cache_hits,
        "elapsed_s": round(time.perf_counter() - t0, 3),
        "timed_out": len(unscanned) > 0,
    }
