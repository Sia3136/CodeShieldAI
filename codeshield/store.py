"""
Offline SQLite History, Cache & Suppression Store (CodeShield v2.6)
===================================================================
All scan history, score caches, and false-alarm suppressions stay locally in
SQLite (`.codeshield/history.sqlite`) — no MongoDB Atlas, no telemetry.
"""

import hashlib
import json
import sqlite3
import time
from pathlib import Path
from typing import Any, Dict, List, Optional


def finding_fingerprint(finding: Dict[str, Any]) -> str:
    """Stable short fingerprint for suppressing a specific false alarm."""
    raw = f"{finding.get('file', '')}|{finding.get('rule_id', '')}|{finding.get('cwe_id', '')}|{finding.get('line', 0)}"
    return hashlib.sha256(raw.encode("utf-8", errors="ignore")).hexdigest()[:16]


def cache_key(code: str, model_version: str, rules_version: str) -> str:
    payload = f"{model_version}\n{rules_version}\n{code}".encode("utf-8", errors="ignore")
    return hashlib.sha256(payload).hexdigest()


def file_cache_key(rel_path: str, file_sha256: str, rules_version: str) -> str:
    """Content-addressed cache key for deterministic per-file rules/secrets/deps."""
    raw = f"file-v5.3\n{rules_version}\n{rel_path}\n{file_sha256}".encode("utf-8", errors="ignore")
    return hashlib.sha256(raw).hexdigest()


class LocalStore:
    def __init__(self, db_path: Path = Path(".codeshield/history.sqlite")):
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(self.db_path))
        self._init_schema()

    def _init_schema(self) -> None:
        self._conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                created_at REAL NOT NULL,
                mode TEXT NOT NULL,
                decision TEXT NOT NULL,
                files_scanned INTEGER NOT NULL,
                findings_count INTEGER NOT NULL,
                suppressed_count INTEGER NOT NULL,
                unscanned_count INTEGER NOT NULL,
                duration_s REAL NOT NULL,
                summary_json TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS model_cache (
                key TEXT PRIMARY KEY,
                score REAL NOT NULL,
                model_version TEXT NOT NULL,
                created_at REAL NOT NULL
            );
            CREATE TABLE IF NOT EXISTS suppressions (
                fingerprint TEXT PRIMARY KEY,
                reason TEXT NOT NULL,
                created_at REAL NOT NULL
            );
            CREATE TABLE IF NOT EXISTS file_scan_cache (
                key TEXT PRIMARY KEY,
                findings_json TEXT NOT NULL,
                rules_version TEXT NOT NULL,
                created_at REAL NOT NULL
            );
            CREATE TABLE IF NOT EXISTS history_scan_state (
                repo_key TEXT PRIMARY KEY,
                last_commit TEXT NOT NULL,
                updated_at REAL NOT NULL
            );
            """
        )
        self._conn.commit()

    def get_history_checkpoint(self, repo_key: str) -> Optional[str]:
        row = self._conn.execute(
            "SELECT last_commit FROM history_scan_state WHERE repo_key = ?", (repo_key,)
        ).fetchone()
        return str(row[0]) if row else None

    def set_history_checkpoint(self, repo_key: str, commit_sha: str) -> None:
        self._conn.execute(
            "INSERT OR REPLACE INTO history_scan_state (repo_key, last_commit, updated_at) VALUES (?, ?, ?)",
            (repo_key, commit_sha, time.time()),
        )
        self._conn.commit()

    def get_cached_file_findings(self, key: str) -> Optional[List[Dict[str, Any]]]:
        row = self._conn.execute("SELECT findings_json FROM file_scan_cache WHERE key = ?", (key,)).fetchone()
        if not row:
            return None
        try:
            return json.loads(row[0])
        except Exception:
            return None

    def put_cached_file_findings(self, key: str, findings: List[Dict[str, Any]], rules_version: str) -> None:
        self._conn.execute(
            "INSERT OR REPLACE INTO file_scan_cache (key, findings_json, rules_version, created_at) VALUES (?, ?, ?, ?)",
            (key, json.dumps(findings, ensure_ascii=False), rules_version, time.time()),
        )
        self._conn.commit()

    def put_cached_file_findings_many(self, rows: List[tuple]) -> None:
        if not rows:
            return
        now = time.time()
        self._conn.executemany(
            "INSERT OR REPLACE INTO file_scan_cache (key, findings_json, rules_version, created_at) VALUES (?, ?, ?, ?)",
            [(k, json.dumps(fs, ensure_ascii=False), rv, now) for k, fs, rv in rows],
        )
        self._conn.commit()

    def get_cached_score(self, key: str) -> Optional[float]:
        row = self._conn.execute("SELECT score FROM model_cache WHERE key = ?", (key,)).fetchone()
        return float(row[0]) if row else None

    def put_cached_score(self, key: str, score: float, model_version: str) -> None:
        self._conn.execute(
            "INSERT OR REPLACE INTO model_cache (key, score, model_version, created_at) VALUES (?, ?, ?, ?)",
            (key, float(score), model_version, time.time()),
        )
        self._conn.commit()

    def add_suppression(self, fingerprint: str, reason: str) -> None:
        reason = (reason or "").strip()
        if not reason:
            raise ValueError("A written reason is required to suppress a finding.")
        self._conn.execute(
            "INSERT OR REPLACE INTO suppressions (fingerprint, reason, created_at) VALUES (?, ?, ?)",
            (fingerprint.strip(), reason, time.time()),
        )
        self._conn.commit()

    def get_suppressions(self) -> Dict[str, str]:
        rows = self._conn.execute("SELECT fingerprint, reason FROM suppressions").fetchall()
        return {r[0]: r[1] for r in rows}

    def record_scan(self, result: Dict[str, Any]) -> int:
        cur = self._conn.execute(
            """
            INSERT INTO scans (created_at, mode, decision, files_scanned, findings_count, suppressed_count, unscanned_count, duration_s, summary_json)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                time.time(),
                result.get("mode", "unknown"),
                result.get("decision", "PASS"),
                int(result.get("files_scanned", 0)),
                len(result.get("findings", [])),
                int(result.get("suppressed_count", 0)),
                len(result.get("unscanned", [])),
                float(result.get("duration_s", 0.0)),
                json.dumps(result, ensure_ascii=False),
            ),
        )
        self._conn.commit()
        return int(cur.lastrowid)

    def list_history(self, limit: int = 20) -> List[Dict[str, Any]]:
        rows = self._conn.execute(
            "SELECT id, created_at, mode, decision, files_scanned, findings_count, suppressed_count, unscanned_count, duration_s "
            "FROM scans ORDER BY id DESC LIMIT ?",
            (limit,),
        ).fetchall()
        return [
            {
                "id": r[0], "created_at": r[1], "mode": r[2], "decision": r[3],
                "files_scanned": r[4], "findings_count": r[5],
                "suppressed_count": r[6], "unscanned_count": r[7], "duration_s": r[8],
            }
            for r in rows
        ]

    def close(self) -> None:
        self._conn.close()
