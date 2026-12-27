"""
Async Scan Job Queue (CodeShield v5.2)
======================================
Decouples long-running `/scan/repository` scans from HTTP request threads:
  - Client sends `POST /scan/repository/async` -> immediately receives `{"job_id", "status": "queued"}`.
  - Client polls `GET /jobs/{job_id}` until `status` is `"completed"` or `"failed"`.
  - Bounded `ThreadPoolExecutor` caps concurrent scans (`CODESHIELD_MAX_CONCURRENT_SCANS`, default 2)
    so RAM stays predictable on small Fly.io / VPS containers.
  - Optional Redis backing (`REDIS_URL`) shares job state across replicas; falls back cleanly
    to an in-memory TTL store when `REDIS_URL` is unset.
"""

import json
import os
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from typing import Any, Callable, Dict, Optional


class JobManager:
    def __init__(
        self,
        max_workers: Optional[int] = None,
        redis_url: Optional[str] = None,
        ttl_seconds: int = 3600,
    ):
        workers = max_workers if max_workers is not None else int(os.getenv("CODESHIELD_MAX_CONCURRENT_SCANS", "2"))
        self.max_workers = max(1, workers)
        self.ttl_seconds = int(ttl_seconds)
        self._executor = ThreadPoolExecutor(max_workers=self.max_workers, thread_name_prefix="codeshield-job")
        self._lock = threading.Lock()
        self._jobs: Dict[str, Dict[str, Any]] = {}
        self._redis = None
        url = (redis_url if redis_url is not None else os.getenv("REDIS_URL", "")).strip()
        if url:
            try:
                import redis
                self._redis = redis.from_url(url, decode_responses=True, socket_connect_timeout=2)
                self._redis.ping()
            except Exception as exc:
                print(f"[JOBS] Redis unavailable ({exc}); falling back to in-memory job store.")
                self._redis = None

    @property
    def backend_name(self) -> str:
        return "redis" if self._redis is not None else "memory"

    def _save(self, job_id: str, record: Dict[str, Any]) -> None:
        if self._redis is not None:
            self._redis.setex(f"codeshield:job:{job_id}", self.ttl_seconds, json.dumps(record))
            return
        with self._lock:
            self._prune_locked()
            self._jobs[job_id] = record

    def _prune_locked(self) -> None:
        cutoff = time.time() - self.ttl_seconds
        expired = [k for k, v in self._jobs.items() if v.get("_created_ts", 0) < cutoff]
        for k in expired:
            self._jobs.pop(k, None)

    def submit(self, fn: Callable[[], Dict[str, Any]], meta: Optional[Dict[str, Any]] = None) -> str:
        job_id = str(uuid.uuid4())
        now_iso = datetime.now(timezone.utc).isoformat()
        record: Dict[str, Any] = {
            "job_id": job_id,
            "status": "queued",
            "created_at": now_iso,
            "updated_at": now_iso,
            "meta": meta or {},
            "result": None,
            "error": None,
            "_created_ts": time.time(),
        }
        self._save(job_id, record)

        def _runner() -> None:
            rec = dict(record)
            rec["status"] = "running"
            rec["updated_at"] = datetime.now(timezone.utc).isoformat()
            self._save(job_id, rec)
            try:
                res = fn()
                rec["status"] = "completed"
                rec["result"] = res
                rec["error"] = None
            except Exception as exc:
                rec["status"] = "failed"
                rec["error"] = str(exc)
            rec["updated_at"] = datetime.now(timezone.utc).isoformat()
            self._save(job_id, rec)

        self._executor.submit(_runner)
        return job_id

    def get(self, job_id: str) -> Optional[Dict[str, Any]]:
        if self._redis is not None:
            raw = self._redis.get(f"codeshield:job:{job_id}")
            return json.loads(raw) if raw else None
        with self._lock:
            self._prune_locked()
            rec = self._jobs.get(job_id)
            if rec is None:
                return None
            return {k: v for k, v in rec.items() if k != "_created_ts"}

    def shutdown(self, wait: bool = False) -> None:
        self._executor.shutdown(wait=wait)
