"""
Dual SQLAlchemy Storage Adapter (CodeShield v5.2)
=================================================
Replaces the need to run three databases by unifying relational scan/job records
on SQLAlchemy 2.x:
  - **Production Web:** set `DATABASE_URL=postgresql+psycopg2://...` (Neon / Supabase / Fly Postgres)
  - **Local / Single-box:** defaults to local SQLite (`sqlite:///...`) with zero setup!
"""

import json
import os
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from sqlalchemy import Column, DateTime, Float, Integer, String, Text, create_engine, select
from sqlalchemy.orm import declarative_base, sessionmaker

Base = declarative_base()


class ScanRecord(Base):
    __tablename__ = "scan_records"

    id = Column(Integer, primary_key=True, autoincrement=True)
    scan_id = Column(String(64), unique=True, index=True, nullable=False)
    repository = Column(String(255), index=True, nullable=True)
    decision = Column(String(16), nullable=True)
    risk_score = Column(Float, default=0.0)
    user_email = Column(String(255), index=True, nullable=True)
    payload_json = Column(Text, nullable=False)
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False)


class ScanStorage:
    def __init__(self, database_url: Optional[str] = None):
        raw_url = (database_url or os.getenv("DATABASE_URL") or os.getenv("POSTGRES_DSN") or "").strip()
        if not raw_url:
            raw_url = "sqlite:///.codeshield/web_history.sqlite"
        if raw_url.startswith("postgres://"):
            raw_url = raw_url.replace("postgres://", "postgresql+psycopg2://", 1)
        elif raw_url.startswith("postgresql://"):
            raw_url = raw_url.replace("postgresql://", "postgresql+psycopg2://", 1)

        self.url = raw_url
        connect_args = {"check_same_thread": False} if raw_url.startswith("sqlite:") else {}
        if raw_url.startswith("sqlite:///") and raw_url != "sqlite:///:memory:":
            from pathlib import Path
            db_file = Path(raw_url[len("sqlite:///"):])
            db_file.parent.mkdir(parents=True, exist_ok=True)

        self.engine = create_engine(raw_url, future=True, connect_args=connect_args)
        Base.metadata.create_all(self.engine)
        self._Session = sessionmaker(bind=self.engine, expire_on_commit=False, future=True)

    @property
    def dialect(self) -> str:
        return self.engine.dialect.name

    def save_scan(self, scan_result: Dict[str, Any]) -> str:
        scan_id = str(scan_result["scan_id"])
        rec = ScanRecord(
            scan_id=scan_id,
            repository=scan_result.get("repository"),
            decision=scan_result.get("decision"),
            risk_score=float(scan_result.get("overall_risk_score") or scan_result.get("risk_score") or 0.0),
            user_email=scan_result.get("user_email"),
            payload_json=json.dumps(scan_result, default=str),
        )
        with self._Session() as sess:
            sess.merge(rec)
            sess.commit()
        return scan_id

    def get_scan(self, scan_id: str) -> Optional[Dict[str, Any]]:
        with self._Session() as sess:
            row = sess.execute(select(ScanRecord).where(ScanRecord.scan_id == scan_id)).scalar_one_or_none()
            return json.loads(row.payload_json) if row else None

    def list_recent(self, limit: int = 20, user_email: Optional[str] = None) -> List[Dict[str, Any]]:
        stmt = select(ScanRecord).order_by(ScanRecord.id.desc()).limit(max(1, min(limit, 100)))
        if user_email:
            stmt = stmt.where(ScanRecord.user_email == user_email)
        with self._Session() as sess:
            rows = sess.execute(stmt).scalars().all()
            return [json.loads(r.payload_json) for r in rows]

    def close(self) -> None:
        self.engine.dispose()
