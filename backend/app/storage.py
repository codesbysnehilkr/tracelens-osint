from __future__ import annotations

import json
import sqlite3
import threading
import time
from typing import Any, Optional

from .config import DATA_DIR, DB_PATH
from .models import ScanRecord, ScanSummary


class Storage:
    def __init__(self, db_path=DB_PATH) -> None:
        self.db_path = db_path
        self._lock = threading.Lock()
        DATA_DIR.mkdir(parents=True, exist_ok=True)
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA foreign_keys=ON;")
        return conn

    def _init_db(self) -> None:
        with self._lock:
            conn = self._connect()
            try:
                conn.executescript(
                    """
                    CREATE TABLE IF NOT EXISTS scans (
                        id TEXT PRIMARY KEY,
                        target_raw TEXT NOT NULL,
                        target_normalized TEXT NOT NULL,
                        target_masked TEXT NOT NULL,
                        target_type TEXT NOT NULL,
                        status TEXT NOT NULL,
                        exposure_score INTEGER NOT NULL DEFAULT 0,
                        risk_level TEXT NOT NULL DEFAULT 'Minimal',
                        breach_count INTEGER NOT NULL DEFAULT 0,
                        infostealer_count INTEGER NOT NULL DEFAULT 0,
                        account_count INTEGER NOT NULL DEFAULT 0,
                        modules_total INTEGER NOT NULL DEFAULT 0,
                        modules_completed INTEGER NOT NULL DEFAULT 0,
                        duration_ms INTEGER NOT NULL DEFAULT 0,
                        created_at TEXT NOT NULL,
                        completed_at TEXT,
                        payload_json TEXT NOT NULL
                    );
                    CREATE INDEX IF NOT EXISTS idx_scans_created_at ON scans(created_at DESC);

                    CREATE TABLE IF NOT EXISTS api_cache (
                        cache_key TEXT PRIMARY KEY,
                        module_id TEXT NOT NULL,
                        response_json TEXT NOT NULL,
                        created_at INTEGER NOT NULL,
                        expires_at INTEGER NOT NULL
                    );
                    CREATE INDEX IF NOT EXISTS idx_cache_expires ON api_cache(expires_at);
                    """
                )
                conn.commit()
            finally:
                conn.close()

    def save_scan(self, scan: ScanRecord) -> None:
        payload = scan.model_dump_json()
        with self._lock:
            conn = self._connect()
            try:
                conn.execute(
                    """
                    INSERT INTO scans (
                        id, target_raw, target_normalized, target_masked, target_type,
                        status, exposure_score, risk_level, breach_count, infostealer_count,
                        account_count, modules_total, modules_completed, duration_ms,
                        created_at, completed_at, payload_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(id) DO UPDATE SET
                        status=excluded.status,
                        exposure_score=excluded.exposure_score,
                        risk_level=excluded.risk_level,
                        breach_count=excluded.breach_count,
                        infostealer_count=excluded.infostealer_count,
                        account_count=excluded.account_count,
                        modules_total=excluded.modules_total,
                        modules_completed=excluded.modules_completed,
                        duration_ms=excluded.duration_ms,
                        completed_at=excluded.completed_at,
                        payload_json=excluded.payload_json
                    """,
                    (
                        scan.id,
                        scan.target_raw,
                        scan.target_normalized,
                        scan.target_masked,
                        scan.target_type.value,
                        scan.status,
                        scan.exposure_score,
                        scan.risk_level,
                        scan.breach_count,
                        scan.infostealer_count,
                        scan.account_count,
                        scan.modules_total,
                        scan.modules_completed,
                        scan.duration_ms,
                        scan.created_at,
                        scan.completed_at,
                        payload,
                    ),
                )
                conn.commit()
            finally:
                conn.close()

    def list_scans(self, query: str = "", limit: int = 100) -> list[ScanSummary]:
        with self._lock:
            conn = self._connect()
            try:
                if query.strip():
                    like = f"%{query.strip()}%"
                    rows = conn.execute(
                        """
                        SELECT id, target_raw, target_normalized, target_masked, target_type,
                               status, exposure_score, risk_level, breach_count, infostealer_count,
                               account_count, modules_total, modules_completed, duration_ms,
                               created_at, completed_at
                        FROM scans
                        WHERE target_normalized LIKE ? OR target_raw LIKE ? OR target_type LIKE ?
                        ORDER BY created_at DESC
                        LIMIT ?
                        """,
                        (like, like, like, limit),
                    ).fetchall()
                else:
                    rows = conn.execute(
                        """
                        SELECT id, target_raw, target_normalized, target_masked, target_type,
                               status, exposure_score, risk_level, breach_count, infostealer_count,
                               account_count, modules_total, modules_completed, duration_ms,
                               created_at, completed_at
                        FROM scans
                        ORDER BY created_at DESC
                        LIMIT ?
                        """,
                        (limit,),
                    ).fetchall()
                return [ScanSummary(**dict(r)) for r in rows]
            finally:
                conn.close()

    def get_scan(self, scan_id: str) -> Optional[ScanRecord]:
        with self._lock:
            conn = self._connect()
            try:
                row = conn.execute(
                    "SELECT payload_json FROM scans WHERE id = ?", (scan_id,)
                ).fetchone()
                if not row:
                    return None
                return ScanRecord.model_validate_json(row["payload_json"])
            finally:
                conn.close()

    def delete_scan(self, scan_id: str) -> bool:
        with self._lock:
            conn = self._connect()
            try:
                cur = conn.execute("DELETE FROM scans WHERE id = ?", (scan_id,))
                conn.commit()
                return cur.rowcount > 0
            finally:
                conn.close()

    def clear_scans(self) -> int:
        with self._lock:
            conn = self._connect()
            try:
                cur = conn.execute("DELETE FROM scans")
                conn.commit()
                return cur.rowcount
            finally:
                conn.close()

    def get_cache(self, cache_key: str) -> Optional[dict[str, Any]]:
        now = int(time.time())
        with self._lock:
            conn = self._connect()
            try:
                row = conn.execute(
                    "SELECT response_json, expires_at FROM api_cache WHERE cache_key = ?",
                    (cache_key,),
                ).fetchone()
                if not row:
                    return None
                if row["expires_at"] <= now:
                    conn.execute("DELETE FROM api_cache WHERE cache_key = ?", (cache_key,))
                    conn.commit()
                    return None
                return json.loads(row["response_json"])
            finally:
                conn.close()

    def set_cache(
        self, cache_key: str, module_id: str, data: dict[str, Any], ttl_minutes: int
    ) -> None:
        if ttl_minutes <= 0:
            return
        now = int(time.time())
        expires_at = now + ttl_minutes * 60
        with self._lock:
            conn = self._connect()
            try:
                conn.execute(
                    """
                    INSERT INTO api_cache (cache_key, module_id, response_json, created_at, expires_at)
                    VALUES (?, ?, ?, ?, ?)
                    ON CONFLICT(cache_key) DO UPDATE SET
                        response_json=excluded.response_json,
                        created_at=excluded.created_at,
                        expires_at=excluded.expires_at
                    """,
                    (cache_key, module_id, json.dumps(data), now, expires_at),
                )
                conn.commit()
            finally:
                conn.close()

    def clear_cache(self) -> int:
        with self._lock:
            conn = self._connect()
            try:
                cur = conn.execute("DELETE FROM api_cache")
                conn.commit()
                return cur.rowcount
            finally:
                conn.close()

    def cache_count(self) -> int:
        now = int(time.time())
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("DELETE FROM api_cache WHERE expires_at <= ?", (now,))
                conn.commit()
                row = conn.execute("SELECT COUNT(*) AS c FROM api_cache").fetchone()
                return int(row["c"]) if row else 0
            finally:
                conn.close()
