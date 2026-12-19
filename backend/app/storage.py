from __future__ import annotations

import json
import sqlite3
import threading
import time
from typing import Any, Optional

from .config import DATA_DIR, DB_PATH
from .models import ScanRecord, ScanSummary


class Storage:
    """Thread-safe SQLite store with a single persistent WAL connection and erasure tracker."""

    def __init__(self, db_path=DB_PATH) -> None:
        self.db_path = db_path
        self._lock = threading.Lock()
        Path_parent = getattr(db_path, "parent", None)
        if Path_parent is not None:
            Path_parent.mkdir(parents=True, exist_ok=True)
        else:
            DATA_DIR.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA journal_mode=WAL;")
        self._conn.execute("PRAGMA synchronous=NORMAL;")
        self._conn.execute("PRAGMA busy_timeout=5000;")
        self._conn.execute("PRAGMA temp_store=MEMORY;")
        self._conn.execute("PRAGMA foreign_keys=ON;")
        self._init_db()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def _init_db(self) -> None:
        with self._lock:
            self._conn.executescript(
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

                CREATE TABLE IF NOT EXISTS erasure_requests (
                    id TEXT PRIMARY KEY,
                    scan_id TEXT,
                    service_name TEXT NOT NULL,
                    service_domain TEXT,
                    target_identifier TEXT NOT NULL,
                    framework TEXT NOT NULL,
                    recipient_email TEXT,
                    delete_url TEXT,
                    subject TEXT NOT NULL,
                    body TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'drafted',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    follow_up_due TEXT,
                    notes TEXT DEFAULT ''
                );
                CREATE INDEX IF NOT EXISTS idx_erasure_updated ON erasure_requests(updated_at DESC);

                CREATE TABLE IF NOT EXISTS rate_limit_cooldowns (
                    key TEXT PRIMARY KEY,
                    scope TEXT NOT NULL,
                    retry_after_ts INTEGER NOT NULL,
                    reason TEXT NOT NULL DEFAULT '',
                    updated_at INTEGER NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_cooldowns_expiry ON rate_limit_cooldowns(retry_after_ts);
                """
            )
            self._conn.commit()

    def save_scan(self, scan: ScanRecord) -> None:
        payload = scan.model_dump_json()
        with self._lock:
            self._conn.execute(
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
            self._conn.commit()

    def list_scans(self, query: str = "", limit: int = 100) -> list[ScanSummary]:
        with self._lock:
            if query.strip():
                like = f"%{query.strip()}%"
                rows = self._conn.execute(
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
                rows = self._conn.execute(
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

    def get_scan(self, scan_id: str) -> Optional[ScanRecord]:
        with self._lock:
            row = self._conn.execute(
                "SELECT payload_json FROM scans WHERE id = ?", (scan_id,)
            ).fetchone()
            if not row:
                return None
            return ScanRecord.model_validate_json(row["payload_json"])

    def delete_scan(self, scan_id: str) -> bool:
        with self._lock:
            cur = self._conn.execute("DELETE FROM scans WHERE id = ?", (scan_id,))
            self._conn.commit()
            return cur.rowcount > 0

    def clear_scans(self) -> int:
        with self._lock:
            cur = self._conn.execute("DELETE FROM scans")
            self._conn.commit()
            return cur.rowcount

    def get_cache(self, cache_key: str) -> Optional[dict[str, Any]]:
        now = int(time.time())
        with self._lock:
            row = self._conn.execute(
                "SELECT response_json, expires_at FROM api_cache WHERE cache_key = ?",
                (cache_key,),
            ).fetchone()
            if not row:
                return None
            if row["expires_at"] <= now:
                self._conn.execute("DELETE FROM api_cache WHERE cache_key = ?", (cache_key,))
                self._conn.commit()
                return None
            return json.loads(row["response_json"])

    def set_cache(
        self, cache_key: str, module_id: str, data: dict[str, Any], ttl_minutes: int
    ) -> None:
        if ttl_minutes <= 0:
            return
        now = int(time.time())
        expires_at = now + ttl_minutes * 60
        with self._lock:
            self._conn.execute(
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
            self._conn.commit()

    def clear_cache(self) -> int:
        with self._lock:
            cur = self._conn.execute("DELETE FROM api_cache")
            self._conn.commit()
            return cur.rowcount

    def cache_count(self) -> int:
        now = int(time.time())
        with self._lock:
            self._conn.execute("DELETE FROM api_cache WHERE expires_at <= ?", (now,))
            self._conn.commit()
            row = self._conn.execute("SELECT COUNT(*) AS c FROM api_cache").fetchone()
            return int(row["c"]) if row else 0

    # --- Rate-limit Cooldown Tracker (honors Retry-After & avoids hammering limited sites) ---

    def set_cooldown(self, key: str, scope: str, seconds: int, reason: str = "") -> int:
        clamped = max(60, min(86400, int(seconds)))
        now = int(time.time())
        retry_after_ts = now + clamped
        with self._lock:
            existing = self._conn.execute(
                "SELECT retry_after_ts FROM rate_limit_cooldowns WHERE key = ?", (key,)
            ).fetchone()
            if existing and int(existing["retry_after_ts"]) > retry_after_ts:
                retry_after_ts = int(existing["retry_after_ts"])
            self._conn.execute(
                """
                INSERT INTO rate_limit_cooldowns (key, scope, retry_after_ts, reason, updated_at)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(key) DO UPDATE SET
                    scope=excluded.scope,
                    retry_after_ts=excluded.retry_after_ts,
                    reason=excluded.reason,
                    updated_at=excluded.updated_at
                """,
                (key, scope, retry_after_ts, reason[:200], now),
            )
            self._conn.commit()
        return retry_after_ts

    def get_active_cooldown(self, key: str) -> Optional[dict[str, Any]]:
        now = int(time.time())
        with self._lock:
            row = self._conn.execute(
                "SELECT key, scope, retry_after_ts, reason FROM rate_limit_cooldowns WHERE key = ?",
                (key,),
            ).fetchone()
            if not row:
                return None
            if int(row["retry_after_ts"]) <= now:
                self._conn.execute("DELETE FROM rate_limit_cooldowns WHERE key = ?", (key,))
                self._conn.commit()
                return None
            return dict(row)

    def get_active_cooldowns(self, scope: Optional[str] = None) -> dict[str, dict[str, Any]]:
        now = int(time.time())
        with self._lock:
            self._conn.execute(
                "DELETE FROM rate_limit_cooldowns WHERE retry_after_ts <= ?", (now,)
            )
            self._conn.commit()
            if scope:
                rows = self._conn.execute(
                    "SELECT key, scope, retry_after_ts, reason FROM rate_limit_cooldowns WHERE scope = ?",
                    (scope,),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT key, scope, retry_after_ts, reason FROM rate_limit_cooldowns"
                ).fetchall()
            return {str(r["key"]): dict(r) for r in rows}

    def cooldown_count(self) -> int:
        now = int(time.time())
        with self._lock:
            self._conn.execute(
                "DELETE FROM rate_limit_cooldowns WHERE retry_after_ts <= ?", (now,)
            )
            self._conn.commit()
            row = self._conn.execute("SELECT COUNT(*) AS c FROM rate_limit_cooldowns").fetchone()
            return int(row["c"]) if row else 0

    def clear_cooldowns(self, scope: Optional[str] = None) -> int:
        with self._lock:
            if scope:
                cur = self._conn.execute(
                    "DELETE FROM rate_limit_cooldowns WHERE scope = ?", (scope,)
                )
            else:
                cur = self._conn.execute("DELETE FROM rate_limit_cooldowns")
            self._conn.commit()
            return cur.rowcount

    # --- Erasure Request Tracker (DPDP Act 2023 / GDPR / CCPA) ---

    def save_erasure_request(self, item: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO erasure_requests (
                    id, scan_id, service_name, service_domain, target_identifier,
                    framework, recipient_email, delete_url, subject, body,
                    status, created_at, updated_at, follow_up_due, notes
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    status=excluded.status,
                    recipient_email=excluded.recipient_email,
                    delete_url=excluded.delete_url,
                    subject=excluded.subject,
                    body=excluded.body,
                    updated_at=excluded.updated_at,
                    follow_up_due=excluded.follow_up_due,
                    notes=excluded.notes
                """,
                (
                    item["id"],
                    item.get("scan_id"),
                    item["service_name"],
                    item.get("service_domain"),
                    item["target_identifier"],
                    item["framework"],
                    item.get("recipient_email"),
                    item.get("delete_url"),
                    item["subject"],
                    item["body"],
                    item["status"],
                    item["created_at"],
                    item["updated_at"],
                    item.get("follow_up_due"),
                    item.get("notes", ""),
                ),
            )
            self._conn.commit()
        return item

    def list_erasure_requests(self, limit: int = 200) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM erasure_requests ORDER BY updated_at DESC LIMIT ?",
                (limit,),
            ).fetchall()
            return [dict(r) for r in rows]

    def get_erasure_request(self, req_id: str) -> Optional[dict[str, Any]]:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM erasure_requests WHERE id = ?", (req_id,)
            ).fetchone()
            return dict(row) if row else None

    def update_erasure_status(
        self, req_id: str, status: str, notes: Optional[str], updated_at: str, follow_up_due: Optional[str] = None
    ) -> Optional[dict[str, Any]]:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM erasure_requests WHERE id = ?", (req_id,)
            ).fetchone()
            if not row:
                return None
            new_notes = notes if notes is not None else row["notes"]
            new_due = follow_up_due if follow_up_due is not None else row["follow_up_due"]
            self._conn.execute(
                """
                UPDATE erasure_requests
                SET status = ?, notes = ?, updated_at = ?, follow_up_due = ?
                WHERE id = ?
                """,
                (status, new_notes, updated_at, new_due, req_id),
            )
            self._conn.commit()
            updated = self._conn.execute(
                "SELECT * FROM erasure_requests WHERE id = ?", (req_id,)
            ).fetchone()
            return dict(updated) if updated else None

    def delete_erasure_request(self, req_id: str) -> bool:
        with self._lock:
            cur = self._conn.execute("DELETE FROM erasure_requests WHERE id = ?", (req_id,))
            self._conn.commit()
            return cur.rowcount > 0
