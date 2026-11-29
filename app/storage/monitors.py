"""SQLite-backed schedules and leased jobs for hosted repository monitoring."""

import time
import uuid
from contextlib import closing
from dataclasses import dataclass
from pathlib import Path

from app.storage.db import get_db_connection

MAX_MONITORS = 5
LEASE_SECONDS = 300
SCHEMA = """
CREATE TABLE IF NOT EXISTS monitors (
    id TEXT PRIMARY KEY,
    account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    repository TEXT NOT NULL,
    interval_hours INTEGER NOT NULL CHECK (interval_hours BETWEEN 1 AND 168),
    enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
    next_check INTEGER NOT NULL,
    last_checked INTEGER,
    last_status TEXT NOT NULL DEFAULT 'pending',
    commit_sha TEXT,
    repo_id TEXT,
    scan_id TEXT,
    prior_scan_id TEXT,
    lease_id TEXT,
    lease_until INTEGER,
    UNIQUE (account_id, repository)
);
CREATE INDEX IF NOT EXISTS idx_monitor_schedule ON monitors (enabled, next_check);
"""
PUBLIC_FIELDS = """
id, repository, interval_hours, enabled, next_check, last_checked, last_status,
commit_sha, repo_id, scan_id, prior_scan_id
"""


@dataclass(frozen=True)
class MonitorClaim:
    id: str
    account_id: str
    repository: str
    interval_hours: int
    commit_sha: str | None
    lease_id: str


@dataclass(frozen=True)
class MonitorResult:
    status: str
    commit_sha: str | None = None
    repo_id: str | None = None
    scan_id: str | None = None


def _public_record(row):
    return {**dict(row), "enabled": bool(row["enabled"])}


class MonitorStore:
    def __init__(self, db_path: Path):
        self.db_path = db_path
        with closing(get_db_connection(db_path)) as conn:
            conn.executescript(SCHEMA)

    def list(self, account_id: str) -> list[dict]:
        with closing(get_db_connection(self.db_path)) as conn:
            rows = conn.execute(
                f"SELECT {PUBLIC_FIELDS} FROM monitors WHERE account_id = ? ORDER BY repository",
                (account_id,),
            )
            return [_public_record(row) for row in rows]

    def add(self, account_id: str, repository: str, interval_hours: int) -> dict:
        monitor_id = uuid.uuid4().hex
        with closing(get_db_connection(self.db_path)) as conn, conn:
            conn.execute("BEGIN IMMEDIATE")
            if conn.execute(
                "SELECT 1 FROM monitors WHERE account_id = ? AND repository = ?", (account_id, repository),
            ).fetchone():
                raise ValueError("This repository already has a monitor in this workspace.")
            count = conn.execute("SELECT COUNT(*) FROM monitors WHERE account_id = ?", (account_id,)).fetchone()[0]
            if count >= MAX_MONITORS:
                raise ValueError("This workspace has reached its monitor limit.")
            row = conn.execute(
                f"""
                INSERT INTO monitors (id, account_id, repository, interval_hours, next_check)
                VALUES (?, ?, ?, ?, ?) RETURNING {PUBLIC_FIELDS}
                """,
                (monitor_id, account_id, repository, interval_hours, int(time.time())),
            ).fetchone()
            return _public_record(row)

    def set_enabled(self, account_id: str, monitor_id: str, enabled: bool) -> dict | None:
        with closing(get_db_connection(self.db_path)) as conn, conn:
            row = conn.execute(
                f"""
                UPDATE monitors
                SET enabled = ?, next_check = CASE WHEN enabled = 0 AND ? = 1 THEN ? ELSE next_check END
                WHERE account_id = ? AND id = ? RETURNING {PUBLIC_FIELDS}
                """,
                (int(enabled), int(enabled), int(time.time()), account_id, monitor_id),
            ).fetchone()
            return _public_record(row) if row else None

    def remove(self, account_id: str, monitor_id: str) -> bool:
        with closing(get_db_connection(self.db_path)) as conn, conn:
            return conn.execute(
                "DELETE FROM monitors WHERE account_id = ? AND id = ? AND (lease_until IS NULL OR lease_until <= ?)",
                (account_id, monitor_id, int(time.time())),
            ).rowcount == 1

    def claim(self, now: int) -> MonitorClaim | None:
        lease_id = uuid.uuid4().hex
        with closing(get_db_connection(self.db_path)) as conn, conn:
            row = conn.execute(
                """
                UPDATE monitors SET lease_id = ?, lease_until = ?
                WHERE id = (
                    SELECT monitors.id FROM monitors JOIN accounts ON accounts.id = monitors.account_id
                    WHERE monitors.enabled = 1 AND accounts.active = 1 AND next_check <= ?
                      AND (lease_until IS NULL OR lease_until <= ?)
                    ORDER BY next_check, monitors.id LIMIT 1
                )
                RETURNING id, account_id, repository, interval_hours, commit_sha, lease_id
                """,
                (lease_id, now + LEASE_SECONDS, now, now),
            ).fetchone()
            return MonitorClaim(**dict(row)) if row else None

    def finish(self, claim: MonitorClaim, result: MonitorResult, now: int, *, not_before: int = 0) -> bool:
        with closing(get_db_connection(self.db_path)) as conn, conn:
            cursor = conn.execute(
                """
                UPDATE monitors SET
                    last_checked = ?, last_status = ?, next_check = ?,
                    commit_sha = COALESCE(?, commit_sha), repo_id = COALESCE(?, repo_id),
                    prior_scan_id = CASE WHEN ? IS NOT NULL AND scan_id IS NOT ? THEN scan_id ELSE prior_scan_id END,
                    scan_id = COALESCE(?, scan_id), lease_id = NULL, lease_until = NULL
                WHERE id = ? AND lease_id = ?
                """,
                (now, result.status, max(now + claim.interval_hours * 3600, not_before),
                 result.commit_sha, result.repo_id, result.scan_id, result.scan_id, result.scan_id,
                 claim.id, claim.lease_id),
            )
            return cursor.rowcount == 1
