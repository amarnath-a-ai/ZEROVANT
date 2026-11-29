"""Workspace-scoped PostgreSQL monitoring and the bounded scheduler interface."""

import time
import uuid

from sqlalchemy import text
from sqlalchemy.engine import Engine

from app.storage.monitors import (
    LEASE_SECONDS,
    MAX_MONITORS,
    PUBLIC_FIELDS,
    MonitorClaim,
    MonitorResult,
)
from app.storage.postgres import WorkspacePrincipal, runtime_transaction, workspace_transaction
from app.storage.postgres_hosted import audit


class PostgresMonitorStore:
    def __init__(self, engine: Engine):
        self.engine = engine

    def list(self, principal: WorkspacePrincipal) -> list[dict]:
        with workspace_transaction(self.engine, principal) as conn:
            rows = conn.execute(text(f"""
                SELECT {PUBLIC_FIELDS} FROM zerovant.monitors
                WHERE workspace_id = :workspace ORDER BY repository
            """), {"workspace": principal.workspace_id}).mappings()
            return [dict(row) for row in rows]

    def add(self, principal: WorkspacePrincipal, repository: str, interval_hours: int) -> dict:
        params = {"workspace": principal.workspace_id, "actor": principal.user_id,
                  "id": uuid.uuid4().hex, "repository": repository, "hours": interval_hours, "now": int(time.time())}
        with workspace_transaction(self.engine, principal, require_write=True) as conn:
            conn.execute(text("SELECT pg_advisory_xact_lock(hashtextextended(:key, 0))"),
                         {"key": f"monitors:{principal.workspace_id}"})
            count = conn.execute(text("""
                SELECT count(*) FROM zerovant.monitors WHERE workspace_id = :workspace
            """), params).scalar_one()
            if count >= MAX_MONITORS:
                raise ValueError("This workspace has reached its monitor limit.")
            result = conn.execute(text(f"""
                INSERT INTO zerovant.monitors (workspace_id, created_by, id, repository, interval_hours, next_check)
                VALUES (:workspace, :actor, :id, :repository, :hours, :now)
                ON CONFLICT (workspace_id, repository) DO NOTHING
                RETURNING {PUBLIC_FIELDS}
            """), params).mappings().one_or_none()
            if result is None:
                raise ValueError("This repository already has a monitor in this workspace.")
            audit(conn, principal, "monitor_added")
            return dict(result)

    def set_enabled(self, principal: WorkspacePrincipal, monitor_id: str, enabled: bool) -> dict | None:
        with workspace_transaction(self.engine, principal, require_write=True) as conn:
            row = conn.execute(text(f"""
                UPDATE zerovant.monitors
                SET enabled = :enabled, next_check = CASE WHEN NOT enabled AND :enabled THEN :now ELSE next_check END
                WHERE workspace_id = :workspace AND id = :id RETURNING {PUBLIC_FIELDS}
            """), {"workspace": principal.workspace_id, "id": monitor_id,
                   "enabled": enabled, "now": int(time.time())}).mappings().one_or_none()
            if row is None:
                return None
            audit(conn, principal, "monitor_changed")
            return dict(row)

    def remove(self, principal: WorkspacePrincipal, monitor_id: str) -> bool:
        with workspace_transaction(self.engine, principal, require_write=True) as conn:
            removed = conn.execute(text("""
                DELETE FROM zerovant.monitors WHERE workspace_id = :workspace AND id = :id
                  AND (lease_until IS NULL OR lease_until <= :now)
            """), {"workspace": principal.workspace_id, "id": monitor_id, "now": int(time.time())}).rowcount == 1
            if removed:
                audit(conn, principal, "monitor_removed")
            return removed

    def claim(self, now: int) -> MonitorClaim | None:
        with runtime_transaction(self.engine) as conn:
            row = conn.execute(text("SELECT * FROM zerovant.claim_monitor(:lease, :now, :until)"),
                               {"lease": uuid.uuid4().hex, "now": now, "until": now + LEASE_SECONDS})
            item = row.mappings().one_or_none()
        if item is None:
            return None
        principal = WorkspacePrincipal(item["user_id"], item["workspace_id"])
        return MonitorClaim(item["id"], principal, item["repository"], item["interval_hours"],
                            item["commit_sha"], item["lease_id"])

    def finish(self, claim: MonitorClaim, result: MonitorResult, now: int, *, not_before: int = 0) -> bool:
        principal = claim.account_id
        with workspace_transaction(self.engine, principal, require_write=True) as conn:
            return conn.execute(text("""
                UPDATE zerovant.monitors SET last_checked = :now, last_status = :status, next_check = :next_check,
                    commit_sha = coalesce(:commit, commit_sha), repo_id = coalesce(:repo, repo_id),
                    prior_scan_id = CASE WHEN CAST(:scan AS text) IS NOT NULL AND scan_id IS DISTINCT FROM :scan
                                         THEN scan_id ELSE prior_scan_id END,
                    scan_id = coalesce(:scan, scan_id), lease_id = NULL, lease_until = NULL
                WHERE workspace_id = :workspace AND id = :id AND lease_id = :lease AND lease_until > :now
            """), {"now": now, "status": result.status, "next_check": max(now + claim.interval_hours * 3600, not_before),
                   "commit": result.commit_sha, "repo": result.repo_id, "scan": result.scan_id,
                   "workspace": principal.workspace_id, "id": claim.id, "lease": claim.lease_id}).rowcount == 1

    def accept_push(self, digest: str, repository: str, now: int) -> str:
        with runtime_transaction(self.engine) as conn:
            return conn.execute(text("SELECT zerovant.accept_push(:digest, :repository, :now)"),
                                {"digest": digest, "repository": repository, "now": now}).scalar_one()

    def accept_tick(self, issued_at: int, now: int) -> str:
        with runtime_transaction(self.engine) as conn:
            return conn.execute(text("SELECT zerovant.accept_tick(:issued, :now)"),
                                {"issued": issued_at, "now": now}).scalar_one()
