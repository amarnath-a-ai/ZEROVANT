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
            rows = conn.execute(text("""
                SELECT m.id, m.repository, m.interval_hours, m.enabled, m.next_check, m.last_checked,
                    m.last_status, m.commit_sha, m.last_success, m.failure_count, m.github_repo_id,
                    live.id AS scan_id, old.id AS prior_scan_id, live.repo_id, live.repo_score AS risk_score,
                    old.repo_score AS prior_risk_score, r.url, g.active AND i.active AS grant_active
                FROM zerovant.monitors m
                LEFT JOIN zerovant.scans live ON live.workspace_id = m.workspace_id AND live.id = m.scan_id
                LEFT JOIN zerovant.scans old ON old.workspace_id = m.workspace_id AND old.id = m.prior_scan_id
                LEFT JOIN zerovant.github_app_grants g ON g.workspace_id = m.workspace_id
                    AND g.repository_id = m.github_repo_id
                LEFT JOIN zerovant.installations i ON i.workspace_id = g.workspace_id
                    AND i.installation_id = g.installation_id
                LEFT JOIN zerovant.repos r ON r.workspace_id = m.workspace_id AND r.github_repo_id = m.github_repo_id
                WHERE m.workspace_id = :workspace ORDER BY m.repository
            """), {"workspace": principal.workspace_id}).mappings().all()
            monitors = []
            for record in rows:
                row = dict(record)
                app_id = row.pop("github_repo_id")
                url = row.pop("url")
                active = row.pop("grant_active")
                if app_id is not None:
                    if not active or not url:
                        row.update(repository="Disconnected GitHub repository", last_status="revoked", enabled=False,
                                   commit_sha=None, last_success=None, scan_id=None, prior_scan_id=None,
                                   repo_id=None, risk_score=None, prior_risk_score=None)
                    else:
                        row["repository"] = url.removeprefix("https://github.com/")
                        if row["last_status"] == "revoked":
                            row.update(last_status="pending", enabled=False)
                        row["activity"] = self._activity(conn, principal, row["id"])
                if row["prior_scan_id"]:
                    row["changes"] = self._changes(conn, principal, row)
                monitors.append(row)
            return monitors

    @staticmethod
    def _activity(conn, principal, monitor_id):
        rows = conn.execute(text("""
            SELECT commit_sha, status, reason, attempts, received_at, next_attempt, finished_at
            FROM zerovant.monitor_jobs WHERE workspace_id = :workspace AND monitor_id = :monitor
            ORDER BY received_at DESC, commit_sha LIMIT 8
        """), {"workspace": principal.workspace_id, "monitor": monitor_id}).mappings()
        return [dict(row) for row in rows]

    @staticmethod
    def _changes(conn, principal, monitor):
        counts = conn.execute(text("""
            WITH latest AS (
                SELECT DISTINCT f.fingerprint FROM zerovant.findings f
                WHERE f.workspace_id = :workspace AND f.scan_id = :latest
            ), prior AS (
                SELECT DISTINCT f.fingerprint FROM zerovant.findings f
                WHERE f.workspace_id = :workspace AND f.scan_id = :prior
            ), earlier_scans AS (
                SELECT s.id FROM zerovant.scans s
                JOIN zerovant.scans baseline ON baseline.workspace_id = s.workspace_id AND baseline.id = :prior
                WHERE s.workspace_id = :workspace AND s.repo_id = :repo AND s.sort_order < baseline.sort_order
                ORDER BY s.sort_order DESC LIMIT 32
            ), earlier AS (
                SELECT DISTINCT f.fingerprint FROM zerovant.findings f JOIN earlier_scans s ON s.id = f.scan_id
                WHERE f.workspace_id = :workspace
            )
            SELECT (SELECT count(*) FROM latest l JOIN prior p USING (fingerprint)) AS persistent,
                   (SELECT count(*) FROM prior p WHERE NOT EXISTS
                       (SELECT 1 FROM latest l WHERE l.fingerprint = p.fingerprint))
                       AS resolved,
                   (SELECT count(*) FROM latest l WHERE NOT EXISTS
                       (SELECT 1 FROM prior p WHERE l.fingerprint = p.fingerprint)) AS introduced,
                   (SELECT count(*) FROM latest l JOIN earlier e USING (fingerprint) WHERE NOT EXISTS
                       (SELECT 1 FROM prior p WHERE l.fingerprint = p.fingerprint)) AS recurring
        """), {
            "workspace": principal.workspace_id, "latest": monitor["scan_id"], "prior": monitor["prior_scan_id"],
            "repo": monitor["repo_id"],
        }).mappings().one()
        return dict(counts)

    def add(self, principal: WorkspacePrincipal, repository: str, interval_hours: int, *, github_repo_id=None) -> dict:
        params = {"workspace": principal.workspace_id, "actor": principal.user_id,
                  "id": uuid.uuid4().hex, "repository": repository, "hours": interval_hours, "now": int(time.time()),
                  "github": github_repo_id}
        with workspace_transaction(self.engine, principal, require_write=True) as conn:
            conn.execute(text("SELECT pg_advisory_xact_lock(hashtextextended(:key, 0))"),
                         {"key": f"monitors:{principal.workspace_id}"})
            count = conn.execute(text("""
                SELECT count(*) FROM zerovant.monitors WHERE workspace_id = :workspace
            """), params).scalar_one()
            if count >= MAX_MONITORS:
                raise ValueError("This workspace has reached its monitor limit.")
            result = conn.execute(text(f"""
                INSERT INTO zerovant.monitors
                    (workspace_id, created_by, id, repository, interval_hours, next_check, github_repo_id)
                SELECT :workspace, :actor, :id, :repository, :hours, :now, :github
                WHERE CAST(:github AS bigint) IS NULL OR EXISTS (
                    SELECT 1 FROM zerovant.github_app_grants g
                    JOIN zerovant.installations i ON i.workspace_id = g.workspace_id
                        AND i.installation_id = g.installation_id AND i.active
                    WHERE g.workspace_id = :workspace AND g.repository_id = :github AND g.active
                )
                ON CONFLICT DO NOTHING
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
                SET enabled = :enabled,
                    next_check = CASE WHEN NOT enabled AND :enabled
                        AND last_status NOT IN ('quota_exhausted', 'rate_limited') THEN :now ELSE next_check END,
                    failure_count = CASE WHEN NOT enabled AND :enabled THEN 0 ELSE failure_count END,
                    created_by = CASE WHEN :enabled THEN :actor ELSE created_by END
                WHERE workspace_id = :workspace AND id = :id RETURNING {PUBLIC_FIELDS}
            """), {"workspace": principal.workspace_id, "id": monitor_id, "actor": principal.user_id,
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
        lease = uuid.uuid4().hex
        with runtime_transaction(self.engine) as conn:
            row = conn.execute(text("SELECT * FROM zerovant.claim_monitor_work(:lease, :now, :until)"),
                               {"lease": lease, "now": now, "until": now + LEASE_SECONDS})
            item = row.mappings().one_or_none()
        if item is None:
            return None
        principal = WorkspacePrincipal(item["user_key"], item["workspace_key"])
        return MonitorClaim(item["monitor_key"], principal, item["slug"], item["hours"],
                            item["previous"], lease, item["app_repository"], item["digest"], item["failures"],
                            item["target"], item["attempts"] or 0, track_workflows=True)

    def claim_requested(self, principal: WorkspacePrincipal, monitor_id: str, now: int) -> MonitorClaim | None:
        """Lease only the requesting writer's selected monitor; never claim another tenant's job."""
        lease = uuid.uuid4().hex
        with workspace_transaction(self.engine, principal, require_write=True) as conn:
            row = conn.execute(text("""
                UPDATE zerovant.monitors SET lease_id = :lease, lease_until = :until
                WHERE workspace_id = :workspace AND id = :id AND enabled
                  AND (lease_until IS NULL OR lease_until <= :now)
                  AND (last_status NOT IN ('quota_exhausted', 'rate_limited') OR next_check <= :now)
                RETURNING repository, interval_hours, commit_sha, github_repo_id, workflow_digest, failure_count
            """), {"workspace": principal.workspace_id, "id": monitor_id, "lease": lease,
                   "now": now, "until": now + LEASE_SECONDS}).mappings().one_or_none()
        if row is None:
            return None
        return MonitorClaim(monitor_id, principal, row["repository"], row["interval_hours"],
                            row["commit_sha"], lease, row["github_repo_id"], row["workflow_digest"],
                            row["failure_count"], track_workflows=True)

    def finish(self, claim: MonitorClaim, result: MonitorResult, now: int, *, not_before: int = 0) -> bool:
        principal = claim.account_id
        status = result.status
        transient = status in {"rate_limited", "unavailable", "storage_error"}
        failures = claim.failures if claim.target_sha else min(claim.failures + 1, 4) if transient else 0
        retry = claim.target_sha and transient and claim.attempts < 4
        next_check = max(now + claim.interval_hours * 3600, not_before)
        if ((transient and not claim.target_sha and failures < 4)
                or status in {"quota_exhausted", "rate_limited"}):
            next_check = max(now, not_before)
        baseline = not result.historical
        params = {
            "now": now, "status": status, "next_check": next_check, "failures": failures,
            "commit": result.commit_sha if baseline else None, "digest": result.workflow_digest if baseline else None,
            "repo": result.repo_id if baseline else None, "scan": result.scan_id if baseline else None,
            "workspace": principal.workspace_id, "id": claim.id, "lease": claim.lease_id,
            "reconcile": not claim.target_sha or status in {"quota_exhausted", "rate_limited", "unconfigured"},
        }
        with workspace_transaction(self.engine, principal, require_write=True) as conn:
            finished = conn.execute(text("""
                UPDATE zerovant.monitors SET last_checked = :now, last_status = :status,
                    next_check = CASE WHEN :reconcile THEN :next_check ELSE next_check END,
                    enabled = enabled AND :status <> 'revoked', failure_count = :failures,
                    last_success = CASE WHEN CAST(:scan AS text) IS NULL THEN last_success ELSE :now END,
                    workflow_digest = coalesce(:digest, workflow_digest),
                    commit_sha = coalesce(:commit, commit_sha), repo_id = coalesce(:repo, repo_id),
                    prior_scan_id = CASE WHEN CAST(:scan AS text) IS NOT NULL AND scan_id IS DISTINCT FROM :scan
                                         THEN scan_id ELSE prior_scan_id END,
                    scan_id = coalesce(:scan, scan_id), lease_id = NULL, lease_until = NULL
                WHERE workspace_id = :workspace AND id = :id AND lease_id = :lease AND lease_until > :now
            """), params).rowcount == 1
            if finished and claim.target_sha:
                defer = retry or status in {"quota_exhausted", "unconfigured"}
                job_status = ("queued" if defer else status if status in {"scanned", "unchanged", "revoked"}
                              else "failed")
                conn.execute(text("""
                    UPDATE zerovant.monitor_jobs SET status = :job_status, reason = :status,
                        attempts = CASE WHEN :reset_attempt THEN greatest(attempts - 1, 0) ELSE attempts END,
                        next_attempt = :next_attempt, finished_at = :finished
                    WHERE workspace_id = :workspace AND monitor_id = :id AND commit_sha = :target
                """), params | {"job_status": job_status, "target": claim.target_sha,
                               "next_attempt": max(now, not_before), "finished": None if defer else now,
                               "reset_attempt": status in {"quota_exhausted", "unconfigured"}})
            if finished and status == "revoked":
                conn.execute(text("""
                    UPDATE zerovant.monitor_jobs SET status = 'revoked', reason = 'revoked', finished_at = :now
                    WHERE workspace_id = :workspace AND monitor_id = :id AND status = 'queued'
                """), params)
            return finished

    def request_check(self, principal: WorkspacePrincipal, monitor_id: str) -> bool:
        with workspace_transaction(self.engine, principal, require_write=True) as conn:
            queued = conn.execute(text("""
                UPDATE zerovant.monitors SET next_check = least(next_check, :now)
                WHERE workspace_id = :workspace AND id = :id AND enabled
                    AND (lease_until IS NULL OR lease_until <= :now)
                    AND (last_status NOT IN ('quota_exhausted', 'rate_limited') OR next_check <= :now)
            """), {"workspace": principal.workspace_id, "id": monitor_id,
                   "now": int(time.time())}).rowcount == 1
            if queued:
                audit(conn, principal, "monitor_changed")
            return queued

    def accept_app_push(self, body, delivery, installation, repository, commit, now):
        with runtime_transaction(self.engine) as conn:
            return conn.execute(text("""
                SELECT zerovant.accept_app_push(:body, :delivery, :installation, :repository, :commit, :now)
            """), {"body": body, "delivery": delivery, "installation": installation,
                   "repository": repository, "commit": commit, "now": now}).scalar_one()

    def accept_push(self, digest: str, repository: str, now: int) -> str:
        with runtime_transaction(self.engine) as conn:
            return conn.execute(text("SELECT zerovant.accept_push(:digest, :repository, :now)"),
                                {"digest": digest, "repository": repository, "now": now}).scalar_one()

    def accept_tick(self, issued_at: int, now: int) -> str:
        with runtime_transaction(self.engine) as conn:
            return conn.execute(text("SELECT zerovant.accept_tick(:issued, :now)"),
                                {"issued": issued_at, "now": now}).scalar_one()
