"""Persist one tenant-owned validation record per patch and source commit."""

import json

from sqlalchemy import text

from app.storage.postgres import runtime_transaction, workspace_transaction


class RemediationStore:
    def __init__(self, engine):
        self.engine = engine

    def ready(self):
        with runtime_transaction(self.engine) as conn:
            conn.execute(text("SELECT id FROM zerovant.remediation_proposals LIMIT 0"))

    def save(self, principal, proposal, scan, finding_id, evidence):
        fields = {"workspace": principal.workspace_id, "actor": principal.user_id, "id": proposal,
                  "scan": scan["id"], "repo": scan["repo_id"], "sha": scan["commit_sha"],
                  "finding": finding_id, "evidence": json.dumps(evidence)}
        with workspace_transaction(self.engine, principal, require_write=True) as conn:
            conn.execute(text("SELECT pg_advisory_xact_lock(hashtextextended(:key, 0))"),
                         {"key": f"remediation:{principal.workspace_id}"})
            return conn.execute(text("""
                INSERT INTO zerovant.remediation_proposals
                    (workspace_id,id,repo_id,scan_id,finding_id,base_sha,evidence,created_by)
                SELECT :workspace,:id,:repo,:scan,:finding,:sha,CAST(:evidence AS jsonb),:actor
                WHERE EXISTS (SELECT 1 FROM zerovant.remediation_proposals WHERE id=:id)
                   OR (SELECT count(*) FROM zerovant.remediation_proposals WHERE workspace_id=:workspace) < 100
                ON CONFLICT (workspace_id,id) DO NOTHING
                RETURNING id
            """), fields).scalar_one_or_none() is not None or self._get(conn, principal, proposal) is not None

    @staticmethod
    def _get(conn, principal, proposal):
        row = conn.execute(text("""
            SELECT id, scan_id, finding_id, approved_at IS NOT NULL AS approved
            FROM zerovant.remediation_proposals WHERE workspace_id=:workspace AND id=:id
        """), {"workspace": principal.workspace_id, "id": proposal}).mappings().one_or_none()
        return dict(row) if row else None

    def get(self, principal, proposal):
        with workspace_transaction(self.engine, principal) as conn:
            return self._get(conn, principal, proposal)

    def pending(self, principal):
        with workspace_transaction(self.engine, principal) as conn:
            rows = conn.execute(text("""
                SELECT scan_id, finding_id FROM zerovant.remediation_proposals
                WHERE workspace_id=:workspace AND approved_at IS NULL
                ORDER BY created_at DESC, id LIMIT 100
            """), {"workspace": principal.workspace_id}).mappings()
            return [dict(row) for row in rows]

    def report(self, principal, proposal):
        with workspace_transaction(self.engine, principal) as conn:
            row = conn.execute(text("""
                SELECT scan_id, finding_id, base_sha, evidence, approved_at IS NOT NULL AS approved
                FROM zerovant.remediation_proposals WHERE workspace_id=:workspace AND id=:id
            """), {"workspace": principal.workspace_id, "id": proposal}).mappings().one_or_none()
            return dict(row) if row else None

    def approve(self, principal, proposal):
        with workspace_transaction(self.engine, principal, require_write=True) as conn:
            conn.execute(text("""
                UPDATE zerovant.remediation_proposals SET approved_at=clock_timestamp(), approved_by=:actor
                WHERE workspace_id=:workspace AND id=:id AND approved_at IS NULL
            """), {"workspace": principal.workspace_id, "id": proposal, "actor": principal.user_id})
            row = self._get(conn, principal, proposal)
            return bool(row and row["approved"])
