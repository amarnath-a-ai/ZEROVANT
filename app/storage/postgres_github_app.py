"""Tenant-scoped records for GitHub App connections and verification grants."""

import json
import secrets
import time
import uuid
from dataclasses import asdict

from sqlalchemy import text

from app.integrations.github_app import Installation
from app.storage.accounts import SESSION_ID, _session_digest
from app.storage.postgres import WorkspaceAccessError, runtime_transaction, workspace_transaction


class GitHubAppStore:
    def __init__(self, engine):
        self.engine = engine

    def ready(self):
        with runtime_transaction(self.engine) as conn:
            conn.execute(text("SELECT account_id, active FROM zerovant.installations LIMIT 0"))
            conn.execute(text("SELECT repository_id, active FROM zerovant.github_app_grants LIMIT 0"))

    def require_owner(self, principal):
        with workspace_transaction(self.engine, principal) as conn:
            self._owner(conn, principal)

    def can_manage(self, principal):
        with workspace_transaction(self.engine, principal) as conn:
            return conn.execute(text("SELECT zerovant.can_manage_github(:workspace)"),
                                {"workspace": principal.workspace_id}).scalar_one()

    def _owner(self, conn, principal):
        if not conn.execute(text("SELECT zerovant.can_manage_github(:workspace)"),
                            {"workspace": principal.workspace_id}).scalar_one():
            raise WorkspaceAccessError("Only a workspace owner can manage GitHub App connections.")

    def offer(self, principal, session, phase, verifier="", installations=None):
        nonce = secrets.token_urlsafe(32)
        with runtime_transaction(self.engine) as conn:
            saved = conn.execute(text("""
                SELECT zerovant.save_github_flow(:digest, :phase, :verifier, :session, :workspace,
                                                 CAST(:choices AS jsonb), :now)
            """), {"digest": _session_digest(nonce), "phase": phase, "verifier": verifier,
                   "session": _session_digest(session), "workspace": principal.workspace_id,
                   "choices": json.dumps([asdict(item) for item in installations]) if installations is not None else None,
                   "now": int(time.time())}).scalar_one()
        return nonce if saved else None

    def consume(self, principal, session, nonce, phase):
        if not SESSION_ID.fullmatch(nonce):
            return None
        with runtime_transaction(self.engine) as conn:
            row = conn.execute(text("""
                SELECT * FROM zerovant.take_github_flow(:digest, :phase, :session, :workspace, :now)
            """), {"digest": _session_digest(nonce), "phase": phase, "session": _session_digest(session),
                   "workspace": principal.workspace_id, "now": int(time.time())}).mappings().one_or_none()
        return dict(row) if row else None

    def attach(self, principal, item):
        values = asdict(item) | {"workspace": principal.workspace_id}
        with workspace_transaction(self.engine, principal, require_write=True) as conn:
            self._owner(conn, principal)
            conn.execute(text("SELECT pg_advisory_xact_lock(hashtextextended(:scope, 0))"),
                         {"scope": f"github-app:{principal.workspace_id}"})
            count = conn.execute(text("""
                SELECT count(*) FROM zerovant.installations WHERE account_id IS NOT NULL
            """)).scalar_one()
            if count < 8:
                conn.execute(text("""
                    INSERT INTO zerovant.installations (workspace_id, installation_id, account_id, account_login,
                                                        account_kind, active)
                    VALUES (:workspace, :id, :owner_id, :login, :kind, true)
                    ON CONFLICT DO NOTHING
                """), values)
            return conn.execute(text("""
                UPDATE zerovant.installations SET active = true, account_login = :login
                WHERE workspace_id = :workspace AND installation_id = :id AND account_id = :owner_id
                  AND account_kind = :kind
            """), values).rowcount == 1

    def installations(self, principal):
        with workspace_transaction(self.engine, principal) as conn:
            rows = conn.execute(text("""
                SELECT installation_id AS id, account_login AS login, account_kind AS kind, active
                FROM zerovant.installations WHERE workspace_id = :workspace AND account_id IS NOT NULL
                ORDER BY account_login
            """), {"workspace": principal.workspace_id}).mappings()
            return [dict(row) for row in rows]

    def installation(self, principal, installation_id):
        with workspace_transaction(self.engine, principal) as conn:
            row = conn.execute(text("""
                SELECT installation_id AS id, account_id AS owner_id, account_login AS login, account_kind AS kind
                FROM zerovant.installations WHERE workspace_id = :workspace AND installation_id = :id AND active
            """), {"workspace": principal.workspace_id, "id": installation_id}).mappings().one_or_none()
        return Installation(**row) if row else None

    def repositories(self, principal):
        with workspace_transaction(self.engine, principal) as conn:
            rows = conn.execute(text("""
                SELECT g.repository_id AS id, g.private, g.installation_id, r.url
                FROM zerovant.github_app_grants g JOIN zerovant.repos r
                  ON r.workspace_id = g.workspace_id AND r.github_repo_id = g.repository_id
                WHERE g.workspace_id = :workspace AND g.active ORDER BY r.url
            """), {"workspace": principal.workspace_id}).mappings()
            return [dict(row) for row in rows]

    def grant(self, principal, repository_id):
        with workspace_transaction(self.engine, principal, require_write=True) as conn:
            return conn.execute(text("""
                SELECT installation_id FROM zerovant.github_app_grants
                WHERE workspace_id = :workspace AND repository_id = :id AND active
            """), {"workspace": principal.workspace_id, "id": repository_id}).scalar_one_or_none()

    def select_repo(self, principal, installation, repository):
        values = {"workspace": principal.workspace_id, "iid": installation.id, "owner": installation.owner_id,
                  "rid": repository.id, "private": repository.private, "name": repository.key,
                  "url": "https://github.com/" + repository.name, "id": f"repo-{uuid.uuid4().hex[:12]}"}
        with workspace_transaction(self.engine, principal, require_write=True) as conn:
            self._owner(conn, principal)
            conn.execute(text("SELECT pg_advisory_xact_lock(hashtextextended(:scope, 0))"),
                         {"scope": f"github-app:{principal.workspace_id}"})
            found = conn.execute(text("""
                SELECT 1 FROM zerovant.installations WHERE workspace_id = :workspace AND installation_id = :iid
                  AND account_id = :owner AND active FOR UPDATE
            """), values).scalar_one_or_none()
            if not found:
                return False
            count = conn.execute(text("SELECT count(*) FROM zerovant.github_app_grants")).scalar_one()
            granted = conn.execute(text("""
                INSERT INTO zerovant.github_app_grants (workspace_id, installation_id, repository_id, private)
                SELECT :workspace, :iid, :rid, :private
                WHERE :count < 50 OR EXISTS (SELECT 1 FROM zerovant.github_app_grants WHERE repository_id = :rid)
                ON CONFLICT (workspace_id, repository_id) DO UPDATE SET active = true, private = excluded.private
                WHERE github_app_grants.installation_id = excluded.installation_id RETURNING repository_id
            """), values | {"count": count}).scalar_one_or_none()
            if granted is None:
                return False
            result = conn.execute(text("""
                INSERT INTO zerovant.repos (workspace_id, id, name, url, installation_id, github_repo_id)
                VALUES (:workspace, :id, :name, :url, :iid, :rid)
                ON CONFLICT (workspace_id, name) DO UPDATE SET url = excluded.url
                WHERE repos.github_repo_id = excluded.github_repo_id AND repos.installation_id = excluded.installation_id
                RETURNING id
            """), values).scalar_one_or_none()
            if result is None:
                raise WorkspaceAccessError("The repository registration is unavailable.")
            return True

    def flag(self, principal, installation_id, ids=None):
        with workspace_transaction(self.engine, principal, require_write=True) as conn:
            conn.execute(text("SELECT zerovant.flag_github_access(:workspace, :id, CAST(:ids AS bigint[]))"),
                         {"workspace": principal.workspace_id, "id": installation_id, "ids": ids})

    def event(self, digest, installation_id, owner_id, ids):
        with runtime_transaction(self.engine) as conn:
            return conn.execute(text("""
                SELECT zerovant.accept_github_app_event(:digest, :id, :owner, CAST(:ids AS bigint[]), :now)
            """), {"digest": digest, "id": installation_id, "owner": owner_id, "ids": ids,
                   "now": int(time.time())}).scalar_one()
