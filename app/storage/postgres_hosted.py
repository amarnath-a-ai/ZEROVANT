"""PostgreSQL account and quota services for the hosted application."""

import secrets
import time
from dataclasses import dataclass

from sqlalchemy import text
from sqlalchemy.engine import Connection, Engine, make_url
from sqlalchemy.exc import ArgumentError
from werkzeug.security import check_password_hash

from app.storage.accounts import SESSION_ID, _password_hash, _session_digest, normalize_username
from app.storage.errors import StorageError
from app.storage.postgres import (
    WorkspacePrincipal,
    create_postgres_engine,
    runtime_transaction,
    workspace_transaction,
)
from app.storage.postgres_repository import PostgresScanRepository

MANUAL_SCAN_LIMIT = 3
DAILY_SCAN_LIMIT = 24


@dataclass(frozen=True)
class VerifiedIdentity:
    """Identity asserted by a trusted provider adapter after verification."""

    issuer: str
    subject: str


def check_postgres_ready(engine: Engine) -> None:
    with runtime_transaction(engine) as conn:
        # Check control-plane capabilities and the existing scan relations without reading any records.
        conn.execute(text("SELECT * FROM zerovant.session_workspace('', 0)")).all()
        conn.execute(text("SELECT content_digest FROM zerovant.workflows LIMIT 0"))
        conn.execute(text("""
            SELECT s.id FROM zerovant.scans s
            JOIN zerovant.repos r ON r.workspace_id = s.workspace_id AND r.id = s.repo_id
            JOIN zerovant.monitors m ON m.workspace_id = s.workspace_id
            LEFT JOIN zerovant.monitor_jobs j ON j.workspace_id = m.workspace_id AND j.monitor_id = m.id
            JOIN zerovant.usage_quotas q ON q.workspace_id = s.workspace_id LIMIT 0
        """))
        if conn.execute(text(
            "SELECT to_regprocedure('zerovant.claim_monitor_work(text,bigint,bigint)') IS NOT NULL"
        )).scalar_one() is not True:
            raise StorageError("The monitoring migration is required.")


def start_postgres(database_url: str) -> Engine:
    engine = None
    try:
        url = make_url(database_url)
        if not url.host or url.query.keys() & {"host", "hostaddr", "port", "service", "dbname"}:
            raise ValueError("Use one explicit PostgreSQL host.")
        if url.host.lower() not in {"localhost", "127.0.0.1", "::1"} and url.query.get("sslmode") != "verify-full":
            raise ValueError("Remote PostgreSQL requires a verified TLS connection.")
        engine = create_postgres_engine(database_url)
        check_postgres_ready(engine)
    except (ArgumentError, ImportError, ValueError, StorageError):
        if engine is not None:
            engine.dispose()
        raise RuntimeError(
            "Hosted PostgreSQL startup failed. Verify the runtime connection, TLS, role and migrations."
        ) from None
    return engine


class PostgresAccounts:
    def __init__(self, engine: Engine):
        self.engine = engine
        self.external_only = False
        self._dummy_hash = _password_hash(secrets.token_urlsafe(32))

    def authenticate(self, username: str, password: str) -> str | None:
        if len(password.encode("utf-8")) > 256:
            return None
        with runtime_transaction(self.engine) as conn:
            actor = conn.execute(
                text("SELECT * FROM zerovant.login_record(:name)"), {"name": normalize_username(username)},
            ).mappings().one_or_none()
        password_hash = actor["password_hash"] if actor else self._dummy_hash
        if not check_password_hash(password_hash, password) or actor is None:
            return None
        token = secrets.token_urlsafe(32)
        with runtime_transaction(self.engine) as conn:
            issued = conn.execute(
                text("SELECT zerovant.issue_session(:user_id, :password_hash, :digest, :now)"),
                {"user_id": actor["user_id"], "password_hash": password_hash,
                 "digest": _session_digest(token), "now": int(time.time())},
            ).scalar_one()
        return token if issued else None

    def account_for_session(self, token: str) -> WorkspacePrincipal | None:
        if not SESSION_ID.fullmatch(token):
            return None
        return self._resolve(
            "SELECT * FROM zerovant.external_session_workspace(:digest, :now)" if self.external_only else
            "SELECT * FROM zerovant.session_workspace(:digest, :now)",
            {"digest": _session_digest(token), "now": int(time.time())},
        )

    def resolve_identity(self, identity: VerifiedIdentity) -> WorkspacePrincipal | None:
        """Resolve a verified issuer and subject. No HTTP input directly invokes this path."""
        if not identity.issuer or not identity.subject or max(len(identity.issuer), len(identity.subject)) > 512:
            return None
        return self._resolve(
            "SELECT * FROM zerovant.identity_workspace(:issuer, :subject)",
            {"issuer": identity.issuer, "subject": identity.subject},
        )

    def _resolve(self, statement: str, values: dict) -> WorkspacePrincipal | None:
        with runtime_transaction(self.engine) as conn:
            row = conn.execute(text(statement), values).mappings().one_or_none()
        return WorkspacePrincipal(**row) if row is not None else None

    def revoke_session(self, token: str) -> None:
        if SESSION_ID.fullmatch(token):
            with runtime_transaction(self.engine) as conn:
                conn.execute(text("SELECT zerovant.revoke_session(:digest)"), {"digest": _session_digest(token)})

    def repository_for(self, principal: WorkspacePrincipal) -> PostgresScanRepository:
        return PostgresScanRepository(self.engine, principal)

    def admit_scan(self, principal: WorkspacePrincipal, *, manual: bool = True) -> tuple[bool, int]:
        now = int(time.time())
        windows = [("scan_day", 86400, DAILY_SCAN_LIMIT)]
        if manual:
            windows.append(("manual_minute", 60, MANUAL_SCAN_LIMIT))
        try:
            with workspace_transaction(self.engine, principal, require_write=True) as conn:
                for bucket, seconds, limit in windows:
                    used = conn.execute(text("""
                        INSERT INTO zerovant.usage_quotas AS q (workspace_id, bucket, window_start, used)
                        VALUES (:workspace, :bucket, :start, 1)
                        ON CONFLICT (workspace_id, bucket) DO UPDATE SET window_start = excluded.window_start,
                            used = CASE WHEN q.window_start = excluded.window_start THEN q.used + 1 ELSE 1 END
                        WHERE q.window_start < excluded.window_start
                           OR (q.window_start = excluded.window_start AND q.used < :limit)
                        RETURNING used
                    """), {"workspace": principal.workspace_id, "bucket": bucket,
                           "start": now - now % seconds, "limit": limit}).scalar_one_or_none()
                    if used is None:
                        raise QuotaExceeded(seconds - now % seconds)
                audit(conn, principal, "scan_admitted")
        except QuotaExceeded as exc:
            return False, exc.retry_after
        return True, 0


class QuotaExceeded(Exception):
    def __init__(self, retry_after: int):
        self.retry_after = retry_after


def audit(conn: Connection, principal: WorkspacePrincipal, action: str) -> None:
    conn.execute(text("""
        INSERT INTO zerovant.audit_events (workspace_id, actor_id, action)
        VALUES (:workspace, :actor, :action)
    """), {"workspace": principal.workspace_id, "actor": principal.user_id, "action": action})
