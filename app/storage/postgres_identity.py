"""Broker verified external identities into the existing PostgreSQL sessions."""

import secrets
import time
from uuid import UUID

from sqlalchemy import text
from sqlalchemy.engine import Engine

from app.storage.accounts import SESSION_ID, _session_digest
from app.storage.postgres import runtime_transaction
from app.storage.postgres_hosted import VerifiedIdentity


class ExternalIdentityStore:
    def __init__(self, engine: Engine):
        self.engine = engine

    def check_ready(self):
        # Resolve against a nonexistent digest to validate the installed capabilities cheaply.
        self.profile("")
        self._scalar("""
            SELECT user_id FROM zerovant.external_session_workspace(:digest, :now)
        """, {"digest": ""})

    def start(self, provider: str, link_session: str | None) -> tuple[str, str] | None:
        binding = secrets.token_urlsafe(32)
        verifier = secrets.token_urlsafe(48)
        started = self._scalar("SELECT zerovant.start_oauth(:binding, :provider, :verifier, :session, :now)", {
            "binding": _session_digest(binding), "provider": provider, "verifier": verifier,
            "session": _session_digest(link_session) if link_session else None,
        })
        return (binding, verifier) if started else None

    def consume(self, binding: str, provider: str, link_session: str | None) -> str | None:
        if not SESSION_ID.fullmatch(binding):
            return None
        return self._scalar("SELECT zerovant.consume_oauth(:binding, :provider, :session, :now)", {
            "binding": _session_digest(binding), "provider": provider,
            "session": _session_digest(link_session) if link_session else None,
        })

    def finish(self, identity: VerifiedIdentity, name: str, link_session: str | None) -> str | None:
        token = secrets.token_urlsafe(32)
        issued = self._scalar("SELECT zerovant.finish_oauth(:issuer, :subject, :name, :active, :new, :now)", {
            "issuer": identity.issuer, "subject": identity.subject, "name": name, "new": _session_digest(token),
            "active": _session_digest(link_session) if link_session else None,
        })
        return token if issued else None

    def profile(self, token: str) -> list[dict]:
        with runtime_transaction(self.engine) as conn:
            rows = conn.execute(text("SELECT * FROM zerovant.account_profile(:digest, :now)"), {
                "digest": _session_digest(token), "now": int(time.time()),
            }).mappings()
            return [dict(row) for row in rows]

    def switch_workspace(self, token: str, workspace: UUID) -> bool:
        return self._scalar("SELECT zerovant.switch_workspace(:digest, :workspace, :now)", {
            "digest": _session_digest(token), "workspace": workspace,
        })

    def delete_account(self, token: str) -> bool:
        return self._scalar("SELECT zerovant.delete_external_account(:digest, :now)", {
            "digest": _session_digest(token),
        })

    def _scalar(self, statement, params):
        with runtime_transaction(self.engine) as conn:
            return conn.execute(text(statement), params | {"now": int(time.time())}).scalar_one_or_none()
