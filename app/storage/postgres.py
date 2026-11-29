"""Optional PostgreSQL connections for trusted, explicitly scoped storage operations."""

from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from uuid import UUID

from sqlalchemy import create_engine, text
from sqlalchemy.engine import Connection, Engine, make_url
from sqlalchemy.exc import ArgumentError

DEFAULT_SCHEMA = "zerovant"
CAN_USE_RUNTIME_ROLE = text("""
    SELECT current_user = session_user
       AND pg_has_role(current_user, 'zerovant_runtime', 'USAGE')
       AND NOT EXISTS (
           SELECT 1 FROM pg_catalog.pg_roles
           WHERE (rolsuper OR rolbypassrls) AND pg_has_role(current_user, oid, 'MEMBER')
       )
       AND NOT EXISTS (
           SELECT 1 FROM pg_catalog.pg_namespace
           WHERE nspname = 'zerovant' AND pg_has_role(current_user, nspowner, 'MEMBER')
       )
""")


class WorkspaceAccessError(ValueError):
    """The authenticated user or database role cannot select this workspace."""


def create_postgres_engine(database_url: str) -> Engine:
    try:
        url = make_url(database_url)
    except ArgumentError:
        raise ValueError("Invalid PostgreSQL connection configuration.") from None
    if url.drivername not in {"postgresql", "postgresql+psycopg"}:
        raise ValueError("Use a PostgreSQL connection with the psycopg driver.")
    return create_engine(
        url.set(drivername="postgresql+psycopg"), hide_parameters=True, pool_pre_ping=True,
        pool_size=2, max_overflow=0, pool_timeout=3, connect_args={"connect_timeout": 5},
    )


@dataclass(frozen=True)
class WorkspacePrincipal:
    """User and workspace IDs resolved by the server before entering storage."""

    user_id: UUID
    workspace_id: UUID


@contextmanager
def workspace_transaction(
    engine: Engine, principal: WorkspacePrincipal, *, require_write: bool = False,
) -> Iterator[Connection]:
    """Bind per-transaction RLS context and verify membership independently."""
    with engine.begin() as conn:
        if not conn.execute(CAN_USE_RUNTIME_ROLE).scalar_one():
            raise WorkspaceAccessError("PostgreSQL runtime requires a non-owner role without RLS bypass.")
        settings = {"user_id": str(principal.user_id), "workspace_id": str(principal.workspace_id)}
        conn.execute(text("""
            SELECT set_config('zerovant.user_id', :user_id, true),
                   set_config('zerovant.workspace_id', :workspace_id, true),
                   set_config('statement_timeout', '10000', true)
        """), settings)
        role = conn.execute(text("""
            SELECT role FROM zerovant.memberships
            WHERE user_id = CAST(:user_id AS uuid) AND workspace_id = CAST(:workspace_id AS uuid)
        """), settings).scalar_one_or_none()
        if role not in {"owner", "editor", "viewer"} or (require_write and role == "viewer"):
            raise WorkspaceAccessError("The user lacks the required workspace membership.")
        yield conn
