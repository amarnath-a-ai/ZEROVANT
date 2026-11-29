"""Optional PostgreSQL connections for trusted, explicitly scoped storage operations."""

from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from uuid import UUID

from sqlalchemy import create_engine, text
from sqlalchemy.engine import Connection, Engine, make_url
from sqlalchemy.exc import ArgumentError, IntegrityError, SQLAlchemyError

from app.storage.errors import StorageError

DEFAULT_SCHEMA = "zerovant"
CAN_USE_RUNTIME_ROLE = text("""
    SELECT current_user = session_user
       AND pg_has_role(current_user, 'zerovant_runtime', 'USAGE')
       AND NOT EXISTS (
           SELECT 1 FROM pg_catalog.pg_roles
           WHERE (rolsuper OR rolbypassrls OR rolreplication
                  OR rolname IN ('pg_read_all_data', 'pg_write_all_data', 'pg_read_server_files',
                                 'pg_write_server_files', 'pg_execute_server_program'))
             AND pg_has_role(current_user, oid, 'MEMBER')
       )
       AND NOT EXISTS (
           SELECT 1 FROM pg_catalog.pg_namespace
           WHERE nspname = 'zerovant' AND pg_has_role(current_user, nspowner, 'MEMBER')
       )
       AND NOT has_schema_privilege(current_user, 'zerovant', 'CREATE')
       AND NOT EXISTS (
           SELECT 1 FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
           WHERE n.nspname = 'zerovant' AND pg_has_role(current_user, c.relowner, 'MEMBER')
       )
       AND NOT EXISTS (
           SELECT 1 FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
           WHERE n.nspname = 'zerovant' AND pg_has_role(current_user, p.proowner, 'MEMBER')
       )
       AND NOT EXISTS (
           SELECT 1 FROM pg_catalog.pg_roles
           WHERE (rolcreaterole OR rolcreatedb) AND pg_has_role(current_user, oid, 'MEMBER')
       )
""")


class WorkspaceAccessError(StorageError):
    """The authenticated user or database role cannot select this workspace."""


def create_postgres_engine(database_url: str) -> Engine:
    try:
        url = make_url(database_url)
    except (ArgumentError, ValueError, TypeError):
        raise ValueError("Invalid PostgreSQL connection configuration.") from None
    if url.drivername not in {"postgresql", "postgresql+psycopg"}:
        raise ValueError("Use a PostgreSQL connection with the psycopg driver.")
    return create_engine(
        url.set(drivername="postgresql+psycopg"), hide_parameters=True, pool_pre_ping=True,
        pool_size=2, max_overflow=0, pool_timeout=3, pool_recycle=300,
        connect_args={"connect_timeout": 5},
    )


@dataclass(frozen=True)
class WorkspacePrincipal:
    """User and workspace IDs resolved by the server before entering storage."""

    user_id: UUID
    workspace_id: UUID


@contextmanager
def runtime_transaction(engine: Engine, *, preserve_integrity_error: bool = False) -> Iterator[Connection]:
    """Use the restricted role and bound database work before serving a request."""
    try:
        with engine.begin() as conn:
            conn.exec_driver_sql("SET LOCAL statement_timeout = '10s'")
            conn.exec_driver_sql("SET LOCAL lock_timeout = '3s'")
            if not conn.execute(CAN_USE_RUNTIME_ROLE).scalar_one():
                raise WorkspaceAccessError("PostgreSQL runtime requires a non-owner role without RLS bypass.")
            yield conn
    except IntegrityError:
        if preserve_integrity_error:
            raise
        raise StorageError("PostgreSQL storage rejected the operation.") from None
    except SQLAlchemyError:
        raise StorageError("PostgreSQL storage is unavailable.") from None


@contextmanager
def workspace_transaction(
    engine: Engine, principal: WorkspacePrincipal, *, require_write: bool = False, preserve_integrity_error: bool = False,
) -> Iterator[Connection]:
    """Bind per-transaction RLS context and verify membership independently."""
    with runtime_transaction(engine, preserve_integrity_error=preserve_integrity_error) as conn:
        settings = {"user_id": str(principal.user_id), "workspace_id": str(principal.workspace_id)}
        conn.execute(text("""
            SELECT set_config('zerovant.user_id', :user_id, true),
                   set_config('zerovant.workspace_id', :workspace_id, true)
        """), settings)
        role = conn.execute(text("""
            SELECT m.role FROM zerovant.memberships m JOIN zerovant.users u ON u.id = m.user_id
            WHERE m.user_id = CAST(:user_id AS uuid) AND m.workspace_id = CAST(:workspace_id AS uuid)
              AND u.enabled
        """), settings).scalar_one_or_none()
        if role not in {"owner", "editor", "viewer"} or (require_write and role == "viewer"):
            raise WorkspaceAccessError("The user lacks the required workspace membership.")
        yield conn
