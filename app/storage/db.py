"""Database connection management and initialization using sqlite3."""

import os
import sqlite3
from collections.abc import Generator
from contextlib import contextmanager
from pathlib import Path

from app.config import Config
from app.storage.errors import DatabaseIntegrityError, StorageCapacityError, StorageError

SCHEMA_FILE = Path(__file__).resolve().parent / "schema.sql"
HOSTED_PAGE_SIZE = 4096
HOSTED_MAX_PAGES = 4096
HOSTED_WORKSPACE_MAX_BYTES = HOSTED_PAGE_SIZE * HOSTED_MAX_PAGES


def get_db_connection(db_path: str | Path | None = None, *, hosted_workspace: bool = False) -> sqlite3.Connection:
    """Create and return a configured sqlite3 connection with Row factory.

    Enforces foreign keys on every connection.
    """
    path_str = str(db_path) if db_path is not None else Config.DATABASE_PATH
    if path_str != ":memory:":
        Path(path_str).parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        if os.name == "posix":
            try:
                fd = os.open(path_str, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            except FileExistsError:
                os.chmod(path_str, 0o600)
            else:
                os.close(fd)
    conn = sqlite3.connect(path_str)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute("PRAGMA foreign_keys = ON;")
        if hosted_workspace:
            # SQLite PRAGMA values cannot be placeholder-bound. Both values come from fixed code.
            conn.execute(f"PRAGMA page_size = {HOSTED_PAGE_SIZE}")
            page_size = conn.execute("PRAGMA page_size").fetchone()[0]
            max_pages = conn.execute(f"PRAGMA max_page_count = {HOSTED_MAX_PAGES}").fetchone()[0]
            if page_size != HOSTED_PAGE_SIZE or max_pages != HOSTED_MAX_PAGES:
                raise StorageCapacityError("Workspace database exceeds its hosted size budget.")
    except Exception:
        conn.close()
        raise
    return conn


def init_db(db_path: str | Path | None = None, *, hosted_workspace: bool = False) -> None:
    """Initialize SQLite database tables and indexes from schema.sql."""
    conn = get_db_connection(db_path, hosted_workspace=hosted_workspace)
    try:
        schema = SCHEMA_FILE.read_text(encoding="utf-8")
        conn.executescript(schema)
        # Serialize inspection and upgrade across local Flask workers.
        if not any(row[1] == "content_digest" for row in conn.execute("PRAGMA table_info(workflows)")):
            conn.execute("BEGIN IMMEDIATE")
            if not any(row[1] == "content_digest" for row in conn.execute("PRAGMA table_info(workflows)")):
                conn.execute("ALTER TABLE workflows ADD COLUMN content_digest TEXT")
        conn.commit()
    except sqlite3.Error as exc:
        if getattr(exc, "sqlite_errorcode", None) == sqlite3.SQLITE_FULL:
            raise StorageCapacityError("Database storage limit reached.") from None
        raise StorageError(f"Failed to initialize database schema: {exc}") from exc
    finally:
        conn.close()


@contextmanager
def transaction(conn: sqlite3.Connection) -> Generator[sqlite3.Connection, None, None]:
    """Context manager for SQLite transactions with automatic commit/rollback.

    Wraps sqlite3 exceptions in custom StorageError / DatabaseIntegrityError.
    """
    try:
        with conn:
            yield conn
    except sqlite3.IntegrityError as exc:
        raise DatabaseIntegrityError(f"Database constraint violation: {exc}") from exc
    except sqlite3.Error as exc:
        if getattr(exc, "sqlite_errorcode", None) == sqlite3.SQLITE_FULL:
            raise StorageCapacityError("Database storage limit reached.") from None
        raise StorageError(f"Database transaction failure: {exc}") from exc
