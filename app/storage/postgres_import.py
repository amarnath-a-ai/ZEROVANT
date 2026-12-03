"""Copy existing SQLite scan records into a provisioned PostgreSQL workspace."""

import os
import sqlite3
from contextlib import closing
from pathlib import Path

import click
from sqlalchemy import MetaData, Table
from sqlalchemy.engine import Engine
from sqlalchemy.exc import SQLAlchemyError

from app.storage.errors import StorageError
from app.storage.postgres import (
    DEFAULT_SCHEMA,
    WorkspacePrincipal,
    create_postgres_engine,
    workspace_transaction,
)

SCAN_TABLES = ("repos", "scans", "workflows", "findings", "chains", "explanations")
BATCH_SIZE = 250
MAX_IMPORT_BYTES = 64 * 1024 * 1024


def import_scan_database(engine: Engine, source: Path, principal: WorkspacePrincipal) -> dict[str, int]:
    """Load one read-only SQLite snapshot in a single authorized write transaction."""
    if source.is_symlink() or not source.is_file() or source.stat().st_size > MAX_IMPORT_BYTES:
        raise ValueError("Select a regular SQLite database within the import size limit.")

    counts = {}
    metadata = MetaData()
    with closing(sqlite3.connect(source.resolve().as_uri() + "?mode=ro", uri=True)) as sqlite:
        sqlite.row_factory = sqlite3.Row
        sqlite.execute("BEGIN")
        with workspace_transaction(engine, principal, require_write=True, preserve_integrity_error=True) as postgres:
            for name in SCAN_TABLES:
                table = Table(name, metadata, schema=DEFAULT_SCHEMA, autoload_with=postgres)
                # Table names are fixed fields of the legacy format. Row values are bound.
                source_rows = sqlite.execute(f"SELECT * FROM {name} ORDER BY rowid")
                counts[name] = 0
                while rows := source_rows.fetchmany(BATCH_SIZE):
                    postgres.execute(table.insert(), [
                        dict(row) | {"workspace_id": principal.workspace_id} for row in rows
                    ])
                    counts[name] += len(rows)
    return counts


@click.command()
@click.argument("source", type=click.Path(exists=True, dir_okay=False, readable=True, path_type=Path))
@click.option("--user-id", type=click.UUID, required=True)
@click.option("--workspace-id", type=click.UUID, required=True)
def main(source, user_id, workspace_id):
    """Import a local scan database into an authorized PostgreSQL workspace."""
    url = os.environ.get("ZEROVANT_DATABASE_URL")
    if not url:
        raise click.ClickException("Set ZEROVANT_DATABASE_URL for the restricted runtime connection.")
    engine = None
    try:
        engine = create_postgres_engine(url)
        counts = import_scan_database(engine, source, WorkspacePrincipal(user_id, workspace_id))
    except (OSError, ValueError, sqlite3.Error, SQLAlchemyError, StorageError):
        raise click.ClickException("Import failed. Verify the snapshot, runtime role and workspace grant.") from None
    finally:
        if engine is not None:
            engine.dispose()
    click.echo(", ".join(f"{table}: {count}" for table, count in counts.items()))


if __name__ == "__main__":
    main()
