"""Copy an offline hosted state snapshot using SQLite's backup interface."""

import json
import re
import sqlite3
from contextlib import closing
from pathlib import Path

import click
from flask import current_app
from flask.cli import with_appcontext

from app.storage.db import get_db_connection

MANIFEST = "snapshot.json"


def _read_database(path: Path):
    if path.is_symlink() or not path.is_file():
        raise ValueError("A required database file is missing or is a symbolic link.")
    return sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)


def _database_paths(root: Path) -> list[Path]:
    if (root / "workspaces").is_symlink():
        raise ValueError("The workspaces directory cannot be a symbolic link.")
    control = root / "accounts.db"
    with closing(_read_database(control)) as conn:
        account_ids = [row[0] for row in conn.execute("SELECT id FROM accounts ORDER BY id")]
    paths = [Path("accounts.db")]
    for account_id in account_ids:
        if not isinstance(account_id, str) or not re.fullmatch(r"[0-9a-f]{32}", account_id):
            raise ValueError("The snapshot contains an invalid account identifier.")
        relative = Path("workspaces") / f"{account_id}.db"
        if (root / relative).exists() or (root / relative).is_symlink():
            paths.append(relative)
    return paths


def copy_hosted_state(source: Path, target: Path, *, restore: bool = False) -> int:
    """Copy each required database into a new directory and validate the copy."""
    source = source.resolve()
    target = target.resolve()
    if target == source or source in target.parents:
        raise ValueError("Choose a new directory outside the source data tree.")

    paths = _database_paths(source)
    if restore:
        manifest = json.loads((source / MANIFEST).read_text(encoding="utf-8"))
        if manifest != {"format": 1, "databases": len(paths)}:
            raise ValueError("The source does not contain a complete hosted snapshot.")

    target.mkdir(mode=0o700, parents=True, exist_ok=False)
    for relative in paths:
        with closing(_read_database(source / relative)) as old, closing(get_db_connection(target / relative)) as new:
            old.backup(new)
            if relative.name == "accounts.db":
                # A disaster recovery copy must not recreate any previous browser session.
                with new:
                    new.execute("DELETE FROM account_sessions")
            if [row[0] for row in new.execute("PRAGMA quick_check")] != ["ok"]:
                raise ValueError("SQLite could not validate a copied database.")
            if new.execute("PRAGMA foreign_key_check").fetchone() is not None:
                raise ValueError("A copied database has invalid foreign keys.")

    if not restore:
        (target / MANIFEST).write_text(json.dumps({"format": 1, "databases": len(paths)}) + "\n", encoding="utf-8")
    return len(paths)


@click.command("hosted-backup")
@click.argument("destination", type=click.Path(path_type=Path))
@with_appcontext
def hosted_backup(destination: Path):
    """Snapshot the hosted control and workspace databases into a new directory."""
    root = current_app.extensions["hosted_accounts"].root
    try:
        count = copy_hosted_state(root, destination)
    except (OSError, sqlite3.Error, ValueError):
        raise click.ClickException("Backup failed. Use a new private destination and verify the source.") from None
    click.echo(f"Verified {count} database copies in the new snapshot.")


@click.command("hosted-restore")
@click.argument("snapshot", type=click.Path(exists=True, file_okay=False, path_type=Path))
@click.argument("destination", type=click.Path(path_type=Path))
def hosted_restore(snapshot: Path, destination: Path):
    """Restore a validated snapshot into a new data directory without overwriting live files."""
    try:
        count = copy_hosted_state(snapshot, destination, restore=True)
    except (OSError, sqlite3.Error, ValueError):
        raise click.ClickException("Restore failed. Verify the snapshot and use a new private destination.") from None
    click.echo(f"Verified {count} restored databases. Previous browser sessions remain revoked.")
