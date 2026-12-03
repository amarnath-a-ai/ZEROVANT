"""Operator-only provisioning for hosted PostgreSQL staging."""

import os
from contextlib import contextmanager
from uuid import uuid4

import click
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError, SQLAlchemyError

from app.storage.accounts import MAX_HOSTED_ACCOUNTS, _password_hash, normalize_username
from app.storage.postgres import create_postgres_engine


@contextmanager
def operator_connection():
    url = os.environ.get("ZEROVANT_MIGRATION_DATABASE_URL")
    if not url:
        raise click.ClickException("Set ZEROVANT_MIGRATION_DATABASE_URL in the operator shell.")
    engine = None
    try:
        engine = create_postgres_engine(url)
        with engine.begin() as conn:
            conn.exec_driver_sql("SET LOCAL statement_timeout = '10s'")
            conn.exec_driver_sql("SET LOCAL lock_timeout = '3s'")
            owner = conn.execute(text("""
                SELECT nspowner = (SELECT oid FROM pg_catalog.pg_roles WHERE rolname = current_user)
                FROM pg_catalog.pg_namespace WHERE nspname = 'zerovant'
            """)).scalar_one_or_none()
            if not owner:
                raise click.ClickException("Use the PostgreSQL migration owner in this operator shell.")
            yield conn
    except IntegrityError:
        raise click.ClickException("The account could not be provisioned. Check for a duplicate username.") from None
    except (ValueError, SQLAlchemyError):
        raise click.ClickException("PostgreSQL account operation failed. Verify the connection and migrations.") from None
    finally:
        if engine is not None:
            engine.dispose()


def _name(username: str) -> str:
    name = normalize_username(username)
    if name is None:
        raise click.ClickException("Use 3–64 ASCII letters, numbers, periods, underscores or hyphens.")
    return name


def _prompt_for_password() -> str:
    try:
        return _password_hash(click.prompt("Password", hide_input=True, confirmation_prompt=True))
    except ValueError as exc:
        raise click.ClickException(str(exc)) from None


@click.group()
def main():
    """Manage local, operator-provisioned hosted identities."""


@main.command("add")
@click.argument("username")
def add_account(username: str):
    name = _name(username)
    values = {"user": uuid4(), "workspace": uuid4(), "name": name, "password": _prompt_for_password()}
    with operator_connection() as conn:
        conn.execute(text("SELECT pg_advisory_xact_lock(51107139)"))
        if conn.execute(text("SELECT count(*) FROM zerovant.hosted_logins")).scalar_one() >= MAX_HOSTED_ACCOUNTS:
            raise click.ClickException("This hosted instance has reached its account limit.")
        conn.execute(text("INSERT INTO zerovant.users (id) VALUES (:user)"), values)
        conn.execute(text("""
            INSERT INTO zerovant.workspaces (id, name, kind) VALUES (:workspace, :name, 'personal')
        """), values)
        conn.execute(text("""
            INSERT INTO zerovant.memberships (workspace_id, user_id, role) VALUES (:workspace, :user, 'owner')
        """), values)
        conn.execute(text("""
            INSERT INTO zerovant.hosted_logins (user_id, workspace_id, username, password_hash)
            VALUES (:user, :workspace, :name, :password)
        """), values)
    click.echo("Account created.")


def _update_account(name: str, password_hash: str | None = None) -> None:
    with operator_connection() as conn:
        user_id = conn.execute(text("""
            SELECT u.id FROM zerovant.users u JOIN zerovant.hosted_logins l ON u.id = l.user_id
            WHERE l.username = :name AND u.enabled FOR UPDATE OF u
        """), {"name": name}).scalar_one_or_none()
        if user_id is None:
            raise click.ClickException("Active account not found.")
        if password_hash is None:
            conn.execute(text("UPDATE zerovant.users SET enabled = false WHERE id = :id"), {"id": user_id})
        else:
            conn.execute(text("""
                UPDATE zerovant.hosted_logins SET password_hash = :password WHERE user_id = :id
            """), {"id": user_id, "password": password_hash})
        conn.execute(text("DELETE FROM zerovant.hosted_sessions WHERE user_id = :id"), {"id": user_id})
    click.echo("Account updated and sessions revoked.")


@main.command("reset-password")
@click.argument("username")
def reset_password(username: str):
    _update_account(_name(username), _prompt_for_password())


@main.command("disable")
@click.argument("username")
def disable_account(username: str):
    _update_account(_name(username))


if __name__ == "__main__":
    main()
