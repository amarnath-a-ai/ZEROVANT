"""Initialize and verify the dedicated Supabase database from an operator console."""

import argparse
import os
import re
import sys
import tempfile
import urllib.request
from getpass import getpass
from pathlib import Path

import psycopg
from alembic import command
from alembic.config import Config
from psycopg import ClientCursor, sql
from sqlalchemy.engine import URL

from app.storage.postgres_hosted import start_postgres

CA_URL = "https://supabase-downloads.s3-ap-southeast-1.amazonaws.com/prod/ssl/prod-ca-2021.crt"
HOST = "aws-0-eu-central-1.pooler.supabase.com"
GROUP = "zerovant_runtime"
MIGRATION = "zv_migration"
RUNTIME = "zv_runtime"


class BootstrapError(ValueError):
    """A validation message safe to show in the operator console."""


def prompt_password(label):
    password = getpass(f"{label}: ")
    if not password:
        raise BootstrapError("A password prompt was left empty.")
    return password


def bootstrap_roles(connection, migration_password, runtime_password):
    roles = connection.execute(
        """SELECT rolname, rolcanlogin,
                  rolsuper OR rolbypassrls OR rolcreatedb OR rolcreaterole OR rolreplication
           FROM pg_roles WHERE rolname = ANY(%s)""",
        ([GROUP, MIGRATION, RUNTIME],),
    ).fetchall()
    if roles:
        if set(roles) != {(GROUP, False, False), (MIGRATION, True, False), (RUNTIME, True, False)}:
            raise BootstrapError("Unexpected role configuration. Review it before retrying.")
        grants = connection.execute(
            """SELECT member.rolname, granted.rolname
               FROM pg_auth_members AS membership
               JOIN pg_roles AS member ON member.oid = membership.member
               JOIN pg_roles AS granted ON granted.oid = membership.roleid
               WHERE member.rolname = ANY(%s)""",
            ([GROUP, MIGRATION, RUNTIME],),
        ).fetchall()
        if set(grants) != {(RUNTIME, GROUP)}:
            raise BootstrapError("Unexpected role configuration. Review it before retrying.")
        return
    if connection.execute("SELECT to_regnamespace('zerovant') IS NOT NULL").fetchone()[0]:
        raise BootstrapError("The application schema already exists. Review its ownership.")

    connection.execute("CREATE ROLE zerovant_runtime NOLOGIN NOSUPERUSER NOBYPASSRLS")
    with ClientCursor(connection) as cursor:
        for role, password in ((MIGRATION, migration_password), (RUNTIME, runtime_password)):
            verifier = connection.pgconn.encrypt_password(password.encode(), role.encode(), b"scram-sha-256")
            cursor.execute(
                sql.SQL("CREATE ROLE {} LOGIN NOSUPERUSER NOBYPASSRLS PASSWORD {}").format(
                    sql.Identifier(role), sql.Literal(verifier.decode("ascii")),
                ),
            )
    connection.execute("GRANT zerovant_runtime TO zv_runtime")
    connection.execute("GRANT CREATE ON DATABASE postgres TO zv_migration")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--project-ref", required=True, help="The approved GitHub Auth project reference.")
    project_ref = parser.parse_args().project_ref
    if not re.fullmatch(r"[a-z0-9]{20}", project_ref):
        parser.error("Expected the Supabase dashboard project reference.")
    if not (sys.stdin.isatty() and sys.stderr.isatty()):
        parser.error("Run this command in an interactive console.")
    for name in tuple(os.environ):
        if name.startswith("PG"):
            os.environ.pop(name, None)

    stage = "downloading the provider CA"
    try:
        with urllib.request.urlopen(CA_URL, timeout=10) as response:
            certificate = response.read(16385)
            if response.geturl() != CA_URL or len(certificate) > 16384:
                raise BootstrapError("Unexpected CA download.")
        with tempfile.TemporaryDirectory(prefix="zerovant-db-ca-") as directory:
            ca_file = Path(directory) / "supabase.crt"
            ca_file.write_bytes(certificate)
            options = {
                "sslmode": "verify-full",
                "sslrootcert": str(ca_file),
                "gssencmode": "disable",
                "passfile": str(Path(directory) / "unused.pgpass"),
            }
            administrator = prompt_password("Existing zerovant-github database administrator password")
            migration = prompt_password("Separate migration password from your password manager")
            runtime = prompt_password("Separate runtime password from your password manager")
            if len({administrator, migration, runtime}) != 3 or min(len(migration), len(runtime)) < 24:
                raise BootstrapError("Use distinct role passwords of at least 24 characters.")
            stage = "configuring the dedicated roles"
            try:
                with psycopg.connect(
                    host=HOST, port=5432, dbname="postgres", user=f"postgres.{project_ref}",
                    password=administrator, connect_timeout=8, **options,
                ) as connection:
                    bootstrap_roles(connection, migration, runtime)
            finally:
                del administrator

            stage = "applying Alembic migrations"
            migration_url = URL.create(
                "postgresql+psycopg", f"{MIGRATION}.{project_ref}", migration,
                HOST, 5432, "postgres", options,
            )
            os.environ["ZEROVANT_MIGRATION_DATABASE_URL"] = migration_url.render_as_string(hide_password=False)
            try:
                command.upgrade(Config("alembic.ini"), "head")
            finally:
                os.environ.pop("ZEROVANT_MIGRATION_DATABASE_URL", None)

            stage = "verifying restricted runtime readiness"
            runtime_url = migration_url.set(username=f"{RUNTIME}.{project_ref}", password=runtime)
            engine = start_postgres(runtime_url.render_as_string(hide_password=False))
            engine.dispose()
    except BootstrapError as error:
        raise SystemExit(str(error)) from None
    except Exception as error:
        # Driver and migration errors may include a connection string.
        sqlstate = error.sqlstate if isinstance(error, psycopg.Error) else None
        details = f" SQLSTATE {sqlstate}." if sqlstate else ""
        raise SystemExit(f"Database setup stopped while {stage}.{details}") from None
    print("Migrations applied and restricted runtime readiness verified over TLS.")


if __name__ == "__main__":
    main()
