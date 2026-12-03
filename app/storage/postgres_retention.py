"""Expire hosted scan and audit data from the operator environment."""

import argparse
import os

from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError

from app.storage.postgres import create_postgres_engine


def expire_records(connection):
    connection.execute(text("SET LOCAL statement_timeout = '30s'"))
    owner = connection.execute(text("""
        SELECT current_user = pg_get_userbyid(nspowner)
        FROM pg_catalog.pg_namespace WHERE nspname = 'zerovant'
    """)).scalar_one_or_none()
    if not owner:
        raise ValueError("Run retention as the ZEROVANT schema owner.")
    scans, audit = connection.execute(text("SELECT * FROM zerovant.expire_workspace_records()")).one()
    return scans, audit


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--apply", action="store_true", required=True, help="Delete expired application records.")
    parser.parse_args()
    engine = None
    try:
        engine = create_postgres_engine(os.environ["ZEROVANT_MIGRATION_DATABASE_URL"])
        with engine.begin() as connection:
            scans, audit = expire_records(connection)
    except (KeyError, ValueError, SQLAlchemyError):
        parser.exit(1, "Retention failed. Check the operator connection and schema version.\n")
    finally:
        if engine is not None:
            engine.dispose()
    print(f"Retention applied. Scans deleted: {scans}. Audit events deleted: {audit}.")


if __name__ == "__main__":
    main()
