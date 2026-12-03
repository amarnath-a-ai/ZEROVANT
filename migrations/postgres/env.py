"""Apply PostgreSQL migrations with a dedicated operator connection."""

import os

from alembic import context
from sqlalchemy.exc import SQLAlchemyError

from app.storage.postgres import create_postgres_engine


def run_migrations():
    if context.is_offline_mode():
        raise RuntimeError("Use an explicit PostgreSQL migration connection.")
    url = os.environ.get("ZEROVANT_MIGRATION_DATABASE_URL")
    if not url:
        raise RuntimeError("Set ZEROVANT_MIGRATION_DATABASE_URL in the operator environment.")
    engine = create_postgres_engine(url)
    try:
        with engine.begin() as connection:
            connection.exec_driver_sql("CREATE SCHEMA IF NOT EXISTS zerovant_migrations")
            connection.exec_driver_sql("REVOKE ALL ON SCHEMA zerovant_migrations FROM PUBLIC")
            context.configure(
                connection=connection,
                version_table_schema="zerovant_migrations",
                transactional_ddl=True,
            )
            with context.begin_transaction():
                context.run_migrations()
    except SQLAlchemyError:
        raise RuntimeError("PostgreSQL migration failed. Verify the operator role, schema and connection.") from None
    finally:
        engine.dispose()


run_migrations()
