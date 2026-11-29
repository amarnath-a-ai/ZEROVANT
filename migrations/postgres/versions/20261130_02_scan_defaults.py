"""Bind live storage inserts to the transaction workspace and add UTC defaults."""

import sqlalchemy as sa
from alembic import op

revision = "20261130_02"
down_revision = "20261130_01"
branch_labels = None
depends_on = None

SCHEMA = "zerovant"
STORED_SCAN_TABLES = ("repos", "scans", "workflows", "findings", "chains", "explanations")


def upgrade():
    scope = sa.text("NULLIF(current_setting('zerovant.workspace_id', true), '')::uuid")
    utc = sa.text("to_char(timezone('UTC', clock_timestamp()), 'YYYY-MM-DD HH24:MI:SS')")
    for table in STORED_SCAN_TABLES:
        op.alter_column(table, "workspace_id", server_default=scope, schema=SCHEMA)
    op.alter_column("repos", "created_at", server_default=utc, schema=SCHEMA)
    op.alter_column("scans", "scanned_at", server_default=utc, schema=SCHEMA)


def downgrade():
    for table in STORED_SCAN_TABLES:
        op.alter_column(table, "workspace_id", server_default=None, schema=SCHEMA)
    op.alter_column("repos", "created_at", server_default=None, schema=SCHEMA)
    op.alter_column("scans", "scanned_at", server_default=None, schema=SCHEMA)
