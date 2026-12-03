"""Allow the migration owner to expire scan records without relaxing tenant RLS."""

from alembic import op

revision = "20261201_09"
down_revision = "20261201_08"
branch_labels = None
depends_on = None


def upgrade():
    for operation in ("SELECT", "DELETE"):
        op.execute(f"""
            CREATE POLICY retention_owner_{operation.lower()} ON zerovant.scans
            FOR {operation} USING (
                current_user = (
                    SELECT pg_get_userbyid(nspowner) FROM pg_catalog.pg_namespace
                    WHERE nspname = 'zerovant'
                )
            )
        """)


def downgrade():
    op.execute("DROP POLICY retention_owner_select ON zerovant.scans")
    op.execute("DROP POLICY retention_owner_delete ON zerovant.scans")
