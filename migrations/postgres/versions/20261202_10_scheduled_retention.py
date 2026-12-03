"""Expose cutoff-buffered retention only to the database operator."""

from alembic import op

revision = "20261202_10"
down_revision = "20261201_09"
branch_labels = None
depends_on = None


def upgrade():
    op.execute("""
        CREATE FUNCTION zerovant.expire_workspace_records()
        RETURNS TABLE (scans_deleted bigint, audit_deleted bigint)
        LANGUAGE plpgsql SECURITY INVOKER SET search_path = pg_catalog AS $$
        DECLARE cutoff timestamptz := statement_timestamp() - interval '29 days';
        BEGIN
            IF current_user <> (SELECT pg_get_userbyid(nspowner) FROM pg_namespace WHERE nspname = 'zerovant')
            THEN
                RAISE EXCEPTION 'Retention requires the ZEROVANT schema owner' USING ERRCODE = '42501';
            END IF;

            DELETE FROM zerovant.scans
            WHERE CASE
                WHEN pg_input_is_valid(scanned_at, 'timestamp without time zone')
                THEN NOT isfinite(scanned_at::timestamp) OR scanned_at::timestamp <= timezone('UTC', cutoff)
                ELSE true
            END;
            GET DIAGNOSTICS scans_deleted = ROW_COUNT;

            DELETE FROM zerovant.audit_events WHERE occurred_at <= cutoff;
            GET DIAGNOSTICS audit_deleted = ROW_COUNT;
            RETURN NEXT;
        END;
        $$;
        REVOKE ALL ON FUNCTION zerovant.expire_workspace_records() FROM PUBLIC, zerovant_runtime;
    """)


def downgrade():
    op.execute("DROP FUNCTION zerovant.expire_workspace_records()")
