"""Add isolated PostgreSQL workspaces and existing scan records."""

import sqlalchemy as sa
from alembic import op

revision = "20261130_01"
down_revision = None
branch_labels = None
depends_on = None

SCHEMA = "zerovant"
STORED_SCAN_TABLES = ("repos", "scans", "workflows", "findings", "chains", "explanations")


def _record_table(name, *fields):
    op.create_table(
        name,
        sa.Column("workspace_id", sa.Uuid(), sa.ForeignKey("zerovant.workspaces.id", ondelete="CASCADE"), primary_key=True),
        sa.Column("id", sa.Text(), primary_key=True),
        *fields,
        schema=SCHEMA,
    )


def _related_record(field, table):
    return sa.ForeignKeyConstraint(
        ("workspace_id", field), (f"zerovant.{table}.workspace_id", f"zerovant.{table}.id"), ondelete="CASCADE",
    )


def _required_text(name):
    return sa.Column(name, sa.Text(), nullable=False)


def _enable_rls(table):
    # Identifiers are fixed by this revision. No values come from requests or data.
    op.execute(f"ALTER TABLE zerovant.{table} ENABLE ROW LEVEL SECURITY")
    op.execute(f"ALTER TABLE zerovant.{table} FORCE ROW LEVEL SECURITY")


def _workspace_record_policies(table):
    target = f"zerovant.{table}"
    read = "zerovant.can_access_workspace(workspace_id, false)"
    write = "zerovant.can_access_workspace(workspace_id, true)"
    policies = {
        "SELECT": f"USING ({read})",
        "INSERT": f"WITH CHECK ({write})",
        "UPDATE": f"USING ({write}) WITH CHECK ({write})",
        "DELETE": f"USING ({write})",
    }
    _enable_rls(table)
    for action, clause in policies.items():
        op.execute(f"CREATE POLICY workspace_{action.lower()} ON {target} FOR {action} TO zerovant_runtime {clause}")
    op.execute(f"GRANT SELECT, INSERT, UPDATE, DELETE ON {target} TO zerovant_runtime")


def upgrade():
    op.execute("CREATE SCHEMA zerovant")
    op.execute("REVOKE ALL ON SCHEMA zerovant FROM PUBLIC")
    op.execute("GRANT USAGE ON SCHEMA zerovant TO zerovant_runtime")
    op.create_table(
        "users", sa.Column("id", sa.Uuid(), primary_key=True), schema=SCHEMA,
    )
    op.create_table(
        "workspaces", sa.Column("id", sa.Uuid(), primary_key=True),
        _required_text("name"), _required_text("kind"),
        sa.CheckConstraint("kind IN ('personal', 'organization')", name="workspace_kind"),
        schema=SCHEMA,
    )
    op.create_table(
        "memberships",
        sa.Column("workspace_id", sa.Uuid(), sa.ForeignKey("zerovant.workspaces.id", ondelete="CASCADE"), primary_key=True),
        sa.Column("user_id", sa.Uuid(), sa.ForeignKey("zerovant.users.id", ondelete="CASCADE"), primary_key=True),
        _required_text("role"),
        sa.CheckConstraint("role IN ('owner', 'editor', 'viewer')", name="membership_role"),
        schema=SCHEMA,
    )
    op.execute("""
        CREATE FUNCTION zerovant.can_access_workspace(target uuid, write_access boolean)
        RETURNS boolean LANGUAGE sql STABLE SECURITY INVOKER
        SET search_path = pg_catalog
        AS $$
            SELECT target::text = current_setting('zerovant.workspace_id', true)
              AND EXISTS (
                  SELECT 1 FROM zerovant.memberships AS member
                  WHERE member.workspace_id = target
                    AND member.user_id::text = current_setting('zerovant.user_id', true)
                    AND (NOT write_access OR member.role IN ('owner', 'editor'))
              )
        $$;
    """)
    op.execute("REVOKE ALL ON FUNCTION zerovant.can_access_workspace(uuid, boolean) FROM PUBLIC")
    op.execute("GRANT EXECUTE ON FUNCTION zerovant.can_access_workspace(uuid, boolean) TO zerovant_runtime")

    _enable_rls("users")
    _enable_rls("workspaces")
    _enable_rls("memberships")
    op.execute("""
        CREATE POLICY own_user ON zerovant.users FOR SELECT TO zerovant_runtime
        USING (id::text = current_setting('zerovant.user_id', true))
    """)
    op.execute("""
        CREATE POLICY own_membership ON zerovant.memberships FOR SELECT TO zerovant_runtime
        USING (workspace_id::text = current_setting('zerovant.workspace_id', true)
               AND user_id::text = current_setting('zerovant.user_id', true))
    """)
    op.execute("""
        CREATE POLICY own_workspace ON zerovant.workspaces FOR SELECT TO zerovant_runtime
        USING (zerovant.can_access_workspace(id, false))
    """)
    op.execute("GRANT SELECT ON zerovant.users, zerovant.workspaces, zerovant.memberships TO zerovant_runtime")

    _record_table(
        "repos",
        _required_text("name"), sa.Column("url", sa.Text()), sa.Column("created_at", sa.Text()),
        sa.UniqueConstraint("workspace_id", "name", name="workspace_repo_name"),
    )
    _record_table(
        "scans",
        _required_text("repo_id"), sa.Column("commit_sha", sa.Text()), sa.Column("ref", sa.Text()),
        sa.Column("scanned_at", sa.Text()), sa.Column("repo_score", sa.Float(precision=53), nullable=False),
        _required_text("risk_level"), sa.Column("finding_count", sa.Integer(), nullable=False),
        sa.Column("chain_count", sa.Integer(), nullable=False), _required_text("source_type"),
        sa.Column("severity_dist_json", sa.Text()),
        sa.Column("sort_order", sa.BigInteger(), sa.Identity(), nullable=False),
        _related_record("repo_id", "repos"),
    )
    _record_table(
        "workflows",
        _required_text("scan_id"), _required_text("file_path"), sa.Column("name", sa.Text()),
        sa.Column("triggers_json", sa.Text()), sa.Column("line_count", sa.Integer()),
        _related_record("scan_id", "scans"),
    )
    _record_table(
        "findings",
        _required_text("scan_id"), _required_text("rule_id"), _required_text("title"),
        _required_text("severity"), _required_text("file_path"), sa.Column("job_id", sa.Text()),
        sa.Column("step_id", sa.Text()), sa.Column("line_number", sa.Integer(), nullable=False),
        sa.Column("evidence", sa.Text()), sa.Column("tags_json", sa.Text()),
        sa.Column("base_score", sa.Float(precision=53), nullable=False),
        _required_text("fingerprint"), sa.Column("explanation_json", sa.Text()),
        _related_record("scan_id", "scans"),
    )
    _record_table(
        "chains",
        _required_text("scan_id"), _required_text("chain_type"), _required_text("finding_ids_json"),
        sa.Column("job_id", sa.Text()), sa.Column("nodes_json", sa.Text()), sa.Column("edges_json", sa.Text()),
        sa.Column("graph_json", sa.Text()), _required_text("narrative"),
        sa.Column("chain_score", sa.Float(precision=53), nullable=False), _related_record("scan_id", "scans"),
    )
    _record_table(
        "explanations",
        _required_text("scan_id"), _required_text("finding_id"), _required_text("what"),
        _required_text("why"), _required_text("how"), _required_text("fix_diff"), _required_text("source"),
        _related_record("scan_id", "scans"), _related_record("finding_id", "findings"),
    )
    for table in STORED_SCAN_TABLES:
        _workspace_record_policies(table)
    op.create_index("scans_workspace_history", "scans", ("workspace_id", "repo_id", "sort_order"), schema=SCHEMA)
    for table in ("workflows", "findings", "chains", "explanations"):
        op.create_index(f"{table}_workspace_scan", table, ("workspace_id", "scan_id"), schema=SCHEMA)
    op.create_index("findings_workspace_fingerprint", "findings", ("workspace_id", "fingerprint"), schema=SCHEMA)


def downgrade():
    for table in reversed(STORED_SCAN_TABLES):
        op.drop_table(table, schema=SCHEMA)
    op.execute("DROP POLICY own_workspace ON zerovant.workspaces")
    op.execute("DROP FUNCTION zerovant.can_access_workspace(uuid, boolean)")
    op.drop_table("memberships", schema=SCHEMA)
    op.drop_table("workspaces", schema=SCHEMA)
    op.drop_table("users", schema=SCHEMA)
    op.execute("DROP SCHEMA zerovant")
