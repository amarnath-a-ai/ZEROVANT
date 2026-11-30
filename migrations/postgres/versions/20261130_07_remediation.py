"""Store bounded validation evidence and owner approvals under workspace RLS."""

from alembic import op

revision = "20261130_07"
down_revision = "20261130_06"
branch_labels = None
depends_on = None


def upgrade():
    op.execute("""
        CREATE TABLE zerovant.remediation_proposals (
            workspace_id uuid NOT NULL, id text NOT NULL CHECK (id ~ '^[0-9a-f]{64}$'),
            repo_id text NOT NULL, scan_id text NOT NULL, finding_id text NOT NULL,
            base_sha text NOT NULL CHECK (base_sha ~ '^[0-9a-f]{40}$'),
            evidence jsonb NOT NULL CHECK (octet_length(evidence::text) <= 8192),
            created_by uuid REFERENCES zerovant.users ON DELETE SET NULL,
            created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
            approved_by uuid REFERENCES zerovant.users ON DELETE SET NULL,
            approved_at timestamptz,
            PRIMARY KEY (workspace_id, id),
            FOREIGN KEY (workspace_id, repo_id) REFERENCES zerovant.repos ON DELETE CASCADE,
            FOREIGN KEY (workspace_id, scan_id) REFERENCES zerovant.scans ON DELETE CASCADE
        );
        ALTER TABLE zerovant.remediation_proposals ENABLE ROW LEVEL SECURITY;
        ALTER TABLE zerovant.remediation_proposals FORCE ROW LEVEL SECURITY;
        CREATE POLICY visible_repo ON zerovant.remediation_proposals AS RESTRICTIVE TO zerovant_runtime
            USING (EXISTS (SELECT 1 FROM zerovant.scans s WHERE s.workspace_id = remediation_proposals.workspace_id
                AND s.id = remediation_proposals.scan_id AND s.repo_id = remediation_proposals.repo_id))
            WITH CHECK (EXISTS (SELECT 1 FROM zerovant.scans s WHERE s.workspace_id = remediation_proposals.workspace_id
                AND s.id = remediation_proposals.scan_id AND s.repo_id = remediation_proposals.repo_id
                AND s.commit_sha = remediation_proposals.base_sha));
        CREATE POLICY tenant_read ON zerovant.remediation_proposals FOR SELECT TO zerovant_runtime
            USING (zerovant.can_access_workspace(workspace_id, false));
        CREATE POLICY tenant_create ON zerovant.remediation_proposals FOR INSERT TO zerovant_runtime
            WITH CHECK (zerovant.can_access_workspace(workspace_id, true)
                AND created_by::text = current_setting('zerovant.user_id', true)
                AND approved_by IS NULL AND approved_at IS NULL);
        CREATE POLICY owner_approve ON zerovant.remediation_proposals FOR UPDATE TO zerovant_runtime
            USING (zerovant.can_manage_github(workspace_id) AND approved_at IS NULL)
            WITH CHECK (zerovant.can_manage_github(workspace_id) AND approved_at IS NOT NULL
                AND approved_by::text = current_setting('zerovant.user_id', true));
        GRANT SELECT, INSERT ON zerovant.remediation_proposals TO zerovant_runtime;
        GRANT UPDATE (approved_by, approved_at) ON zerovant.remediation_proposals TO zerovant_runtime;
    """)


def downgrade():
    op.execute("DROP TABLE zerovant.remediation_proposals")
