"""Bind GitHub App data and connection flows to existing tenants."""

from alembic import op

revision = "20261130_05"
down_revision = "20261130_04"
branch_labels = None
depends_on = None

ROUTINES = {
    "can_manage_github(uuid)": """
        CREATE FUNCTION zerovant.can_manage_github(target uuid)
        RETURNS boolean LANGUAGE sql STABLE SECURITY INVOKER SET search_path = pg_catalog AS $$
            SELECT zerovant.can_access_workspace(target, true)
               AND EXISTS (SELECT 1 FROM zerovant.memberships m WHERE m.workspace_id = target AND m.role = 'owner')
        $$
    """,
    "bound_github_owner(text,uuid,bigint)": """
        CREATE FUNCTION zerovant.bound_github_owner(session_hash text, target uuid, at_time bigint)
        RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
            SELECT EXISTS (
                SELECT 1 FROM zerovant.session_workspace(session_hash, at_time) s JOIN zerovant.memberships m
                  ON m.workspace_id = s.workspace_id AND m.user_id = s.user_id
                WHERE s.workspace_id = target AND m.role = 'owner'
            )
        $$
    """,
    "save_github_flow(text,text,text,text,uuid,jsonb,bigint)": """
        CREATE FUNCTION zerovant.save_github_flow(binding text, phase text, proof text, session_hash text,
                                                 target uuid, choices jsonb, at_time bigint)
        RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
        BEGIN
            IF phase NOT IN ('github_app', 'github_app_offer')
               OR NOT zerovant.bound_github_owner(session_hash, target, at_time) THEN RETURN false; END IF;
            PERFORM pg_advisory_xact_lock(51107140);
            DELETE FROM zerovant.oauth_flows WHERE expires_at <= at_time;
            IF (SELECT count(*) FROM zerovant.oauth_flows) >= 256 THEN RETURN false; END IF;
            INSERT INTO zerovant.oauth_flows (digest, provider, verifier, link_digest, expires_at, app_workspace, app_choices)
            VALUES (binding, phase, proof, session_hash, at_time + 300, target, choices);
            RETURN true;
        END
        $$
    """,
    "take_github_flow(text,text,text,uuid,bigint)": """
        CREATE FUNCTION zerovant.take_github_flow(binding text, phase text, session_hash text, target uuid, at_time bigint)
        RETURNS TABLE(verifier text, choices jsonb) LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog AS $$
            DELETE FROM zerovant.oauth_flows f
            WHERE f.digest = binding AND f.provider = phase AND phase IN ('github_app', 'github_app_offer')
              AND f.link_digest = session_hash AND f.app_workspace = target AND f.expires_at > at_time
              AND zerovant.bound_github_owner(session_hash, target, at_time)
            RETURNING f.verifier, f.app_choices
        $$
    """,
    "invalidate_github_access(bigint,bigint,bigint[])": """
        CREATE FUNCTION zerovant.invalidate_github_access(target_installation bigint, target_owner bigint,
                                                         removed_ids bigint[])
        RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
        BEGIN
            PERFORM 1 FROM zerovant.installations i
            WHERE i.installation_id = target_installation AND i.account_id = target_owner FOR UPDATE;
            IF NOT FOUND THEN RETURN; END IF;
            IF removed_ids IS NULL THEN
                UPDATE zerovant.installations SET active = false WHERE installation_id = target_installation;
            END IF;
            UPDATE zerovant.github_app_grants SET active = false
            WHERE installation_id = target_installation
              AND (removed_ids IS NULL OR repository_id = ANY(removed_ids));
        END
        $$
    """,
    "accept_github_app_event(text,bigint,bigint,bigint[],bigint)": """
        CREATE FUNCTION zerovant.accept_github_app_event(receipt text, target_installation bigint, target_owner bigint,
                                                       removed_ids bigint[], at_time bigint)
        RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
        DECLARE verified_owner bigint;
        BEGIN
            PERFORM pg_advisory_xact_lock(51107137);
            SELECT account_id INTO verified_owner FROM zerovant.installations i
            WHERE i.installation_id = target_installation AND i.account_id IS NOT NULL
              AND (target_owner IS NULL OR i.account_id = target_owner);
            IF NOT FOUND THEN RETURN 'ignored'; END IF;
            IF removed_ids IS NOT NULL AND NOT EXISTS (
                SELECT 1 FROM zerovant.github_app_grants WHERE installation_id = target_installation
                  AND repository_id = ANY(removed_ids)
            ) THEN RETURN 'ignored'; END IF;
            DELETE FROM zerovant.webhook_deliveries WHERE received_at <= at_time - 604800;
            IF EXISTS (SELECT 1 FROM zerovant.webhook_deliveries WHERE digest = receipt)
                THEN RETURN 'duplicate'; END IF;
            IF (SELECT count(*) FROM zerovant.webhook_deliveries) >= 10000 THEN RETURN 'full'; END IF;
            INSERT INTO zerovant.webhook_deliveries VALUES (receipt, at_time);
            PERFORM zerovant.invalidate_github_access(target_installation, verified_owner, removed_ids);
            RETURN 'accepted';
        END
        $$
    """,
    "flag_github_access(uuid,bigint,bigint[])": """
        CREATE FUNCTION zerovant.flag_github_access(target uuid, iid bigint, removed_ids bigint[])
        RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
        DECLARE owner_id bigint;
        BEGIN
            IF NOT zerovant.can_access_workspace(target, true) THEN RETURN; END IF;
            SELECT account_id INTO owner_id FROM zerovant.installations
            WHERE workspace_id = target AND installation_id = iid;
            IF owner_id IS NOT NULL THEN
                PERFORM zerovant.invalidate_github_access(iid, owner_id, removed_ids);
            END IF;
        END
        $$
    """,
}


def upgrade():
    op.execute("""
        ALTER TABLE zerovant.oauth_flows DROP CONSTRAINT oauth_flows_provider_check;
        ALTER TABLE zerovant.oauth_flows ADD CONSTRAINT oauth_flows_provider_check
            CHECK (provider IN ('github', 'google', 'github_app', 'github_app_offer'));
        ALTER TABLE zerovant.oauth_flows ADD COLUMN app_workspace uuid REFERENCES zerovant.workspaces ON DELETE CASCADE;
        ALTER TABLE zerovant.oauth_flows ADD COLUMN app_choices jsonb;
        ALTER TABLE zerovant.installations ADD COLUMN account_id bigint;
        ALTER TABLE zerovant.installations ADD COLUMN account_login text;
        ALTER TABLE zerovant.installations ADD COLUMN account_kind text CHECK (account_kind IN ('User', 'Organization'));
        ALTER TABLE zerovant.installations ADD COLUMN active boolean NOT NULL DEFAULT false;
        CREATE UNIQUE INDEX github_installation_owner ON zerovant.installations (installation_id)
            WHERE account_id IS NOT NULL;
        CREATE TABLE zerovant.github_app_grants (
            workspace_id uuid NOT NULL, installation_id bigint NOT NULL, repository_id bigint NOT NULL,
            active boolean NOT NULL DEFAULT true, private boolean NOT NULL,
            PRIMARY KEY (workspace_id, repository_id),
            UNIQUE (workspace_id, installation_id, repository_id),
            FOREIGN KEY (workspace_id, installation_id) REFERENCES zerovant.installations ON DELETE CASCADE
        );
        CREATE INDEX github_grants_installation ON zerovant.github_app_grants (installation_id, repository_id);
        ALTER TABLE zerovant.repos ADD COLUMN github_repo_id bigint;
        ALTER TABLE zerovant.repos ADD CONSTRAINT repo_github_grant_fk
            FOREIGN KEY (workspace_id, installation_id, github_repo_id)
            REFERENCES zerovant.github_app_grants (workspace_id, installation_id, repository_id)
            DEFERRABLE INITIALLY DEFERRED;
        ALTER TABLE zerovant.github_app_grants ENABLE ROW LEVEL SECURITY;
        ALTER TABLE zerovant.github_app_grants FORCE ROW LEVEL SECURITY;
        CREATE POLICY github_grants_read ON zerovant.github_app_grants FOR SELECT TO zerovant_runtime
            USING (zerovant.can_access_workspace(workspace_id, false));
        CREATE POLICY schema_owner ON zerovant.github_app_grants
            USING (current_user = (SELECT pg_get_userbyid(nspowner) FROM pg_catalog.pg_namespace
                                   WHERE nspname = 'zerovant'));
    """)
    for name, definition in ROUTINES.items():
        op.execute(definition)
        op.execute(f"REVOKE ALL ON FUNCTION zerovant.{name} FROM PUBLIC")
        if not name.startswith(("bound_github_owner(", "invalidate_github_access(")):
            op.execute(f"GRANT EXECUTE ON FUNCTION zerovant.{name} TO zerovant_runtime")
    op.execute("""
        CREATE POLICY github_installation_manage ON zerovant.installations FOR ALL TO zerovant_runtime
            USING (zerovant.can_manage_github(workspace_id)) WITH CHECK (zerovant.can_manage_github(workspace_id));
        CREATE POLICY github_grants_manage ON zerovant.github_app_grants FOR ALL TO zerovant_runtime
            USING (zerovant.can_manage_github(workspace_id)) WITH CHECK (zerovant.can_manage_github(workspace_id));
        GRANT INSERT, UPDATE ON zerovant.installations TO zerovant_runtime;
        GRANT SELECT, INSERT, UPDATE ON zerovant.github_app_grants TO zerovant_runtime;
        CREATE POLICY github_repo_visible ON zerovant.repos AS RESTRICTIVE FOR ALL TO zerovant_runtime
            USING ((github_repo_id IS NULL AND installation_id IS NULL) OR EXISTS (
                SELECT 1 FROM zerovant.github_app_grants g JOIN zerovant.installations i
                  ON i.installation_id = g.installation_id AND i.workspace_id = g.workspace_id
                WHERE g.workspace_id = repos.workspace_id AND g.repository_id = repos.github_repo_id
                  AND g.installation_id = repos.installation_id AND g.active AND i.active
            ));
        CREATE POLICY github_scan_visible ON zerovant.scans AS RESTRICTIVE FOR ALL TO zerovant_runtime
            USING (EXISTS (SELECT 1 FROM zerovant.repos r WHERE r.workspace_id = scans.workspace_id AND r.id = scans.repo_id));
    """)
    for table in ("workflows", "findings", "chains", "explanations"):
        op.execute(f"""
            CREATE POLICY github_child_visible ON zerovant.{table} AS RESTRICTIVE FOR SELECT TO zerovant_runtime
            USING (EXISTS (SELECT 1 FROM zerovant.scans s WHERE s.workspace_id = {table}.workspace_id
                                                           AND s.id = {table}.scan_id))
        """)


def downgrade():
    for table in ("workflows", "findings", "chains", "explanations"):
        op.execute(f"DROP POLICY github_child_visible ON zerovant.{table}")
    op.execute("""
        DROP POLICY github_scan_visible ON zerovant.scans;
        DROP POLICY github_repo_visible ON zerovant.repos;
        DROP POLICY github_installation_manage ON zerovant.installations;
        DROP POLICY github_grants_manage ON zerovant.github_app_grants;
        REVOKE INSERT, UPDATE ON zerovant.installations FROM zerovant_runtime;
        ALTER TABLE zerovant.repos DROP CONSTRAINT repo_github_grant_fk;
    """)
    # Preserve the quarantine by refusing to downgrade databases with private App scan history.
    op.execute("""
        DO $$ BEGIN
            IF EXISTS (SELECT 1 FROM zerovant.github_app_grants)
                THEN RAISE EXCEPTION 'Archive App-connected workspaces before downgrading'; END IF;
        END $$
    """)
    for name in reversed(ROUTINES):
        op.execute(f"DROP FUNCTION zerovant.{name}")
    op.execute("""
        DROP TABLE zerovant.github_app_grants;
        ALTER TABLE zerovant.repos DROP COLUMN github_repo_id;
        DROP INDEX zerovant.github_installation_owner;
        ALTER TABLE zerovant.installations DROP COLUMN account_id, DROP COLUMN account_login,
            DROP COLUMN account_kind, DROP COLUMN active;
        DELETE FROM zerovant.oauth_flows WHERE provider IN ('github_app', 'github_app_offer');
        ALTER TABLE zerovant.oauth_flows DROP COLUMN app_workspace, DROP COLUMN app_choices;
        ALTER TABLE zerovant.oauth_flows DROP CONSTRAINT oauth_flows_provider_check;
        ALTER TABLE zerovant.oauth_flows ADD CONSTRAINT oauth_flows_provider_check
            CHECK (provider IN ('github', 'google'));
    """)
