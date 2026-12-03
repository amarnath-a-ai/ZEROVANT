"""Add the hosted control plane alongside the existing scan records."""

from alembic import op

revision = "20261130_03"
down_revision = "20261130_02"
branch_labels = None
depends_on = None

# The operator owns these routines and their backing tables. Runtime grants are explicit.
ROUTINES = {
    "login_record(text)": """
        CREATE FUNCTION zerovant.login_record(login_name text)
        RETURNS TABLE(user_id uuid, password_hash text)
        LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
            SELECT l.user_id, l.password_hash FROM zerovant.hosted_logins l
            JOIN zerovant.users u ON u.id = l.user_id
            WHERE l.username = login_name AND u.enabled
        $$
    """,
    "issue_session(uuid,text,text,bigint)": """
        CREATE FUNCTION zerovant.issue_session(actor uuid, verified_hash text, token_digest text, at_time bigint)
        RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
        BEGIN
            PERFORM 1 FROM zerovant.users u WHERE u.id = actor AND u.enabled FOR UPDATE;
            IF NOT FOUND OR NOT EXISTS (SELECT 1 FROM zerovant.hosted_logins l
                WHERE l.user_id = actor AND l.password_hash = verified_hash) THEN RETURN false; END IF;
            DELETE FROM zerovant.hosted_sessions WHERE expires_at <= at_time;
            INSERT INTO zerovant.hosted_sessions VALUES (token_digest, actor, at_time, at_time + 28800);
            DELETE FROM zerovant.hosted_sessions s WHERE s.user_id = actor AND s.digest IN (
                SELECT digest FROM zerovant.hosted_sessions
                WHERE user_id = actor ORDER BY issued_at DESC, (digest = token_digest) DESC, digest OFFSET 5
            );
            RETURN true;
        END
        $$
    """,
    "session_workspace(text,bigint)": """
        CREATE FUNCTION zerovant.session_workspace(token_digest text, at_time bigint)
        RETURNS TABLE(user_id uuid, workspace_id uuid)
        LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
            SELECT l.user_id, l.workspace_id FROM zerovant.hosted_sessions s
            JOIN zerovant.hosted_logins l ON l.user_id = s.user_id
            JOIN zerovant.users u ON u.id = l.user_id
            WHERE s.digest = token_digest AND s.expires_at > at_time AND u.enabled
        $$
    """,
    "revoke_session(text)": """
        CREATE FUNCTION zerovant.revoke_session(token_digest text)
        RETURNS void LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog AS $$
            DELETE FROM zerovant.hosted_sessions WHERE digest = token_digest
        $$
    """,
    "identity_workspace(text,text)": """
        CREATE FUNCTION zerovant.identity_workspace(identity_issuer text, identity_subject text)
        RETURNS TABLE(user_id uuid, workspace_id uuid)
        LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
            SELECT i.user_id, i.workspace_id FROM zerovant.external_identities i
            JOIN zerovant.users u ON u.id = i.user_id
            WHERE i.issuer = identity_issuer AND i.subject = identity_subject AND u.enabled
        $$
    """,
    "claim_monitor(text,bigint,bigint)": """
        CREATE FUNCTION zerovant.claim_monitor(lease text, at_time bigint, until_time bigint)
        RETURNS TABLE(id text, workspace_id uuid, user_id uuid, repository text, interval_hours integer,
                      commit_sha text, lease_id text)
        LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog AS $$
            WITH due AS (
                SELECT m.workspace_id, m.id, m.created_by AS user_id
                FROM zerovant.monitors m
                JOIN zerovant.users u ON u.id = m.created_by AND u.enabled
                JOIN zerovant.memberships a ON a.user_id = m.created_by AND a.workspace_id = m.workspace_id
                WHERE m.enabled AND m.next_check <= at_time
                  AND a.role IN ('owner', 'editor')
                  AND (m.lease_until IS NULL OR m.lease_until <= at_time)
                ORDER BY m.next_check, m.workspace_id, m.id
                LIMIT 1 FOR UPDATE OF m SKIP LOCKED
            )
            UPDATE zerovant.monitors m SET lease_id = lease, lease_until = until_time
            FROM due WHERE m.workspace_id = due.workspace_id AND m.id = due.id
            RETURNING m.id, m.workspace_id, due.user_id, m.repository, m.interval_hours, m.commit_sha, m.lease_id
        $$
    """,
    "accept_push(text,text,bigint)": """
        CREATE FUNCTION zerovant.accept_push(body_digest text, repo_slug text, at_time bigint)
        RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
        BEGIN
            PERFORM pg_advisory_xact_lock(51107137);
            DELETE FROM zerovant.webhook_deliveries WHERE received_at <= at_time - 604800;
            IF EXISTS (SELECT 1 FROM zerovant.webhook_deliveries WHERE digest = body_digest)
                THEN RETURN 'duplicate'; END IF;
            IF (SELECT count(*) FROM zerovant.webhook_deliveries) >= 10000 THEN RETURN 'full'; END IF;
            INSERT INTO zerovant.webhook_deliveries VALUES (body_digest, at_time);
            UPDATE zerovant.monitors m
            SET next_check = least(m.next_check, greatest(at_time, coalesce(m.last_checked, 0) + 900))
            WHERE m.repository = repo_slug AND m.enabled
              AND (m.lease_until IS NULL OR m.lease_until <= at_time)
              AND EXISTS (SELECT 1 FROM zerovant.users u WHERE u.id = m.created_by AND u.enabled);
            RETURN 'accepted';
        END
        $$
    """,
    "accept_tick(bigint,bigint)": """
        CREATE FUNCTION zerovant.accept_tick(tick_time bigint, at_time bigint)
        RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
        DECLARE previous zerovant.monitor_tick_gate%ROWTYPE;
        BEGIN
            PERFORM pg_advisory_xact_lock(51107138);
            SELECT * INTO previous FROM zerovant.monitor_tick_gate WHERE singleton;
            IF tick_time <= previous.issued_at THEN RETURN 'duplicate'; END IF;
            IF at_time - previous.accepted_at < 300 THEN RETURN 'busy'; END IF;
            INSERT INTO zerovant.monitor_tick_gate VALUES (true, tick_time, at_time)
            ON CONFLICT(singleton) DO UPDATE SET issued_at = excluded.issued_at, accepted_at = excluded.accepted_at;
            RETURN 'accepted';
        END
        $$
    """,
}

TABLES = (
    "hosted_logins", "hosted_sessions", "external_identities", "installations", "monitors",
    "webhook_deliveries", "monitor_tick_gate", "usage_quotas", "audit_events",
)


def _scan_policy(*, active_users: bool):
    activity = """
        AND EXISTS (
            SELECT 1 FROM zerovant.users u
            WHERE u.id::text = current_setting('zerovant.user_id', true) AND u.enabled
        )
    """ if active_users else ""
    op.execute(f"""
        CREATE OR REPLACE FUNCTION zerovant.can_access_workspace(target uuid, write_access boolean)
        RETURNS boolean LANGUAGE sql STABLE SECURITY INVOKER SET search_path = pg_catalog AS $$
            SELECT target::text = current_setting('zerovant.workspace_id', true)
              AND EXISTS (
                  SELECT 1 FROM zerovant.memberships AS member
                  WHERE member.workspace_id = target
                    AND member.user_id::text = current_setting('zerovant.user_id', true)
                    AND (NOT write_access OR member.role IN ('owner', 'editor'))
              ) {activity}
        $$
    """)


def upgrade():
    op.execute("""
        ALTER TABLE zerovant.users ADD COLUMN enabled boolean NOT NULL DEFAULT true;
        CREATE TABLE zerovant.hosted_logins (
            user_id uuid PRIMARY KEY REFERENCES zerovant.users(id) ON DELETE CASCADE,
            workspace_id uuid NOT NULL,
            username text UNIQUE NOT NULL, password_hash text NOT NULL,
            FOREIGN KEY (workspace_id, user_id) REFERENCES zerovant.memberships ON DELETE CASCADE
        );
        CREATE TABLE zerovant.hosted_sessions (
            digest text PRIMARY KEY, user_id uuid NOT NULL REFERENCES zerovant.hosted_logins ON DELETE CASCADE,
            issued_at bigint NOT NULL, expires_at bigint NOT NULL
        );
        CREATE INDEX hosted_sessions_owner ON zerovant.hosted_sessions (user_id);
        CREATE INDEX hosted_sessions_expiry ON zerovant.hosted_sessions (expires_at);
        CREATE TABLE zerovant.external_identities (
            issuer text NOT NULL, subject text NOT NULL, user_id uuid NOT NULL, workspace_id uuid NOT NULL,
            PRIMARY KEY (issuer, subject),
            FOREIGN KEY (workspace_id, user_id) REFERENCES zerovant.memberships ON DELETE CASCADE
        );
        CREATE TABLE zerovant.installations (
            workspace_id uuid NOT NULL REFERENCES zerovant.workspaces ON DELETE CASCADE,
            installation_id bigint NOT NULL CHECK (installation_id > 0),
            PRIMARY KEY (workspace_id, installation_id)
        );
        CREATE TABLE zerovant.monitors (
            workspace_id uuid NOT NULL REFERENCES zerovant.workspaces ON DELETE CASCADE,
            id text NOT NULL, created_by uuid NOT NULL,
            repository text NOT NULL, interval_hours integer NOT NULL CHECK (interval_hours BETWEEN 1 AND 168),
            enabled boolean NOT NULL DEFAULT true, next_check bigint NOT NULL,
            last_checked bigint, last_status text NOT NULL DEFAULT 'pending',
            commit_sha text, repo_id text, scan_id text, prior_scan_id text,
            lease_id text, lease_until bigint,
            PRIMARY KEY (workspace_id, id), UNIQUE (workspace_id, repository),
            FOREIGN KEY (workspace_id, created_by) REFERENCES zerovant.memberships ON DELETE CASCADE,
            FOREIGN KEY (workspace_id, repo_id) REFERENCES zerovant.repos,
            FOREIGN KEY (workspace_id, scan_id) REFERENCES zerovant.scans,
            FOREIGN KEY (workspace_id, prior_scan_id) REFERENCES zerovant.scans,
            CHECK ((lease_id IS NULL) = (lease_until IS NULL))
        );
        CREATE INDEX monitors_due ON zerovant.monitors (next_check, workspace_id, id) WHERE enabled;
        CREATE INDEX monitors_push ON zerovant.monitors (repository) WHERE enabled;
        CREATE TABLE zerovant.webhook_deliveries (digest text PRIMARY KEY, received_at bigint NOT NULL);
        CREATE INDEX webhook_delivery_expiry ON zerovant.webhook_deliveries (received_at);
        CREATE TABLE zerovant.monitor_tick_gate (
            singleton boolean PRIMARY KEY CHECK (singleton), issued_at bigint NOT NULL, accepted_at bigint NOT NULL
        );
        CREATE TABLE zerovant.usage_quotas (
            workspace_id uuid NOT NULL REFERENCES zerovant.workspaces ON DELETE CASCADE,
            bucket text NOT NULL CHECK (bucket IN ('manual_minute', 'scan_day')),
            window_start bigint NOT NULL, used integer NOT NULL CHECK (used > 0),
            PRIMARY KEY (workspace_id, bucket)
        );
        CREATE TABLE zerovant.audit_events (
            workspace_id uuid NOT NULL REFERENCES zerovant.workspaces ON DELETE CASCADE,
            id bigint GENERATED ALWAYS AS IDENTITY, actor_id uuid REFERENCES zerovant.users ON DELETE SET NULL,
            action text NOT NULL CHECK (action IN ('scan_admitted', 'monitor_added', 'monitor_changed', 'monitor_removed')),
            occurred_at timestamptz NOT NULL DEFAULT clock_timestamp(), PRIMARY KEY (workspace_id, id)
        );
        ALTER TABLE zerovant.repos ADD COLUMN installation_id bigint;
        ALTER TABLE zerovant.repos ADD CONSTRAINT repo_installation_fk
            FOREIGN KEY (workspace_id, installation_id) REFERENCES zerovant.installations;
    """)
    for name, definition in ROUTINES.items():
        op.execute(definition)
        op.execute(f"REVOKE ALL ON FUNCTION zerovant.{name} FROM PUBLIC")
        op.execute(f"GRANT EXECUTE ON FUNCTION zerovant.{name} TO zerovant_runtime")

    for table in ("installations", "monitors", "usage_quotas", "audit_events"):
        op.execute(f"ALTER TABLE zerovant.{table} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE zerovant.{table} FORCE ROW LEVEL SECURITY")
        op.execute(f"""
            CREATE POLICY tenant_read ON zerovant.{table} FOR SELECT TO zerovant_runtime
            USING (zerovant.can_access_workspace(workspace_id, false))
        """)
    # Explicit owner access for provisioning and the narrow definer functions.
    # The runtime role check rejects the schema owner and its members.
    for table in ("users", "workspaces", "memberships", "installations", "monitors", "audit_events"):
        op.execute(f"""
            CREATE POLICY schema_owner ON zerovant.{table}
            USING (current_user = (SELECT pg_get_userbyid(nspowner) FROM pg_catalog.pg_namespace
                                   WHERE nspname = 'zerovant'))
        """)
    for table in ("monitors", "usage_quotas"):
        op.execute(f"""
            CREATE POLICY tenant_write ON zerovant.{table} FOR ALL TO zerovant_runtime
            USING (zerovant.can_access_workspace(workspace_id, true))
            WITH CHECK (zerovant.can_access_workspace(workspace_id, true))
        """)
    op.execute("""
        CREATE POLICY tenant_audit_insert ON zerovant.audit_events FOR INSERT TO zerovant_runtime
        WITH CHECK (zerovant.can_access_workspace(workspace_id, true)
                    AND actor_id::text = current_setting('zerovant.user_id', true));
        GRANT SELECT ON zerovant.installations, zerovant.audit_events TO zerovant_runtime;
        GRANT INSERT ON zerovant.audit_events TO zerovant_runtime;
        GRANT SELECT, INSERT, UPDATE ON zerovant.usage_quotas TO zerovant_runtime;
        GRANT SELECT, INSERT, UPDATE, DELETE ON zerovant.monitors TO zerovant_runtime;
    """)
    _scan_policy(active_users=True)


def downgrade():
    _scan_policy(active_users=False)
    for signature in reversed(ROUTINES):
        op.execute(f"DROP FUNCTION zerovant.{signature}")
    op.execute("ALTER TABLE zerovant.repos DROP COLUMN installation_id")
    for table in reversed(TABLES):
        op.execute(f"DROP TABLE zerovant.{table}")
    for table in ("users", "workspaces", "memberships"):
        op.execute(f"DROP POLICY schema_owner ON zerovant.{table}")
    op.execute("ALTER TABLE zerovant.users DROP COLUMN enabled")
