"""Extend the existing hosted sessions for verified external identities."""

from alembic import op

revision = "20261130_04"
down_revision = "20261130_03"
branch_labels = None
depends_on = None

SESSION_WORKSPACE = """
    CREATE OR REPLACE FUNCTION zerovant.session_workspace(token_digest text, at_time bigint)
    RETURNS TABLE(user_id uuid, workspace_id uuid)
    LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
        SELECT s.user_id, s.workspace_id FROM zerovant.hosted_sessions s
        JOIN zerovant.users u ON u.id = s.user_id AND u.enabled
        JOIN zerovant.memberships m ON m.user_id = s.user_id AND m.workspace_id = s.workspace_id
        WHERE s.digest = token_digest AND s.expires_at > at_time
    $$
"""
ISSUE_OPERATOR = """
    CREATE OR REPLACE FUNCTION zerovant.issue_session(actor uuid, verified_hash text, token_digest text, at_time bigint)
    RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
    DECLARE personal uuid;
    BEGIN
        PERFORM 1 FROM zerovant.users u WHERE u.id = actor AND u.enabled FOR UPDATE;
        IF NOT FOUND THEN RETURN false; END IF;
        SELECT workspace_id INTO personal FROM zerovant.hosted_logins
        WHERE user_id = actor AND password_hash = verified_hash;
        IF personal IS NULL THEN RETURN false; END IF;
        PERFORM zerovant.store_session(actor, personal, token_digest, at_time, false);
        RETURN true;
    END
    $$
"""

ROUTINES = {
    "store_session(uuid,uuid,text,bigint,boolean)": """
        CREATE FUNCTION zerovant.store_session(actor uuid, workspace uuid, token_digest text, at_time bigint,
                                               from_provider boolean)
        RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
        BEGIN
            DELETE FROM zerovant.hosted_sessions WHERE expires_at <= at_time;
            INSERT INTO zerovant.hosted_sessions(digest, user_id, issued_at, expires_at, workspace_id, external)
            VALUES (token_digest, actor, at_time, at_time + 28800, workspace, from_provider);
            DELETE FROM zerovant.hosted_sessions s WHERE s.user_id = actor AND s.digest IN (
                SELECT digest FROM zerovant.hosted_sessions WHERE user_id = actor
                ORDER BY issued_at DESC, (digest = token_digest) DESC, digest OFFSET 5
            );
        END
        $$
    """,
    "external_session_workspace(text,bigint)": """
        CREATE FUNCTION zerovant.external_session_workspace(token_digest text, at_time bigint)
        RETURNS TABLE(user_id uuid, workspace_id uuid)
        LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
            SELECT s.user_id, s.workspace_id FROM zerovant.session_workspace(token_digest, at_time) s
            WHERE EXISTS (SELECT 1 FROM zerovant.hosted_sessions h WHERE h.digest = token_digest AND h.external)
        $$
    """,
    "recent_external_session(text,bigint)": """
        CREATE FUNCTION zerovant.recent_external_session(token_digest text, at_time bigint)
        RETURNS uuid LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
            SELECT s.user_id FROM zerovant.hosted_sessions s
            JOIN zerovant.users u ON u.id = s.user_id AND u.enabled
            WHERE s.digest = token_digest AND s.external AND s.expires_at > at_time AND s.issued_at > at_time - 300
              AND EXISTS (SELECT 1 FROM zerovant.external_identities e WHERE e.user_id = s.user_id)
        $$
    """,
    "start_oauth(text,text,text,text,bigint)": """
        CREATE FUNCTION zerovant.start_oauth(binding text, selected_provider text, secret_verifier text,
                                             active_digest text, at_time bigint)
        RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
        BEGIN
            IF active_digest IS NOT NULL AND zerovant.recent_external_session(active_digest, at_time) IS NULL
                THEN RETURN false; END IF;
            PERFORM pg_advisory_xact_lock(51107140);
            DELETE FROM zerovant.oauth_flows WHERE expires_at <= at_time;
            IF (SELECT count(*) FROM zerovant.oauth_flows) >= 256 THEN RETURN false; END IF;
            INSERT INTO zerovant.oauth_flows VALUES (binding, selected_provider, secret_verifier,
                                                      active_digest, at_time + 300);
            RETURN true;
        END
        $$
    """,
    "consume_oauth(text,text,text,bigint)": """
        CREATE FUNCTION zerovant.consume_oauth(binding text, selected_provider text, active_digest text, at_time bigint)
        RETURNS text LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog AS $$
            DELETE FROM zerovant.oauth_flows f
            WHERE f.digest = binding AND f.provider = selected_provider AND f.expires_at > at_time
              AND f.link_digest IS NOT DISTINCT FROM active_digest
            RETURNING f.verifier
        $$
    """,
    "finish_oauth(text,text,text,text,text,bigint)": """
        CREATE FUNCTION zerovant.finish_oauth(identity_issuer text, identity_subject text, label text,
                                              active_digest text, new_digest text, at_time bigint)
        RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
        DECLARE actor uuid; personal uuid; existing_actor uuid; linking_actor uuid;
        BEGIN
            PERFORM pg_advisory_xact_lock(hashtextextended(identity_issuer || ':' || identity_subject, 4));
            SELECT user_id, workspace_id INTO existing_actor, personal FROM zerovant.external_identities
            WHERE issuer = identity_issuer AND subject = identity_subject;
            IF active_digest IS NOT NULL THEN
                linking_actor := zerovant.recent_external_session(active_digest, at_time);
                IF linking_actor IS NULL OR (existing_actor IS NOT NULL AND existing_actor <> linking_actor)
                    THEN RETURN false; END IF;
                PERFORM 1 FROM zerovant.users WHERE id = linking_actor AND enabled FOR UPDATE;
                IF NOT FOUND OR zerovant.recent_external_session(active_digest, at_time) IS DISTINCT FROM linking_actor
                    THEN RETURN false; END IF;
                SELECT workspace_id INTO personal FROM zerovant.external_identities
                WHERE user_id = linking_actor ORDER BY issuer, subject LIMIT 1;
                IF personal IS NULL THEN RETURN false; END IF;
                INSERT INTO zerovant.external_identities (issuer, subject, user_id, workspace_id)
                VALUES (identity_issuer, identity_subject, linking_actor, personal)
                ON CONFLICT (issuer, subject) DO NOTHING;
                DELETE FROM zerovant.hosted_sessions WHERE digest = active_digest;
                PERFORM zerovant.store_session(linking_actor, personal, new_digest, at_time, true);
                RETURN true;
            END IF;
            actor := existing_actor;
            IF actor IS NULL THEN
                PERFORM pg_advisory_xact_lock(51107141);
                IF (SELECT count(*) FROM zerovant.users) >= 64 THEN RETURN false; END IF;
                actor := gen_random_uuid();
                personal := gen_random_uuid();
                INSERT INTO zerovant.users (id, display_name) VALUES (actor, label);
                INSERT INTO zerovant.workspaces (id, name, kind) VALUES (personal, 'Personal workspace', 'personal');
                INSERT INTO zerovant.memberships VALUES (personal, actor, 'owner');
                INSERT INTO zerovant.external_identities VALUES (identity_issuer, identity_subject, actor, personal);
            ELSE
                UPDATE zerovant.users SET display_name = label WHERE id = actor AND enabled;
                IF NOT FOUND THEN RETURN false; END IF;
            END IF;
            PERFORM zerovant.store_session(actor, personal, new_digest, at_time, true);
            RETURN true;
        END
        $$
    """,
    "account_profile(text,bigint)": """
        CREATE FUNCTION zerovant.account_profile(token_digest text, at_time bigint)
        RETURNS TABLE(display_name text, workspace_id uuid, workspace_name text, role text, selected boolean)
        LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
            SELECT coalesce(u.display_name, l.username, 'Account'), w.id, w.name, m.role, w.id = s.workspace_id
            FROM zerovant.session_workspace(token_digest, at_time) s
            JOIN zerovant.users u ON u.id = s.user_id
            LEFT JOIN zerovant.hosted_logins l ON l.user_id = u.id
            JOIN zerovant.memberships m ON m.user_id = u.id
            JOIN zerovant.workspaces w ON w.id = m.workspace_id
            ORDER BY w.name, w.id LIMIT 64
        $$
    """,
    "switch_workspace(text,uuid,bigint)": """
        CREATE FUNCTION zerovant.switch_workspace(token_digest text, selected_workspace uuid, at_time bigint)
        RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
        BEGIN
            UPDATE zerovant.hosted_sessions s SET workspace_id = selected_workspace
            FROM zerovant.session_workspace(token_digest, at_time) active, zerovant.memberships m
            WHERE s.digest = token_digest AND s.user_id = active.user_id
              AND m.user_id = s.user_id AND m.workspace_id = selected_workspace;
            RETURN FOUND;
        END
        $$
    """,
    "delete_external_account(text,bigint)": """
        CREATE FUNCTION zerovant.delete_external_account(token_digest text, at_time bigint)
        RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
        DECLARE actor uuid := zerovant.recent_external_session(token_digest, at_time);
        BEGIN
            IF actor IS NULL THEN RETURN false; END IF;
            PERFORM 1 FROM zerovant.users WHERE id = actor FOR UPDATE;
            IF NOT FOUND OR zerovant.recent_external_session(token_digest, at_time) IS DISTINCT FROM actor
                THEN RETURN false; END IF;
            PERFORM pg_advisory_xact_lock(51107142);
            IF EXISTS (
                SELECT 1 FROM zerovant.memberships m JOIN zerovant.workspaces w ON w.id = m.workspace_id
                WHERE m.user_id = actor AND m.role = 'owner' AND w.kind = 'organization'
                  AND NOT EXISTS (
                    SELECT 1 FROM zerovant.memberships other JOIN zerovant.users u ON u.id = other.user_id
                    WHERE other.workspace_id = m.workspace_id AND other.role = 'owner' AND other.user_id <> actor
                      AND u.enabled
                  )
            ) THEN RETURN false; END IF;
            DELETE FROM zerovant.workspaces w USING zerovant.memberships m
            WHERE w.id = m.workspace_id AND m.user_id = actor AND m.role = 'owner' AND w.kind = 'personal';
            DELETE FROM zerovant.users WHERE id = actor;
            RETURN true;
        END
        $$
    """,
}


def upgrade():
    op.execute("""
        ALTER TABLE zerovant.users ADD COLUMN display_name text CHECK (char_length(display_name) <= 80);
        ALTER TABLE zerovant.hosted_sessions ADD COLUMN workspace_id uuid;
        ALTER TABLE zerovant.hosted_sessions ADD COLUMN external boolean NOT NULL DEFAULT false;
        UPDATE zerovant.hosted_sessions s SET workspace_id = l.workspace_id
        FROM zerovant.hosted_logins l WHERE s.user_id = l.user_id;
        ALTER TABLE zerovant.hosted_sessions ALTER COLUMN workspace_id SET NOT NULL;
        ALTER TABLE zerovant.hosted_sessions DROP CONSTRAINT hosted_sessions_user_id_fkey;
        ALTER TABLE zerovant.hosted_sessions ADD CONSTRAINT hosted_session_membership_fk
            FOREIGN KEY (workspace_id, user_id) REFERENCES zerovant.memberships ON DELETE CASCADE;
        CREATE TABLE zerovant.oauth_flows (
            digest text PRIMARY KEY, provider text NOT NULL CHECK (provider IN ('github', 'google')),
            verifier text NOT NULL, link_digest text REFERENCES zerovant.hosted_sessions ON DELETE CASCADE,
            expires_at bigint NOT NULL
        );
    """)
    op.execute(SESSION_WORKSPACE)
    for name, definition in ROUTINES.items():
        op.execute(definition)
        op.execute(f"REVOKE ALL ON FUNCTION zerovant.{name} FROM PUBLIC")
        if not name.startswith(("store_session(", "recent_external_session(")):
            op.execute(f"GRANT EXECUTE ON FUNCTION zerovant.{name} TO zerovant_runtime")
    op.execute(ISSUE_OPERATOR)


def downgrade():
    # Revision 03 owns the original operator routines. Restore them before removing the new fields.
    from importlib import import_module

    previous = import_module("migrations.postgres.versions.20261130_03_hosted_runtime")
    for name in ("session_workspace(text,bigint)", "issue_session(uuid,text,text,bigint)"):
        op.execute(previous.ROUTINES[name].replace("CREATE FUNCTION", "CREATE OR REPLACE FUNCTION", 1))
    for name in reversed(ROUTINES):
        op.execute(f"DROP FUNCTION zerovant.{name}")
    op.execute("""
        DROP TABLE zerovant.oauth_flows;
        DELETE FROM zerovant.hosted_sessions s WHERE NOT EXISTS (
            SELECT 1 FROM zerovant.hosted_logins l WHERE l.user_id = s.user_id
        );
        ALTER TABLE zerovant.hosted_sessions DROP CONSTRAINT hosted_session_membership_fk;
        ALTER TABLE zerovant.hosted_sessions ADD FOREIGN KEY (user_id)
            REFERENCES zerovant.hosted_logins ON DELETE CASCADE;
        ALTER TABLE zerovant.hosted_sessions DROP COLUMN workspace_id;
        ALTER TABLE zerovant.hosted_sessions DROP COLUMN external;
        ALTER TABLE zerovant.users DROP COLUMN display_name;
    """)
