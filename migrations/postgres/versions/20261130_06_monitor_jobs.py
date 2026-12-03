"""Durable commit jobs on the existing monitor schedule and lease."""

from alembic import op

revision = "20261130_06"
down_revision = "20261130_05"
branch_labels = None
depends_on = None


def upgrade():
    op.execute("""
        ALTER TABLE zerovant.monitors ADD COLUMN github_repo_id bigint,
            ADD COLUMN workflow_digest text, ADD COLUMN last_success bigint,
            ADD COLUMN failure_count integer NOT NULL DEFAULT 0,
            ADD CONSTRAINT monitor_github_grant_fk FOREIGN KEY (workspace_id, github_repo_id)
                REFERENCES zerovant.github_app_grants (workspace_id, repository_id) ON DELETE CASCADE;
        CREATE UNIQUE INDEX app_monitor_by_grant ON zerovant.monitors (workspace_id, github_repo_id)
            WHERE github_repo_id IS NOT NULL;
        UPDATE zerovant.monitors SET last_success = last_checked WHERE last_status = 'scanned';
        CREATE TABLE zerovant.monitor_jobs (
            workspace_id uuid NOT NULL, monitor_id text NOT NULL, commit_sha text NOT NULL
                CHECK (commit_sha ~ '^[0-9a-f]{40}$'),
            received_at bigint NOT NULL, next_attempt bigint NOT NULL, finished_at bigint,
            attempts integer NOT NULL DEFAULT 0 CHECK (attempts BETWEEN 0 AND 4),
            status text NOT NULL DEFAULT 'queued'
                CHECK (status IN ('queued', 'scanned', 'unchanged', 'failed', 'revoked')),
            reason text,
            PRIMARY KEY (workspace_id, monitor_id, commit_sha),
            FOREIGN KEY (workspace_id, monitor_id) REFERENCES zerovant.monitors ON DELETE CASCADE
        );
        ALTER TABLE zerovant.monitor_jobs ENABLE ROW LEVEL SECURITY;
        ALTER TABLE zerovant.monitor_jobs FORCE ROW LEVEL SECURITY;
        CREATE POLICY monitor_job_read ON zerovant.monitor_jobs FOR SELECT TO zerovant_runtime
            USING (zerovant.can_access_workspace(workspace_id, false));
        CREATE POLICY monitor_job_update ON zerovant.monitor_jobs FOR UPDATE TO zerovant_runtime
            USING (zerovant.can_access_workspace(workspace_id, true))
            WITH CHECK (zerovant.can_access_workspace(workspace_id, true));
        CREATE POLICY schema_owner ON zerovant.monitor_jobs
            USING (current_user = (SELECT pg_get_userbyid(nspowner) FROM pg_namespace WHERE nspname = 'zerovant'));
        GRANT SELECT, UPDATE ON zerovant.monitor_jobs TO zerovant_runtime;
    """)
    op.execute("""
        CREATE FUNCTION zerovant.accept_app_push(body_digest text, delivery_digest text,
            target_installation bigint, target_repo bigint, target_commit text, at_time bigint)
        RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
        DECLARE target zerovant.monitors%ROWTYPE;
        BEGIN
            PERFORM pg_advisory_xact_lock(51107137);
            SELECT m.* INTO target FROM zerovant.monitors m
            JOIN zerovant.github_app_grants g ON g.workspace_id = m.workspace_id
                AND g.repository_id = m.github_repo_id AND g.active
            JOIN zerovant.installations i ON i.workspace_id = g.workspace_id
                AND i.installation_id = g.installation_id AND i.active
            JOIN zerovant.users u ON u.id = m.created_by AND u.enabled
            JOIN zerovant.memberships a ON a.user_id = u.id AND a.workspace_id = m.workspace_id
            WHERE g.installation_id = target_installation AND g.repository_id = target_repo AND m.enabled
                AND a.role IN ('owner', 'editor')
            FOR UPDATE OF m;
            IF NOT FOUND THEN RETURN 'ignored'; END IF;
            DELETE FROM zerovant.webhook_deliveries WHERE received_at <= at_time - 604800;
            IF EXISTS (SELECT 1 FROM zerovant.webhook_deliveries WHERE digest IN (body_digest, delivery_digest))
                THEN RETURN 'duplicate'; END IF;
            IF (SELECT count(*) FROM zerovant.webhook_deliveries) > 9998 THEN RETURN 'full'; END IF;
            IF EXISTS (SELECT 1 FROM zerovant.monitor_jobs AS j WHERE j.workspace_id = target.workspace_id
                      AND j.monitor_id = target.id AND j.commit_sha = target_commit)
                THEN RETURN 'duplicate'; END IF;
            DELETE FROM zerovant.monitor_jobs AS j WHERE j.workspace_id = target.workspace_id
                AND j.monitor_id = target.id AND j.finished_at IS NOT NULL AND j.commit_sha IN (
                    SELECT old.commit_sha FROM zerovant.monitor_jobs old WHERE old.workspace_id = target.workspace_id
                        AND old.monitor_id = target.id AND old.finished_at IS NOT NULL
                    ORDER BY old.finished_at DESC, old.commit_sha OFFSET 23
                );
            IF (SELECT count(*) FROM zerovant.monitor_jobs AS j WHERE j.workspace_id = target.workspace_id
                AND j.monitor_id = target.id) >= 32 THEN RETURN 'full'; END IF;
            INSERT INTO zerovant.webhook_deliveries VALUES (body_digest, at_time), (delivery_digest, at_time);
            INSERT INTO zerovant.monitor_jobs (workspace_id, monitor_id, commit_sha, received_at, next_attempt)
                VALUES (target.workspace_id, target.id, target_commit, at_time, at_time);
            RETURN 'accepted';
        END
        $$;
        REVOKE ALL ON FUNCTION zerovant.accept_app_push(text,text,bigint,bigint,text,bigint) FROM PUBLIC;
        GRANT EXECUTE ON FUNCTION zerovant.accept_app_push(text,text,bigint,bigint,text,bigint) TO zerovant_runtime;
    """)
    op.execute("""
        CREATE FUNCTION zerovant.claim_monitor_work(lease text, at_time bigint, until_time bigint)
        RETURNS TABLE(monitor_key text, workspace_key uuid, user_key uuid, slug text, hours integer, previous text,
            app_repository bigint, digest text, failures integer, target text, attempts integer)
        LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
        DECLARE candidate zerovant.monitors%ROWTYPE;
        DECLARE job zerovant.monitor_jobs%ROWTYPE;
        BEGIN
            SELECT m.* INTO candidate FROM zerovant.monitors m
            JOIN zerovant.users u ON u.id = m.created_by AND u.enabled
            JOIN zerovant.memberships a ON a.user_id = m.created_by AND a.workspace_id = m.workspace_id
            WHERE m.enabled AND a.role IN ('owner', 'editor')
                AND (m.lease_until IS NULL OR m.lease_until <= at_time)
                AND NOT EXISTS (SELECT 1 FROM zerovant.monitors running
                    WHERE running.workspace_id = m.workspace_id AND running.lease_until > at_time)
                AND (m.next_check <= at_time OR (m.last_status NOT IN ('quota_exhausted', 'rate_limited',
                    'unconfigured') AND EXISTS (
                    SELECT 1 FROM zerovant.monitor_jobs j WHERE j.workspace_id = m.workspace_id
                    AND j.monitor_id = m.id AND j.status = 'queued' AND j.next_attempt <= at_time)))
            ORDER BY least(m.next_check, coalesce((
                SELECT min(j.next_attempt) FROM zerovant.monitor_jobs j WHERE j.workspace_id = m.workspace_id
                    AND j.monitor_id = m.id AND j.status = 'queued'), m.next_check)),
                m.workspace_id, m.id
            LIMIT 1 FOR UPDATE OF m SKIP LOCKED;
            IF NOT FOUND OR NOT pg_try_advisory_xact_lock(hashtextextended('monitor:' || candidate.workspace_id, 0))
                THEN RETURN; END IF;
            IF EXISTS (SELECT 1 FROM zerovant.monitors running WHERE running.workspace_id = candidate.workspace_id
                       AND running.lease_until > at_time) THEN RETURN; END IF;
            UPDATE zerovant.monitors m SET lease_id = lease, lease_until = until_time
            WHERE m.workspace_id = candidate.workspace_id AND m.id = candidate.id;
            -- A reconciliation already due gets a turn before its event backlog.
            IF candidate.next_check > at_time THEN
                SELECT j.* INTO job FROM zerovant.monitor_jobs j
                WHERE j.workspace_id = candidate.workspace_id AND j.monitor_id = candidate.id AND j.status = 'queued'
                    AND j.next_attempt <= at_time ORDER BY j.received_at, j.commit_sha LIMIT 1;
                IF job.attempts < 4 THEN
                    UPDATE zerovant.monitor_jobs j SET attempts = j.attempts + 1
                    WHERE j.workspace_id = job.workspace_id AND j.monitor_id = job.monitor_id
                        AND j.commit_sha = job.commit_sha;
                END IF;
            END IF;
            RETURN QUERY SELECT candidate.id, candidate.workspace_id, candidate.created_by, candidate.repository,
                candidate.interval_hours, candidate.commit_sha, candidate.github_repo_id, candidate.workflow_digest,
                candidate.failure_count, job.commit_sha, job.attempts + 1;
        END
        $$;
        REVOKE ALL ON FUNCTION zerovant.claim_monitor_work(text,bigint,bigint) FROM PUBLIC;
        GRANT EXECUTE ON FUNCTION zerovant.claim_monitor_work(text,bigint,bigint) TO zerovant_runtime;
        REVOKE EXECUTE ON FUNCTION zerovant.claim_monitor(text,bigint,bigint) FROM zerovant_runtime;
    """)


def downgrade():
    op.execute("""
        GRANT EXECUTE ON FUNCTION zerovant.claim_monitor(text,bigint,bigint) TO zerovant_runtime;
        DROP FUNCTION zerovant.claim_monitor_work(text,bigint,bigint);
        DROP FUNCTION zerovant.accept_app_push(text,text,bigint,bigint,text,bigint);
        DROP TABLE zerovant.monitor_jobs;
        DROP INDEX zerovant.app_monitor_by_grant;
        ALTER TABLE zerovant.monitors DROP COLUMN github_repo_id, DROP COLUMN workflow_digest,
            DROP COLUMN last_success, DROP COLUMN failure_count;
    """)
