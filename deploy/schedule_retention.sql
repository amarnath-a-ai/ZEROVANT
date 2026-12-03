-- Run once as the ZEROVANT schema owner after an operator enables pg_cron.
-- This named job is idempotent. PostgreSQL runs it using the scheduling login.
BEGIN;
DO $$
BEGIN
    IF current_user <> (SELECT pg_get_userbyid(nspowner) FROM pg_namespace WHERE nspname = 'zerovant')
        OR NOT EXISTS (SELECT 1 FROM pg_namespace WHERE nspname = 'zerovant')
    THEN
        RAISE EXCEPTION 'Schedule retention only as the ZEROVANT schema owner';
    END IF;
END;
$$;
SELECT cron.schedule(
    'zerovant-expire-workspace-records',
    '17 * * * *',
    'SET statement_timeout = ''30s''; SELECT * FROM zerovant.expire_workspace_records()'
);
COMMIT;
