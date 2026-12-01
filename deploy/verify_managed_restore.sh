#!/usr/bin/env bash
# Run inside a disposable PostgreSQL container as the postgres OS user.
set -euo pipefail
umask 077

project_ref="${1:-}"
if [[ ! "$project_ref" =~ ^[a-z0-9]{20}$ || ! -t 0 ]]; then
    printf '%s\n' 'Use the approved Supabase project reference in an interactive console.' >&2
    exit 2
fi

work="$(mktemp -d /tmp/zerovant-recovery.XXXXXXXX)"
cleanup() {
    pg_ctl -D "$work/pg" -m fast -w stop >/dev/null 2>&1 || true
}
trap cleanup EXIT

IFS= read -r -s -p 'Database administrator password for zerovant-github: ' password
printf '\n'
if [[ -z "$password" ]]; then
    printf '%s\n' 'No password entered.' >&2
    exit 2
fi
source="host=aws-0-eu-central-1.pooler.supabase.com port=5432 dbname=postgres user=postgres.$project_ref sslmode=verify-full sslrootcert=/run/supabase-ca.crt gssencmode=disable connect_timeout=8"
PGPASSWORD="$password" timeout 90s pg_dump --no-password --dbname="$source" --format=custom --lock-wait-timeout=5s \
    --schema=zerovant --schema=zerovant_migrations --file="$work/app.dump"
unset password

# No TCP listener. The socket and dump exist only under the private tmpfs directory.
initdb -D "$work/pg" --auth-local=trust --auth-host=reject >/dev/null
pg_ctl -D "$work/pg" -l "$work/postgres.log" -o "-c listen_addresses='' -k '$work'" -w start >/dev/null
export PGHOST="$work"
psql -X -q -v ON_ERROR_STOP=1 -d postgres <<'SQL'
CREATE ROLE zerovant_runtime NOLOGIN NOSUPERUSER NOBYPASSRLS;
CREATE ROLE zv_migration LOGIN NOSUPERUSER NOBYPASSRLS;
CREATE ROLE zv_runtime LOGIN NOSUPERUSER NOBYPASSRLS;
GRANT zerovant_runtime TO zv_runtime;
CREATE DATABASE zerovant_restore OWNER zv_migration;
SQL
pg_restore --exit-on-error --no-owner -U zv_migration -d zerovant_restore "$work/app.dump"

result="$(psql -X -At -v ON_ERROR_STOP=1 -U zv_runtime -d zerovant_restore <<'SQL'
SELECT current_user = 'zv_runtime'
    AND NOT has_schema_privilege(current_user, 'zerovant', 'CREATE')
    AND EXISTS (
        SELECT 1 FROM pg_catalog.pg_class AS rel
        JOIN pg_catalog.pg_namespace AS ns ON ns.oid = rel.relnamespace
        WHERE ns.nspname = 'zerovant' AND rel.relname = 'repos'
          AND rel.relrowsecurity AND rel.relforcerowsecurity
    )
    AND NOT EXISTS (SELECT 1 FROM zerovant.repos)
    AND NOT EXISTS (SELECT 1 FROM zerovant.session_workspace('', 0));
SQL
)"
if [[ "$result" != t ]]; then
    printf '%s\n' 'Restored runtime permissions or row security check failed.' >&2
    exit 1
fi
printf '%s\n' 'Managed application dump restored locally. Restricted runtime and forced RLS checks passed.'
