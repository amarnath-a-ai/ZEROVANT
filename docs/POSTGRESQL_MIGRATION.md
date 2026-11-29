# PostgreSQL migration foundation

Roadmap Phase 3 has a locally verified PostgreSQL schema, SQLite import, and programmatic scan repository. Flask and the CLI still default to SQLite. This checkpoint leaves cloud accounts and credentials untouched.

## Tables and access boundary

The first Alembic revision creates `zerovant` users, personal or organization workspaces, and owner/editor/viewer memberships. It stores the existing repositories, scans, workflows, findings, chains and explanations with workspace-scoped primary keys. Child references include the workspace so a record cannot point to a parent in another tenant. Historical order and finding fingerprints survive a SQLite import.

Every scan table uses forced row-level security. Policies require matching transaction-local user and workspace settings and a real membership. Viewers can read. Owners and editors can also write. The application storage boundary checks membership again and rejects the migration connection, ownership of the schema and roles with RLS bypass. A pooled connection without a workspace transaction should return no tenant rows. [PostgreSQL row security](https://www.postgresql.org/docs/current/ddl-rowsecurity.html) · [Transaction-local settings](https://www.postgresql.org/docs/current/functions-admin.html)

Use a dedicated migration role and a separate restricted login granted the `zerovant_runtime` role. Keep the private schema out of browser-accessible service schemas. The browser must never receive either connection string. Application identities must come from verified server-side claims before a workspace transaction is created.

## Try the migration locally

Use an isolated PostgreSQL database. Install the optional dependencies from the source checkout.

```powershell
python -m pip install '.[postgres]'
python -m alembic upgrade head
```

Before the upgrade, provision the `zerovant_runtime` group as `NOLOGIN NOSUPERUSER NOBYPASSRLS` and grant it only to the restricted runtime login. Set `ZEROVANT_MIGRATION_DATABASE_URL` privately for Alembic. Provision a user, workspace and membership through the authorized operator connection before testing the import. Set `ZEROVANT_DATABASE_URL` privately for the restricted runtime connection. Keep both values in environment or secret storage.

For an existing test SQLite database and pre-provisioned IDs:

```powershell
python -m app.storage.postgres_import .\instance\auditor.db --user-id $userId --workspace-id $workspaceId
```

The importer opens the source read-only, streams batches and writes the entire copy in one restricted transaction. It rejects files over 64 MiB. Duplicate IDs, missing references, or unauthorized writes fail the import without keeping a partial copy. The script reports table counts and does not transfer passwords, sessions, webhook receipts or raw upstream workflow payloads.

## Verify real scan persistence

An authorized Python caller can construct `PostgresScanRepository(engine, principal)` and pass it as `repository` to `app.pipeline.run_scan`. The repository reuses the SQLite repository's persisted result contract, timeline handling and finding comparisons. The PostgreSQL adapter binds values through psycopg and excludes workspace bookkeeping columns from results. The active web and worker entry points still select SQLite.

The integration suite covers two real workflow scans and their comparison, paginated history, an exact finding after a fix, cross-workspace denial through repository methods, and concurrent creation of the same repository name.

To run the PostgreSQL regression tests, set `ZEROVANT_TEST_POSTGRES_URL` and `ZEROVANT_TEST_POSTGRES_RUNTIME_URL` for the same disposable `zerovant_test_` database, with the runtime group already provisioned. The test suite runs a downgrade against that disposable database, then reapplies the migration. Keep the downgrade out of live environments with data.

```powershell
python -m pytest -q tests/test_postgres_storage.py --tb=short
```

## Remaining Phase 3 scope

Wire the authenticated web and background workers to PostgreSQL after the control-plane persistence and quotas are ready. Add durable account, connection, installation, lifecycle, remediation, audit and preference records as their application paths are wired. Verify retention, deletion, quota and rollback before activating any hosted backend. A live Supabase database remains deferred.
