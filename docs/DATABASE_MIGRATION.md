# Database migrations and SQLite cutover

## Configure a local PostgreSQL instance

Use a disposable database for verification. Install the existing PostgreSQL extra at the checkout root.

```powershell
python -m pip install '.[postgres]'
```

In a trusted operator session, provision a schema owner with permission to create schemas in the target database. Create `zerovant_runtime` as a non-login group with `NOSUPERUSER NOBYPASSRLS`, then grant it to a separate restricted application login that inherits the role. The application login should have no schema ownership, CREATE grant on the application schema or broad built-in data roles. Set `ZEROVANT_MIGRATION_DATABASE_URL` privately for the owner.

```powershell
python -m alembic upgrade head
python -m alembic current
python -m app.storage.postgres_admin add operator
```

The operator command prompts for a password without echoing it. `reset-password` and `disable` are also available. Runtime processes only need the restricted DSN. For non-loopback database hosts use a single explicit host and specify `sslmode=verify-full` with an appropriate trusted PostgreSQL CA.

Set `ZEROVANT_MODE=hosted`, `ZEROVANT_HOSTED_STORAGE=postgresql`, `ZEROVANT_PUBLIC_ORIGIN` to the canonical HTTPS origin, and privately set `ZEROVANT_DATABASE_URL` to the runtime DSN. When a hosted DSN is supplied and the backend is unspecified, it selects PostgreSQL. An explicit backend of `postgresql` requires the DSN. An explicit `sqlite` backend rejects a supplied DSN. PostgreSQL configuration, connectivity, role or schema errors prevent startup even if a SQLite data directory is configured. Keep the migration connection out of the WSGI and worker environments.

Run Gunicorn with `deploy/gunicorn.conf.py` and `deploy.wsgi:application`. Check `/health` and HTTPS `/ready`. The signed monitor callback uses the same selected store. From a trusted terminal, use `python -m flask --app deploy.wsgi monitor-due --limit 1` with the hosted runtime settings.

## Import and verify existing history

1. Quiesce writes and capture a protected SQLite snapshot with SQLite's backup interface or the existing hosted backup command. Retain the source intact.
2. Provision the destination user and membership first. Resolve the user and workspace UUIDs in the operator console, then run the importer with the restricted runtime DSN. Use an empty target workspace unless you have verified the IDs will be disjoint.
3. Run the existing importer. It streams the SQLite snapshot within a single authorized PostgreSQL transaction. It keeps repository and scan IDs, evidence references and fingerprints. A duplicate or invalid relationship rolls back the full import.

```powershell
python -m app.storage.postgres_import .\snapshot.db --user-id $userId --workspace-id $workspaceId
```

4. Verify reported row counts, comparison output and authorization using a distinct workspace before changing traffic. SQLite password hashes, preferences, sessions, existing monitor schedules and webhook replay state are outside the scan-history import. Provision fresh accounts and re-enable monitors before enabling signed events.
5. Keep protected backups of both databases before upgrades. Roll back a release using its previous compatible configuration and backup. A downgrade from revision `20261130_03` deletes the PostgreSQL control-plane data introduced by that revision, including sessions and monitor state. Run the downgrade only when loss is intended or on a disposable database.

For a standalone setup, omit hosted settings and use the default SQLite file. Existing hosted SQLite operators keep `ZEROVANT_DATA_DIR` and the original Flask provisioning and backup commands if they continue to use the SQLite backend.

## Repeat verification

Set `ZEROVANT_TEST_POSTGRES_URL` and `ZEROVANT_TEST_POSTGRES_RUNTIME_URL` for the same empty, disposable `zerovant_test_*` database. The integration tests deliberately migrate up and down and exercise the runtime with a separate restricted login.

```powershell
python -m pytest -q tests/test_postgres_storage.py --tb=short
```
