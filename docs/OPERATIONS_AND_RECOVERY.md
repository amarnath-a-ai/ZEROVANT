# Operations and recovery

An approved Free pilot uses one Render instance and a separate Supabase database. Keep the GitHub and Google callback allowlists exact. Keep deployment, provider credential changes, data removal and repository permission changes subject to owner approval.

## Recovery verification

The local drill used two disposable PostgreSQL 17 databases. A compressed `pg_dump` of only the `zerovant` and `zerovant_migrations` schemas restored with `pg_restore --exit-on-error` into a fresh target owned by the separate migration login. The restricted runtime then passed readiness and the tenant rollback drill. An image rollback can reuse the previous reviewed build only if its expected database schema is compatible.

The managed isolation drill passed. It connected as the restricted runtime over verified TLS, exercised two synthetic workspaces and verified that the sessions disappeared after rollback.

The managed recovery trial uses `deploy/verify_managed_restore.sh` inside a disposable non-root PostgreSQL 17 container. It reads just the two ZEROVANT schemas over a hostname-verified Supabase connection, prompts privately for the existing database administrator password, and keeps the archive and restore destination in memory-backed temporary storage. The destination exposes a private Unix socket and no TCP listener. It restores as the migration role and checks forced row security and runtime grants with a separate runtime login. The container and its archive are discarded after the test. A lasting operational backup would require separate encrypted storage and retention controls. Provider Auth state is outside this trial's scope.

## Stop and recover

For a failed release, suspend the web service and pause any authorized scheduler or new builds. Preserve the managed database and the last known-good image. Check the date and compatibility of the latest backup before requesting a restore action. Verify the candidate in isolation and restore access only after the owner approves the restart. Record the service change, costs, and evidence in the deployment gate register.
