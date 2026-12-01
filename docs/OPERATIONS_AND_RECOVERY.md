# Operations and recovery

An approved Free pilot uses one Render instance and a separate Supabase database. Keep the GitHub and Google callback allowlists exact. Keep deployment, provider credential changes, data removal and repository permission changes subject to owner approval.

## Recovery verification

The local drill used two disposable PostgreSQL 17 databases. A compressed `pg_dump` of only the `zerovant` and `zerovant_migrations` schemas restored with `pg_restore --exit-on-error` into a fresh target owned by the separate migration login. The restricted runtime then passed readiness and the tenant rollback drill. An image rollback can reuse the previous reviewed build only if its expected database schema is compatible.

A managed restore trial remains separate. Confirm the Supabase backup and export capabilities for the actual account. Use a protected migration connection with verified TLS, and keep migration credentials out of the web service. Dump the application schemas, encrypt the resulting backup under the owner's control, review retention, then restore to an approved disposable PostgreSQL target with the same role separation. Verify the runtime readiness probe, row policies and tenant isolation before relying on the backup. Keep provider Auth state and its recovery requirements separate.

## Stop and recover

For a failed release, suspend the web service and pause any authorized scheduler or new builds. Preserve the managed database and the last known-good image. Check the date and compatibility of the latest backup before requesting a restore action. Verify the candidate in isolation and restore access only after the owner approves the restart. Record the service change, costs, and evidence in the deployment gate register.
