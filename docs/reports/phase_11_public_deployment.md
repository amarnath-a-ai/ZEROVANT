# Phase 11 · Deployment checkpoint

1 December 2026. Phase 11 is in progress. Managed PostgreSQL is configured. Public hosting and live OAuth verification remain pending. Total expenditure is ₹0.

## Live infrastructure evidence

- Both projects appear on the ZEROVANT Supabase Free plan in Frankfurt. The GitHub project hosts the application database. The separate Google project preserves the intended provider identity boundary.
- The Windows connection check verified the Supabase server hostname and CA. The authenticated query confirmed an empty application database before initialization.
- The operator bootstrap applied Alembic migrations through the dedicated migration login. The restricted runtime login passed the application's PostgreSQL readiness check through the free session pooler with hostname and CA verification. The bootstrap exit code was 0. A managed tenant isolation drill and backup restoration are tracked separately.
- GitHub confirmed registration of the separate ZEROVANT OAuth App. The single callback matches the GitHub Supabase project, with wildcard matching and device flow disabled. The owner confirmed saving the client credentials directly in Supabase and the dashboard showed the provider still disabled. Both Supabase projects published one compatible ES256 signing key each. This was a public-key check. Activation and sign-in verification remain pending. [GitHub OAuth handoff](../OAUTH_SETUP.md#phase-11-github-registration)
- The dedicated Google Cloud project was created after owner approval. The branding form was prepared for the owner's support and developer email selections. The OAuth client and test audience remain pending. No paid or trial setup was used.

## Production candidate

- An immutable Debian Python base and an exact Debian libzstd update underpin the candidate. The image build verifies compatible wheel hashes for 34 pinned Python packages, checks dependency consistency, installs the local application without network access during its package build, and removes installer modules from the runtime filesystem.
- A Linux amd64 container ran as UID 10001 with networking disabled and a read-only filesystem. Its local SQLite smoke configuration returned HTTP 200 for health and readiness. Managed database readiness was tested separately from the Windows operator console.
- Trivy 0.76.2 reported zero Python package advisory entries and 53 High Debian entries without a fix listed in the vulnerability database snapshot. The High entries need an applicability review before public release. No public image publication was performed. [Production configuration and inventory](../PRODUCTION_CONFIGURATION.md)

## Local verification

| Check | Output |
| --- | --- |
| Windows suite with Chromium | `480 passed, 1 skipped in 67.08s`. The skip was the PostgreSQL module. |
| Disposable PostgreSQL 17 | `24 passed in 29.41s`. This ran the skipped module separately. |
| Ruff | `All checks passed!` |
| Workflow self-audit | `Repository Risk Score: 0.0/100  [LOW]` |
| Docker Compose and container smoke | Configuration passed. Non-root runtime, missing build tools and both health endpoints verified. |

## Remaining release gates

Request owner approval for each external registration and for Git publication and hosting. Configure and verify live GitHub and Google sign-in. Test the selected host's HTTPS and proxy configuration, admission and quotas. Complete managed isolation and recovery drills, the remaining artifact review, public policy review, approved monitoring and GitHub-hosted Action verification. [Phase 11 gate register](../DEPLOYMENT_READINESS.md#phase-11-checkpoint)
