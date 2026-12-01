# Production configuration

This configuration is for a proposed Render Free pilot. Supabase is the managed database and identity provider. Public origin and proxy values depend on the approved host configuration. [Deployment gates](DEPLOYMENT_READINESS.md#phase-11-checkpoint)

| Setting | Pilot value or handling |
| --- | --- |
| `ZEROVANT_MODE`, `ZEROVANT_HOSTED_STORAGE`, `ZEROVANT_HOSTED_AUTH` | `hosted`, `postgresql`, `supabase` |
| `ZEROVANT_PUBLIC_ORIGIN` | Exact provider-issued HTTPS origin. Match the configured host and Auth redirects. |
| `ZEROVANT_TRUSTED_PROXY_IPS` | Verified peer IPs for the TLS terminator. Keep the allowlist explicit and document how to handle changes. |
| `ZEROVANT_DATABASE_URL` | Session pooler port 5432 with the `zv_runtime` login scoped to the GitHub Auth project. Use `sslmode=verify-full` and point `sslrootcert` at a protected copy of the Supabase CA. Supply the URL through host secret configuration. |
| `ZEROVANT_SUPABASE_GITHUB_URL`, `ZEROVANT_SUPABASE_GITHUB_KEY` | GitHub identity project URL and publishable key after provider configuration. |
| `ZEROVANT_SUPABASE_GOOGLE_URL`, `ZEROVANT_SUPABASE_GOOGLE_KEY` | Google identity project URL and publishable key after provider configuration. |
| GitHub App credentials | Configure separately after the origin and read-only installation flow are approved. Store secrets and the key outside Git. |

The runtime pool opens at most two database connections per application process. Gunicorn uses one worker and two threads. Hosted mode requires HTTPS and an exact canonical browser origin. Local filesystem scans are disabled. On Render, startup rejects the migration URL, shared GitHub PAT, paid AI key, Gunicorn command-line overrides, and local data directory. Keep database administration and migrations in the operator environment. [OAuth setup](OAUTH_SETUP.md) · [Database setup](PRODUCTION_DEPLOYMENT.md)

Before admitting pilot users, verify `/health` and `/ready`, secure cookies, callback logs, proxy header handling and rate limiting through the actual ingress. Capture only redacted evidence. Confirm provider-side exposure, TLS and database recovery separately.

## Verified image artifact

The local Linux amd64 smoke image was `sha256:8c005a0c646ea72636b2e71664d4f995ec91754fec9ee31e42099220c67d3f59`. It ran as UID 10001 with a read-only filesystem and returned HTTP 200 from both health endpoints in a local SQLite smoke configuration with networking disabled. The image has CPython 3.11.18. The production build requires official PyPI wheel hashes in `deploy/requirements-container.lock`. It checks dependencies before removing the installation tools. Rebuild and repeat the audit for any approved release artifact. The lock targets Linux x86_64 and aarch64, with the amd64 build verified in this checkpoint.

Trivy reported 228 Debian advisory entries in the candidate, including 53 labelled High, and zero Python package advisory entries. Its database offered no fixes for the remaining High entries. The inventory covers the inspected image and the scanner's supported components. Keep upstream interpreter and vendored browser asset coverage in the release review. [CycloneDX image inventory](../benchmark/results/phase11/production-image-sbom.cdx.json)
