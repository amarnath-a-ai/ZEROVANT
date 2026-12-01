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

## Render Free pilot limits

Render WSGI enables a shared 60-request rolling minute for matched HTTPS endpoints other than liveness. An additional budget limits guest and authenticated web scan attempts to 96 per rolling 24 hours across the instance. Existing per-client limits, durable per-account quotas and the single concurrent scan slot also apply. The pilot returns HTTP 429 and a `Retry-After` header when it reaches a limit. The additional budgets live in the single worker and reset when it restarts. Quota enforcement at the Render workspace and operational usage review remain necessary.

An offline Linux amd64 run capped at 0.1 CPU and 512 MB served eight sequential synthetic pasted-YAML scans of 120 jobs each. Median latency was 0.593 s and the slowest scan took 0.695 s. Peak process RSS was 76.68 MiB. The largest response was 304,980 bytes. At 96 equally sized responses per day for 30 days, scan responses alone would use about 0.88 GB of outbound traffic. This estimate excludes static assets, exports, GitHub calls, PostgreSQL traffic, cold starts, and provider overhead. It is not a hosted benchmark.

At approved deployment, select **Free** explicitly. The preview defaults to a paid compute tier. Use one instance with no paid fallback. Review monthly usage at 600 instance hours, 4 GB bandwidth, or 400 build minutes, and suspend new builds or pause access if usage approaches the included limits. Keep automatic deploys off during controlled testing. Build once per reviewed candidate and reuse existing successful artifacts when rolling back. Do not run artificial keep-alive traffic. [Render Free limits](https://render.com/docs/free)

## Verified image artifact

The local Linux amd64 smoke image was `sha256:3f5bc4dff9be07426deeea0618fa317c4f4fa0bcafb6d244421ae69a01859851`. It ran as UID 10001 with a read-only filesystem and returned HTTP 200 from both health endpoints in a local SQLite smoke configuration with networking disabled. The image has CPython 3.11.18. The production build requires official PyPI wheel hashes in `deploy/requirements-container.lock`. It checks dependencies before removing the installation tools. Rebuild and repeat the audit for any approved release artifact. The lock targets Linux x86_64 and aarch64, with the amd64 build verified in this checkpoint.

Trivy reported 228 Debian advisory entries in the candidate, including 53 labelled High, and zero Python package advisory entries. Its database offered no fixes for the remaining High entries. The inventory covers the inspected image and the scanner's supported components. Keep upstream interpreter and vendored browser asset coverage in the release review. [CycloneDX image inventory](../benchmark/results/phase11/production-image-sbom.cdx.json)

The High entries map to 13 advisory IDs across seven source packages. Debian's tracker lists all 13 as open for Trixie with urgency unassigned. The two OpenSSL entries affect QUIC. Flask and Gunicorn receive HTTP over TCP and the configured upstream clients use TLS over TCP. The three SQLite entries concern FTS5 or the session changeset API, neither of which ZEROVANT calls. The remaining entries involve local ACL, ncurses, Perl, systemd-homed, or mount and namespace utilities. The server does not invoke these features for workflow input. The hardened container also clears set-user-ID and set-group-ID bits under `/usr`. These reachability observations leave residual package and platform risk. Recheck the tracker and provider boundary before release. [Debian Security Tracker](https://security-tracker.debian.org/tracker/)
