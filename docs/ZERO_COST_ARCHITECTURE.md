# Zero-cost architecture and local staging

Public hosting, cloud databases and live provider configuration remain deferred. This phase uses local compute and an open-source runtime. The zero-expenditure policy applies to any later activation.

## Plan comparison

Official plan and integration documentation was checked on 30 November 2026. Recheck the service terms and owner account settings before Phase 11.

| Provider | Runtime, storage and limits | Outbound, sign-in and inbound webhooks | Decision |
| --- | --- | --- | --- |
| Render Free web service, Hobby workspace | One instance, 750 free instance-hours per workspace per month, 5 GB monthly outbound bandwidth, and 500 monthly build minutes. Sleeps after 15 idle minutes and can take about a minute to wake. App disk is ephemeral. Separate Render Free PostgreSQL expires after 30 days. | Managed HTTPS supports callbacks. Outbound GitHub and external DB traffic are possible, but unusually high service-initiated traffic can cause suspension. A cold webhook can time out. With no payment method, bandwidth exhaustion suspends free services and pipeline exhaustion blocks new builds. [Free services](https://render.com/docs/free) · [Bandwidth](https://render.com/docs/outbound-bandwidth) · [Build pipeline](https://render.com/docs/build-pipeline) | First candidate for a bounded pilot. Render explicitly positions Free instances for evaluation and hobby use. |
| PythonAnywhere Beginner | One WSGI app and worker, one-month expiry, 512 MiB disk and 100 CPU seconds for the account allowance. New free accounts have no scheduled tasks. Pricing describes bandwidth as low, without a numeric cap there. | HTTPS callback ingress is possible. Outbound is limited to allowlisted HTTP(S) through the provider proxy. GitHub API and raw hosts are listed. Direct external PostgreSQL connectivity and the full OAuth exchange are unverified. App expiry and a single worker limit webhook reliability. [Free features](https://help.pythonanywhere.com/pages/FreeAccountsFeatures/) · [Pricing](https://www.pythonanywhere.com/pricing/) · [Allowlist](https://www.pythonanywhere.com/whitelist/) · [Proxy](https://help.pythonanywhere.com/pages/403ForbiddenError/) | Secondary WSGI staging option for public reads. Full pilot depends on verified auth and database egress. |
| Supabase Free | Persistent PostgreSQL with 500 MB database size per project, 5 GB uncached plus 5 GB cached egress and 50,000 monthly active Auth users. Projects may pause after one week of inactivity. Free excludes automatic backups. | Supports social OAuth with GitHub and Google. Separate callback configuration and provider consent still need validation. The Flask host handles GitHub webhook ingress and execution. [Pricing](https://supabase.com/pricing) · [GitHub sign-in](https://supabase.com/docs/guides/auth/social-sign-in/auth-github) · [Google sign-in](https://supabase.com/docs/guides/auth/social-sign-in/auth-google) · [Database connections](https://supabase.com/docs/guides/database/connecting-to-postgres) | First data and identity candidate. Test TLS, pool mode, role grants, provider pause and restore before activation. |
| Neon Free PostgreSQL | Persistent PostgreSQL with a 1 GB limit per project, 100 monthly compute unit-hours and 5 GB monthly network transfer per project. Compute scales to zero after five idle minutes. Exhausting compute or transfer suspends it until the next billing period. | The Flask host still handles webhook ingress. An OAuth integration for this design would require separate validation. [Neon pricing and limits](https://neon.com/pricing) | Database alternative if a combined Supabase deployment fails a Phase 11 gate. |
| Hugging Face Spaces | Docker Spaces have a Docker runtime, but current eligibility rules restrict creating Docker Spaces on free accounts. Free hardware can stop executing when idle. Docker filesystem changes are lost on restart. No verified free bandwidth allocation for this use. | Outbound ports are limited to 80, 443 and 8080, excluding standard PostgreSQL and pooler ports. OAuth callbacks and reliable webhook execution are unverified for this app. [Spaces eligibility and networking](https://huggingface.co/docs/hub/spaces-overview) · [Docker storage](https://huggingface.co/docs/hub/spaces-sdks-docker) | Exclude from the zero-cost pilot. |

Render with Supabase is the initial design candidate. Provider review at Phase 11 must confirm current account rules. If staying free would require payment details, a paid plan, or any pathway to overages, keep staging locally. The zero-cost design accepts delayed and sometimes unavailable service. A continuously available production SLA is outside these constraints.

## Target system and implementation status

```mermaid
flowchart LR
    Guest[Guest browser] --> Web[Flask and Gunicorn over HTTPS]
    Member[Signed-in browser] --> Web
    Web <--> Auth[GitHub or Google sign-in via Supabase Auth]
    Web --> Engine[Bounded static scanner]
    Web --> Data[(PostgreSQL tenant records and work queue)]
    GitHub[GitHub App events] --> Web
    Timer[Public Actions scheduler or operator] --> Web
    Web --> Worker[One bounded work item per invocation]
    Worker --> Engine
    Worker <--> Data
    Worker --> GitHub
    CI[Verified main commit] --> Deploy[Serialized deployment]
    Deploy --> Web
```

| Capability | Phase 2 evidence | Target boundary and later gate |
| --- | --- | --- |
| Public guest scans | Local pasted YAML and public GitHub ingestion are verified. Hosted anonymous scanning remains off. | Enable bounded public-repository scans and optionally isolated pasted YAML with a short-lived result. Keep guest results outside persistent tenant history. Issue an opaque session-bound reference if needed and expire it. Guests get no App credentials, filesystem access, monitoring or write operations. |
| GitHub and Google authentication | Hosted mode has operator-provisioned accounts and private sessions. | Use server-side authorization-code flow with PKCE and state, exact callbacks, and verification of issuer, audience, expiry and stable subject. Bind access to a verified issuer and subject. Require explicit, reauthenticated account linking. Keep provider tokens out of the browser and GitHub repository access separate from sign-in. |
| Private dashboards and PostgreSQL | Hosted Flask and the worker use private SQLite state. The same scanner writes, retrieves and compares PostgreSQL scans through the existing restricted repository and real integration tests. | Connect web and worker entry points once the PostgreSQL control plane covers identity, sessions, membership and work leases. Every read and write checks membership and uses transaction-local tenant context with forced RLS. Give the runtime a restricted database login and keep migration credentials separate. Prefer direct TLS or a verified session pooler with a small pool. Run isolation tests again using the chosen endpoint. [Existing PostgreSQL implementation](POSTGRESQL_MIGRATION.md) |
| GitHub App and monitoring | Signed public repository pushes and a bounded, signed public monitor worker already exist locally. | Require workspace authority and verified installation/repository membership. Mint short-lived repository-scoped tokens server-side. Check access again before use, remove access on revoke/uninstall and cancel pending jobs. Validate raw-body HMAC before enqueue, persist a unique delivery receipt with the work, and acknowledge only after durable acceptance. GitHub records slow or failed deliveries and does not automatically redeliver. Use authorized reconciliation and bounded manual redelivery for missed events. [Installation authentication](https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/authenticating-as-a-github-app-installation) · [Failed delivery handling](https://docs.github.com/en/webhooks/using-webhooks/handling-failed-webhook-deliveries) |
| Reusable GitHub Actions | Existing CI and an inactive signed scheduler example are available. | A future SHA-pinned `workflow_call` job runs the existing scanner in read-only mode. Use minimum token permissions. Never run target workflows. Schedule the hosted worker only with non-billable standard GitHub-hosted execution on a public repository, or invoke it from already-owned local compute. [Reuse workflows](https://docs.github.com/en/actions/how-tos/reuse-automations/reuse-workflows) · [Actions billing](https://docs.github.com/en/billing/concepts/product-billing/github-actions) |
| Automated remediation PRs | Existing remediation output remains suggestions. | Require repository-owner opt-in and a separate explicitly scoped write capability. Recheck installation access and the expected head SHA, validate the proposed workflow patch with the scanner, and open a draft PR on a dedicated branch. Deduplicate by repository, base SHA and patch identity. Keep protected branches and merging outside this capability. [GitHub App permissions](https://docs.github.com/en/apps/creating-github-apps/registering-a-github-app/choosing-permissions-for-a-github-app) |
| Deployment after CI | CI validates the project. No deployment workflow or provider connection is active. | At Phase 11 authorize one protected deployment path. Require the exact current `main` commit to pass named tests, lint and workflow audit, with explicit success for every required check. Render's native gate treats `neutral` and `skipped` as passing, so use an explicit CI success gate and leave commit-triggered provider deploys disabled. Serialize releases, scope the credential to one service, verify migration compatibility and probe readiness after release. Keep the last known-good artifact for rollback. [Render deploy rules](https://render.com/docs/deploys#integrating-with-ci) |

## Local and hosted runtime split

- `python run.py` preserves the original loopback development mode. Gunicorn explicitly takes `ZEROVANT_MODE=local` or `hosted`. It defaults to one process, two threads, a loopback bind and disabled access logs. The Compose app publishes only a loopback port, runs as a non-root user and writes SQLite to a dedicated volume.
- Hosted mode validates a canonical HTTPS origin and private absolute data directory. The WSGI scheme must report HTTPS. Gunicorn honours `X-Forwarded-Proto` only from exact peer addresses in `ZEROVANT_TRUSTED_PROXY_IPS`. Keep that list empty without a dedicated proxy that overwrites the header.
- Hosted web startup refuses `ZEROVANT_DATABASE_URL` before creating SQLite state. Pass PostgreSQL URLs only to the migration, import and programmatic storage tools that use them. Never put hosted SQLite state on an ephemeral provider filesystem.
- `ZEROVANT_GITHUB_EGRESS` accepts `direct` or `pythonanywhere`. The latter sets only the documented HTTPS proxy for anonymous GitHub requests. Fixed upstream hosts, TLS verification, response limits, disabled redirects and disabled ambient proxies remain in force.
- `/health` checks liveness. `/ready` checks whether SQLite can open its schema and returns a generic `503` when unavailable. Hosted endpoints require HTTPS, including probes.
- Hosted SQLite allows eight provisioned accounts and 16 MiB of database pages per workspace. The web process permits one active scan and three manual scan attempts per account per minute. It returns `429` when processing is busy and `507` when storage capacity is unavailable. Journals, installed files and backups consume disk outside the database page allowance.

## Secrets, logging and quota exhaustion

- Inject secrets from an operator-controlled environment or a later provider's private secret settings. Use separate values for OAuth, App signing, webhook HMAC, scheduler HMAC, and database runtime and migration access. Keep them out of Docker build arguments, the checkout, client code and process output. Limit access and document rotation before activation.
- Keep Gunicorn request access logs disabled. Flask logs method, route name, content size and status. Report failures with generic messages. Strip cookies, callback query strings, identities, installation IDs, repository names, raw YAML and evidence from external logs. Use aggregated counts, latency and quota metrics without tenant labels.
- For the pilot, apply bounded per-account and guest admission, plus a short-lived network-level throttle behind the validated ingress. Cap body size, files, upstream bytes, execution time, concurrent work and pending items. Reserve capacity for sign-in, readiness and private reads. Return `429` with `Retry-After` for admission throttles and `503` for unavailable dependencies. Surface stale or failed scans explicitly in the dashboard.
- Prefer webhook-driven monitoring with a small reconciliation sweep over frequent polling. Coalesce superseded commit checks, back off until upstream reset times, and use recoverable leases. At storage or egress thresholds, pause guests and nonessential work first, retain private reads when capacity permits, prune expired results under an explicit retention policy and resume deliberately. If a provider suspends the service entirely, recovery is manual or waits for the provider reset. Avoid artificial keep-alive requests.
- Use the same app image, database-backed work state and a bounded invocation for each work item. Run deterministic explanations by default. The design needs no paid workers, Redis, paid inference, purchased domain or larger Actions runners.

## Run the local container

Use a local Compose-compatible engine from the checkout.

```sh
docker compose config --quiet
docker compose up --build -d
curl --fail http://127.0.0.1:8000/ready
docker compose down
```

Ordinary shutdown preserves the local SQLite volume. Use the app on [loopback port 8000](http://127.0.0.1:8000/). Gunicorn can also run directly on Linux:

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install . -r deploy/requirements-wsgi.txt
ZEROVANT_MODE=local gunicorn --config deploy/gunicorn.conf.py deploy.wsgi:application
```

The [PythonAnywhere WSGI adapter](../deploy/pythonanywhere_wsgi.py) can load a private environment file outside the checkout and requires hosted mode. This phase leaves provider ingress and activation deferred.

## Backup and restore

Quiesce the hosted web process and worker before a coordinated backup across control and workspace databases. Use a trusted operator shell with the [hosted environment](hosted_mode.md), then provide new private destination directories.

```powershell
python -m flask --app run hosted-backup C:\private\zerovant-snapshot
python -m flask --app run hosted-restore C:\private\zerovant-snapshot C:\private\zerovant-restored
```

The commands validate integrity and foreign keys, write a completion manifest and exclude browser sessions from copied state. Start the application against the restored directory, sign in again and verify readiness, scans and monitor state. Keep the original directory intact for rollback. Protect snapshots like live data.

## External authorization gates

Local testing needs no cloud account, domain, OAuth credentials, App installation or active public schedule. Phase 11 requires owner authorization, verified free-only account settings, the roadmap security gate, an ingress smoke test and a restore exercise. Verify spoofed forwarding fails through the selected proxy, GitHub can reach a cold target or reconcile missed delivery, both sign-ins operate through the deployed callback, App revocation blocks private reads, and the exact CI success gate rejects skipped or stale commits. Exercise PostgreSQL backup and restore with a private, protected local export. Record unavailable live checks separately.
