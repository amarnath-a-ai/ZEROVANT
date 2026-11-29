# Zero-cost architecture and local staging

Public hosting, cloud databases and live provider configuration remain deferred. This phase uses local compute and an open-source runtime. The zero-expenditure policy applies to any later activation.

## Plan comparison

Official plan and integration documentation was checked on 30 November 2026. Recheck the service terms and owner account settings before Phase 11.

| Service | Free-tier fit | Constraint and decision |
| --- | --- | --- |
| Render Free web service | Candidate with 750 Free instance-hours per workspace each month. | Free services can sleep or be suspended for outbound traffic, and local files are ephemeral. Use external PostgreSQL. With no payment method, the documented behavior at bandwidth exhaustion is suspension and at build-minute exhaustion is disabling builds. Keep payment methods and paid add-ons off. [Render Free](https://render.com/docs/free) |
| PythonAnywhere Beginner | Candidate for a WSGI pilot with free HTTPS, one worker and 512 MiB of disk. | Free apps expire after one month and outbound traffic uses an allowlisted proxy. New free accounts lack provider scheduled tasks. API and raw GitHub hosts appear on its allowlist. [Free features](https://help.pythonanywhere.com/pages/FreeAccountsFeatures/) · [Allowlisted sites](https://www.pythonanywhere.com/whitelist/) · [Proxy details](https://help.pythonanywhere.com/pages/403ForbiddenError/) |
| Supabase Free PostgreSQL and Auth | Includes 500 MB database size per project, 5 GB database egress and 50,000 monthly active Auth users. Social OAuth and anonymous sign-in are included. | Inactive projects can pause after a week. Free excludes automatic backups. Verify PostgreSQL migrations and isolation locally before activating Supabase. [Supabase pricing](https://supabase.com/pricing) |
| GitHub and Google sign-in | Supabase documents both provider connections on its social OAuth path. | Provider secrets and callbacks require owner configuration. Google consent or publishing and GitHub redirects need live verification. Use mocks locally until Phase 4 is ready. [GitHub provider](https://supabase.com/docs/guides/auth/social-login/auth-github) · [Google provider](https://supabase.com/docs/guides/auth/social-login/auth-google) |
| GitHub App | Installation access can be restricted by repository and permission. | Registration and a least-privilege installation are separate from public scanning. Start read-only in Phase 5. Defer writes to the opt-in remediation phase. [GitHub App permissions](https://docs.github.com/en/apps/creating-github-apps/registering-a-github-app/choosing-permissions-for-a-github-app) |
| GitHub Actions | Standard GitHub-hosted runners are free for public repositories under the documented billing rules. | Private-repository or larger-runner use can be billable. The scheduler example remains inactive and gates jobs on public visibility. [GitHub Actions billing](https://docs.github.com/en/actions/concepts/billing-and-usage) |

Render Free plus Supabase Free is the design candidate for a future pilot after the PostgreSQL and security gates. PythonAnywhere is an alternate WSGI target. These plans have availability limits. If an account requires a card, an upgrade or paid overage exposure, keep local staging and reconsider the provider.

## Local and hosted runtime split

- `python run.py` preserves the original loopback development mode. Gunicorn explicitly takes `ZEROVANT_MODE=local` or `hosted`. It defaults to one process, two threads, a loopback bind and disabled access logs. The Compose app publishes only a loopback port, runs as a non-root user and writes SQLite to a dedicated volume.
- Hosted mode validates a canonical HTTPS origin and private absolute data directory. The WSGI scheme must report HTTPS. Gunicorn honours `X-Forwarded-Proto` only from exact peer addresses in `ZEROVANT_TRUSTED_PROXY_IPS`. Keep that list empty without a dedicated proxy that overwrites the header.
- `ZEROVANT_GITHUB_EGRESS` accepts `direct` or `pythonanywhere`. The latter sets only the documented HTTPS proxy for anonymous GitHub requests. Fixed upstream hosts, TLS verification, response limits, disabled redirects and disabled ambient proxies remain in force.
- `/health` checks liveness. `/ready` checks whether SQLite can open its schema and returns a generic `503` when unavailable. Hosted endpoints require HTTPS, including probes.
- Hosted SQLite allows eight provisioned accounts and 16 MiB of database pages per workspace. The web process permits one active scan and three manual scan attempts per account per minute. It returns `429` when processing is busy and `507` when storage capacity is unavailable. Journals, installed files and backups consume disk outside the database page allowance.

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

Local testing needs no cloud account, domain, OAuth credentials, App installation or active public schedule. Phase 11 requires owner authorization, verified free-only account settings, the roadmap security gate, an ingress smoke test and a restore exercise. Record unavailable live checks separately.
