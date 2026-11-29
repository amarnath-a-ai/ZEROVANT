# Hosted mode

Hosted mode adds operator-provisioned accounts and separate scan workspaces to the existing Flask application. An account can scan public GitHub workflows or pasted YAML, then inspect findings, chains, risk and remediation. The local CLI and the original trusted loopback dashboard still support their existing sources and integrations.

## PostgreSQL and guest access

For PostgreSQL operator, web and worker configuration, follow the [database migration guide](DATABASE_MIGRATION.md). In either hosted mode guests can submit `POST /api/guest/scan` with the configured Origin and a JSON `yaml` or `repo_url` field. Results appear only in the response. All workspace endpoints still require authentication.

## Configure and test with SQLite

Use the existing Python installation instructions. Set the environment of the WSGI process to the canonical HTTPS origin and a private absolute data directory. For example, from PowerShell with a local TLS ingress on port 8443:

```powershell
$env:ZEROVANT_MODE = 'hosted'
$env:ZEROVANT_PUBLIC_ORIGIN = 'https://127.0.0.1:8443'
$env:ZEROVANT_DATA_DIR = Join-Path $env:LOCALAPPDATA 'ZEROVANT\hosted'
python -m flask --app run accounts add alice
python -m flask --app run accounts add bob
python -m pytest -q tests/test_hosted.py
```

The accounts command prompts for a password twice without echoing it. Use a unique password for each account. The app requires HTTPS, as identified by the trusted WSGI server, and issues a secure host-only session cookie. The app does not read a client-supplied `X-Forwarded-Proto` header. Run it behind private TLS for staging. `python run.py` remains the HTTP loopback development entry point. See the [stage configuration](ZERO_COST_ARCHITECTURE.md) for the explicit WSGI setup.

Operators can run `python -m flask --app run accounts reset-password alice` or `python -m flask --app run accounts disable alice` from the same environment. Both revoke the user's outstanding sessions. Disabling an account preserves its stored scan data for the operator's retention policy.

Use [Monitoring](monitoring.md) to track a public repository's default branch and compare the last two successful scans. The worker is an explicit operator command.

## Authorization boundary

- Each signed-in account resolves to an internal random identifier. Stats, repository lists, individual scans, histories and comparisons use that workspace's SQLite file. User-supplied identifiers never select a database file.
- The control database stores scrypt password hashes and SHA-256 digests of random session identifiers. Sessions expire after eight hours and are revocable. The login route limits attempts and concurrent password verification.
- Cookie-authenticated writes, sign-in and sign-out require the exact configured `Origin` header. An authenticated API client using cookies must include the same value on writes. Responses containing workspace data use `Cache-Control: no-store`. The app retains its self-only CSP.
- Hosted mode ignores the process PAT for scan requests and blocks the legacy GitHub PAT and webhook endpoints. Use the unauthenticated GitHub content path for public repositories. Local-path HTTP scans are unavailable in hosted mode. Optional public push and scheduler callbacks have their own HMAC secrets and limits. [Monitoring automation](monitoring_automation.md)
- Only the login page, health endpoints and static assets are available before sign-in. The server does not support open registration.

## Stage privately before exposure

Use a dedicated data directory outside the source and static trees, with operating-system permissions restricted to the service account. Hosted SQLite allows eight accounts and 16 MiB of database pages per workspace. See the [recovery instructions](ZERO_COST_ARCHITECTURE.md#backup-and-restore) for snapshot and restore commands. The legacy single-operator database remains separate.

Hosted monitoring processes due checks through a bounded operator command or signed callback. Release still needs provider quota, ingress and scheduling verification. Private hosted data requires a repository-specific GitHub authorization boundary. Per-process request limits and the SQLite workspace limit suit the single-worker pilot. Public hosting remains deferred.

Security references include [OWASP password storage](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html), [OWASP origin validation](https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html) and [Flask web security](https://flask.palletsprojects.com/en/stable/web-security/).
