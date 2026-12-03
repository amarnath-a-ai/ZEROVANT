# Production deployment

Phase 11 checkpoint. The ZEROVANT Supabase Free organization has two Frankfurt projects. `zerovant-github` is the intended application database and GitHub identity project. `zerovant-google` is reserved for Google identity. [Deployment gates](DEPLOYMENT_READINESS.md#phase-11-checkpoint)

## Verify the database connection from Windows

In the `zerovant-github` dashboard, open **Connect**, then **Direct** and **Session pooler**. Note the displayed host and username. The verified Frankfurt pooler uses port 5432 and the `postgres` database. The session pooler supports IPv4 on Free. [Supabase connection modes](https://supabase.com/docs/guides/database/connecting-to-postgres)

Run this from the repository root in an interactive PowerShell window with the existing PostgreSQL-enabled `.venv`. The password prompt is hidden. The probe uses the database administrator password for a connection and a read-only query. It prints only the outcome and removes its temporary copy of the public CA. [Supabase certificate verification](https://supabase.com/docs/guides/platform/ssl-enforcement)

```powershell
@'
import re
import sys
import tempfile
import urllib.request
from getpass import getpass
from pathlib import Path

import psycopg

host = "aws-0-eu-central-1.pooler.supabase.com"
ca_url = "https://supabase-downloads.s3-ap-southeast-1.amazonaws.com/prod/ssl/prod-ca-2021.crt"
with open("CONIN$", encoding="utf-8") as console:
    print("Session pooler username shown in Supabase: ", end="", flush=True)
    username = console.readline().strip()
    if not re.fullmatch(r"postgres\.[a-z0-9]{20}", username):
        sys.exit("Check the displayed session-pooler username.")
    password = getpass("Database password for zerovant-github: ")
    if not password:
        sys.exit("Enter the database password at the hidden prompt.")

try:
    with urllib.request.urlopen(ca_url, timeout=10) as response:
        certificate = response.read(16385)
        if response.geturl() != ca_url or len(certificate) > 16384:
            sys.exit("Unexpected CA download.")
    with tempfile.TemporaryDirectory(prefix="zerovant-db-probe-") as directory:
        ca_file = Path(directory) / "supabase.crt"
        ca_file.write_bytes(certificate)
        with psycopg.connect(
            host=host, port=5432, dbname="postgres", user=username, password=password,
            sslmode="verify-full", sslrootcert=str(ca_file), connect_timeout=8,
            gssencmode="disable", passfile=str(Path(directory) / "unused.pgpass"),
        ) as connection:
            exists = connection.execute(
                "SELECT to_regnamespace('zerovant') IS NOT NULL"
            ).fetchone()[0]
        print(f"Authenticated TLS connection verified. ZEROVANT schema exists: {exists}.")
except (OSError, psycopg.Error):
    sys.exit("Connection check failed. Verify the credentials and connection in Supabase.")
'@ | .\.venv\Scripts\python.exe -
```

Report the final status line only. A fresh project should report `False`. Review any existing ZEROVANT schema before applying migrations. The next database checkpoint covers the separate migration and runtime roles, migrations against the approved clean database, managed RLS tests and a restore drill. [Database migration guide](DATABASE_MIGRATION.md)

## Initialize the empty database

The operator runs `python -m deploy.bootstrap_managed_postgres --project-ref <approved-project-ref>` from the repository root in an interactive console using the project's PostgreSQL-enabled Python environment. Use the project reference from `zerovant-github` only. The tool prompts for the existing administrator password and two distinct password-manager-generated passwords of at least 24 characters. Save those two passwords as separate migration and runtime entries. Keep all password entry at the hidden console prompts.

The tool connects with the verified provider CA, creates the restricted runtime group and two separate logins, runs Alembic as the migration login, and verifies application readiness as the runtime login. It sends locally computed SCRAM verifiers when creating login passwords. Passwords and connection strings stay out of the command line, repository and tool output. A retry with exactly the expected existing roles and memberships reuses them without replacing passwords. A partial or unexpected role layout stops for review. Only the restricted runtime login belongs in the eventual host configuration.

The successful operator output is `Migrations applied and restricted runtime readiness verified over TLS.` Existing Phase 10 disposable PostgreSQL tests still provide the detailed local tenant isolation evidence. The operator check verifies managed schema and runtime readiness. Managed tenant isolation and restore drills are tracked separately.
