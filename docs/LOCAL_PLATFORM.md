# Unified local platform on Windows

Run these commands from the ZEROVANT checkout in PowerShell. The launcher uses CPython 3.11, Ubuntu WSL, rootless Podman, and the official PostgreSQL 17 image. On a new machine with those prerequisites installed, download the image once with `wsl.exe -d Ubuntu -- podman pull docker.io/library/postgres:17`. The launcher creates an ignored `.venv` in the checkout and installs the project's PostgreSQL extra on first start. If `python` resolves to the Windows Store shortcut, pass the actual Python executable using `-Python`.

```powershell
.\deploy\local-platform.ps1 start
.\deploy\local-platform.ps1 stop
```

Start opens the local service at [https://localhost:5086/](https://localhost:5086/) and checks `/health` and `/ready` against the local certificate. The browser may require you to review the self-signed certificate. The launcher leaves certificate trust, network protections, and system settings alone. It runs one web process and a PostgreSQL container and never starts a live scheduler, an HTTP tunnel, or the standalone server. Both listeners are on loopback.

Run the local account helper once if you need a workspace. Choose a username and enter a unique passphrase at the hidden terminal prompts. The local operator-password option is limited to a loopback canonical origin. On a public origin use the existing Supabase backend, or leave authentication unavailable and serve guest scans. [OAuth setup](OAUTH_SETUP.md)

```powershell
.\deploy\local-platform.ps1 account -Username local-owner
.\deploy\local-platform.ps1 monitor
```

`monitor` processes one eligible check and exits. In the UI, **Check now** queues a check. Refresh after running the command. Quotas, leases, and existing GitHub scope still apply.

The launcher reuses the existing PostgreSQL volume `zerovant-phase8-db`, restricted runtime login and protected local credential directory. It keeps prior SQLite databases intact. Use the existing [migration procedure](DATABASE_MIGRATION.md) to copy any selected standalone history into an authorized workspace. Local GitHub App credentials are used when the existing protected runtime configuration is present. The signing key remains outside Git. If you want the standalone application, use `python run.py` separately.

If port 5086 is occupied, stop the identified application using its own launcher. This script only terminates the listener that matches its own process identity. A database conflict, failed migration, runtime restriction, or expired certificate fails startup. Look at the status returned by the script and the web logs in the protected local platform directory. Stop and restart retain data. TLS renewal should be separately authorized and applied in that protected directory.
