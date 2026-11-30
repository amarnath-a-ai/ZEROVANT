# Continuous workflow monitoring

Use **Monitoring** in the hosted dashboard to register a public GitHub URL or select a repository already authorized through **Connect GitHub**. An owner or editor can choose an interval from one to 168 hours, pause, resume, remove a monitor, or queue **Check now** on PostgreSQL. The existing connections page also offers a manual App scan. Hosted SQLite retains its original public monitor.

An enable action schedules an initial check. The worker resolves the current default branch to a full commit SHA. On PostgreSQL it compares a digest of the sorted workflow paths and content with the previous observed snapshot. A renamed path, added file, modified source, or deleted file changes the digest. Unrelated commits with identical workflows update the observed commit and retain the last successful scan. An empty snapshot is accepted only after a complete GitHub listing or after independent verification of the exact commit when GitHub returns 404 for the directory. Malformed or partial data preserves the previous successful scan. A verified removal of the last workflow records an empty scan so previous findings can resolve.

```mermaid
flowchart LR
    Owner[Workspace owner or editor] --> Monitor[Enable monitor]
    Commit[Signed App default-branch push] --> Jobs[(Exact-commit jobs)]
    Schedule[CLI scheduler or signed tick] --> Lease[Claim one tenant-bound lease]
    Monitor --> Lease
    Jobs --> Lease
    Lease --> Verify[Recheck access to the repository]
    Verify --> Snapshot[Fetch the exact workflow snapshot]
    Snapshot --> Check{Contents or paths changed?}
    Check -->|Yes| Scan[Static scan and comparison]
    Check -->|No| History[Keep the successful baseline]
    Scan --> History
```

## Dashboard and posture

The monitor list shows check status, last observed commit, last successful scan time, current and previous risk, and links to the scoped repository history and two-scan comparison. Findings are grouped by fingerprint. **Introduced** counts fingerprints absent from the previous successful scan. **Recurring** is the subset also seen in up to 32 earlier accessible scan records. **Persistent** fingerprints are present in both and **resolved** ones are absent from the latest. The existing comparison view retains its per-finding details. Older signed push commits can be retained in history without replacing the current default-branch baseline.

The latest comparison is shown inline as a dashboard notification. Refreshes reuse the same stored comparison without duplicating it. Push activity shows the eight latest retained events, their attempts and retry eligibility. Dashboard data stays in the authorized workspace and uses no email, SMS or push provider. Revocation hides links to inaccessible scan data. Restore access through GitHub App verification and repository selection before resuming the monitor.

## Running locally

1. Start disposable PostgreSQL and apply the current Alembic migrations with the migration role. Use the restricted runtime role and hosted HTTPS settings for the app.
2. Enable a test monitor in the workspace. Connected repositories require configured App credentials and an active repository grant.
3. Run `python -m flask --app app:create_app monitor-due --limit 1` using the same runtime configuration. Inspect the monitor, then compare the saved scans. A single callback tick also processes no more than one due check.
4. Repeat on a local scheduler to recover missed events. The inactive [GitHub Actions scheduler example](../deploy/monitor-schedule.yml.example) can be considered later for an authorized public standard runner. It needs a reachable HTTPS endpoint and a separate scheduler secret.

The server has no internal always-on scheduler. This phase activates no GitHub webhook or Actions schedule. App PR events and Check Runs are outside the approved read-only App permission set. Default-branch polling can recover the latest state after missed deliveries, with no guarantee of intermediate commit coverage. Render Free cold starts and Supabase Free inactivity pauses would delay processing in a future pilot. [Render free services](https://render.com/docs/free) · [Supabase pricing](https://supabase.com/pricing) · [GitHub schedule limits](https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows#schedule)

See [webhook processing](WEBHOOK_PROCESSING.md), [background jobs](BACKGROUND_JOBS.md) and [GitHub App setup](GITHUB_APP_SETUP.md).
