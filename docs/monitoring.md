# Hosted repository monitoring

For PostgreSQL monitoring, including connected public and private GitHub App repositories, see [continuous monitoring](CONTINUOUS_MONITORING.md). This guide describes the original public monitoring path preserved in hosted SQLite.

The hosted dashboard can follow the default branch of a public GitHub repository. Add its URL on **Monitoring** and choose an interval from one hour to one week. A monitor becomes eligible for its first check immediately. Each workspace can track up to five repositories. Use **Pause**, **Resume** or **Remove monitor** to manage checks. Removing a monitor keeps its saved scans.

## Run the worker

Use the same private data directory and hosted environment as the web process. Run a bounded reporting batch from the service console.

```powershell
python -m flask --app run monitor-due --limit 3
```

The command checks due repositories and exits. Run it from an existing trusted system scheduler for recurring monitoring, or use the signed callback in the [automation guide](monitoring_automation.md). The web process does not start a background thread or a paid task. Checking intervals are eligibility windows. Observed cadence also depends on when the worker runs and on GitHub availability.

## How it works

The worker leases one eligible monitor at a time in SQLite. Other workers see that the claim is held. After an interrupted run the lease expires and a new worker can claim the monitor. The previous worker cannot overwrite a newer lease.

The worker gets one commit from the default branch through GitHub's public API. An unchanged commit needs no workflow fetch. On a changed commit it checks that each workflow download matches the repository, commit and file path, then uses the same bounded scanner as the dashboard. A monitor and commit have a deterministic scan identity, so a retry after scan persistence does not create a duplicate. [GitHub list commits endpoint](https://docs.github.com/en/rest/commits/commits#list-commits)

Monitoring reports incomplete inputs and upstream failures separately from a completed scan. It keeps the previous successful result when a check fails. A GitHub rate-limit response stops the current batch. The API uses unauthenticated public GitHub requests, including when a local PAT exists on the same machine. Local-mode webhook behavior is documented separately.

## Review and remediate

**View latest scan** opens evidence, chains and suggested edits. **Compare last two scans** opens the two successful monitoring snapshots and shows new, fixed and persisting findings. Test any suggestion in your own workflow before merging. Monitoring never executes workflow steps or writes back to GitHub.

## API

| Method and path | Behavior |
| --- | --- |
| `GET /api/monitors` | List the caller's monitor schedules and latest results. |
| `POST /api/monitors` | Create a monitor with `repo_url` and optional `interval_hours`. |
| `PATCH /api/monitors/<id>` | Send `{"enabled": false}` to pause or `{"enabled": true}` to resume. |
| `DELETE /api/monitors/<id>` | Remove a monitor. Saved scans remain available in the workspace. A currently leased monitor can be removed when its lease is clear or expires. |

Hosted authentication and exact-origin protection also apply to these routes. Another account's monitor IDs return 404. A hosted deployment needs an operator-configured worker trigger, quota controls and a tested backup and restore procedure. [Hosted mode](hosted_mode.md) · [Release progress](../PROJECT_PROGRESS.md)
