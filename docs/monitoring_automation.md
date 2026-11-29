# Hosted monitoring automation

Hosted monitoring can receive a signed GitHub push signal and run an independently signed worker tick. Both endpoints are off until the operator supplies their respective secrets in the service environment. Use different, high-entropy secrets for the two endpoints. Keep them out of the checkout, command history and access logs.

## GitHub push notifications

Set `ZEROVANT_HOSTED_WEBHOOK_SECRET` and an exact, comma-separated `ZEROVANT_HOSTED_WEBHOOK_REPOS` allowlist on the service. In an allowlisted public repository you administer, add a webhook with content type `application/json` and the same push secret. Subscribe to pushes. The public HTTPS callback path is `/api/monitoring/github/push`. [Creating webhooks](https://docs.github.com/en/webhooks/using-webhooks/creating-webhooks)

The endpoint verifies `X-Hub-Signature-256` over the unchanged request body. It rejects private repositories, malformed commit hashes and repositories outside the allowlist. A signed default-branch push can bring a matching idle monitor's eligible time forward with a fifteen-minute floor from its previous check. It never creates a monitor, changes workspace ownership, or fetches a workflow inside the webhook request. The monitor worker resolves the current commit separately from GitHub. [Webhook signature verification](https://docs.github.com/en/webhooks/using-webhooks/validating-webhook-deliveries)

Identical deliveries within the receipt retention window are deduplicated. The receipt table holds up to 10,000 digests for seven days. Pushes during an active check may wait for the next regular interval. Private repositories remain available only through the original trusted local integration. A hosted private installation will need a separately verified authorization and revocation boundary.

## Trigger a worker without a paid scheduler

The recommended path on a machine that already has a scheduler is the monitor CLI. Alternatively, configure the service environment with `ZEROVANT_MONITOR_TICK_SECRET` and use the source checkout's standard-library sender.

```powershell
$env:ZEROVANT_TICK_URL = 'https://your-host.example/api/monitoring/worker'
python deploy/run_monitor_tick.py
```

The sender reads the same scheduler secret from its own process environment. The worker verifies a timestamped raw-body signature, rejects stale or replayed requests, and reserves one execution per five minutes in SQLite. Each callback processes at most one due monitor. A 200 response confirms the batch ran. Check the workspace monitor row for the scan outcome.

The [GitHub scheduler example](../deploy/monitor-schedule.yml.example) is outside `.github/workflows` and is inactive. An owner can choose to activate it on a public repository using the standard `ubuntu-latest` runner, a repository variable `ZEROVANT_TICK_URL` and a repository secret `ZEROVANT_MONITOR_TICK_SECRET`. The job is gated on public visibility. Keep larger runners and paid usage off. GitHub can delay scheduled jobs or disable inactive schedules. Verify the first delivery and the saved scan before relying on the schedule. [GitHub billing and usage](https://docs.github.com/en/actions/concepts/billing-and-usage) · [GitHub workflow schedule constraints](https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows#schedule)

The sender was verified against a local HTTPS instance. No scheduled GitHub workflow has been activated and no live webhook has been installed by this phase.
