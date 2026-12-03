# Roadmap Phase 6 completion

## Implemented

- PostgreSQL monitoring of public URLs and explicitly connected GitHub App repositories. The worker compares immutable workflow snapshots, including verified deletions, and records scan history without executing workflow code.
- HMAC-verified default-branch App push intake records delivery and exact-commit job digests transactionally. The worker revalidates access, applies quotas, and uses one durable lease per workspace with bounded retries and terminal event states.
- The monitoring dashboard adds connected repository selection, check-now scheduling, history, last success, risk differences, changed-finding counts and recent push attempts. The workspace comparison supplies an inline notification without creating repeated alerts.

## Verification

| Check | Output |
| --- | --- |
| Baseline Windows pytest | `390 passed, 1 skipped in 56.56s` |
| `python -m pytest -q -ra --tb=short` | `393 passed, 1 skipped in 62.55s`. Windows skipped the disposable PostgreSQL module. |
| `python -m pytest -q tests/test_postgres_storage.py --tb=short` | `23 passed in 17.38s` on PostgreSQL 17.12. Used disposable admin and restricted runtime connections. |
| `python -m pytest -q --tb=short tests/test_browser.py` | `17 passed in 36.27s` |
| `python -m ruff check` | `All checks passed!` |
| `docker compose config --quiet` | Exit 0 |
| Podman container smoke | UID 10001, SQLite scan retained after restart, PostgreSQL readiness HTTP 200 over verified TLS, authenticated session and scan retained, protected test key mounted. |
| `python cli.py scan .github/workflows --exit-code` | `Repository Risk Score: 0.0/100 [LOW]` |

The retry regression found a transient failure could inherit an earlier job's exhausted retry count and extend a new event's rate-limit delay. Event attempts now control event backoff independently of polling failures.

## External verification and outstanding work

At the end of Phase 6, GitHub had confirmed private registration and installation only on `amarnath-a-ai/ZEROVANT`, with Metadata Read and Contents Read. The protected signing key was missing at that checkpoint. The [Phase 7 follow-up](phase_07_github_action.md#live-github-app-evidence) records live App authentication, token scope and expiry metadata, exact-commit scanning and excluded private repository denial.

No App webhook, live scheduler, hosting account or new permission was enabled. Public HTTPS is needed for live delivery and a hosted signed scheduler callback. A separately scheduled local CLI can exercise polling. PR event monitoring and Check Runs depend on separate permission approval. Polling can miss intermediate states. No push, merge, public deployment or paid service was involved. **Expenditure was zero.**

[Monitoring](../CONTINUOUS_MONITORING.md) · [Webhooks](../WEBHOOK_PROCESSING.md) · [Jobs](../BACKGROUND_JOBS.md) · [Technical report](ZEROVANT_Technical_Development_Report.md) · [PDF](ZEROVANT_Technical_Development_Report.pdf)
