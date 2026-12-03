# Roadmap Phase 7 completion

## What changed

- The root composite Action runs on Linux x64 with an isolated Python 3.11 environment. It resolves the caller's exact event commit through GitHub's Git API. Push, ordinary PR, manual and scheduled events share the same scanner as the CLI and Flask.
- Inputs select a workflow directory or file and optional risk or severity gates. Outputs include JSON, Markdown, SARIF and the Actions job summary. Operational failures return 2 and over-threshold enforcement returns 1.
- Dependencies have version and wheel hashes. The example pins the Action's local revision `fb6b41c412bc127b5e0a26ba627676807179d907`. The Action uses only the caller's read token and does no checkout or upload. This keeps code execution, hosted tenant writes and privileged fork access outside the scanner.

## Live GitHub App evidence

The replacement PEM is in the restricted local store outside Git. Its public fingerprint matches the newer GitHub key entry. The App authenticated, confirmed its personal owner and sole selected installation repository and minted exactly Metadata Read and Contents Read. The token had 3,598 seconds remaining when checked. Expired-token rejection was exercised locally. At commit `45bdabb0e748c784898fbeb50b0c4f2a0d6aae90`, the App retrieved one workflow and recorded 0 findings, 0 chains and a score of 0.00/100. GitHub refused a token for an unselected repository and returned HTTP 404 for metadata of an excluded private repository. The earlier unused key is identified and awaits action-time deletion approval.

## Actual verification

| Check | Result |
| --- | --- |
| Baseline Windows pytest | `393 passed, 1 skipped in 56.10s` |
| `python -m pytest -q -ra --tb=short` | `436 passed, 1 skipped in 63.69s`. The PostgreSQL module ran separately. |
| `python -m pytest -q --tb=short tests/test_action_scan.py` | `43 passed in 0.38s` |
| Disposable PostgreSQL 17.12 | `23 passed in 17.59s` |
| `python -m pytest -q --tb=short tests/test_browser.py` | `17 passed in 34.99s` |
| Ruff and Compose | `All checks passed!`, Compose exit 0 |
| Podman images | SQLite and PostgreSQL scan persistence, UID 10001, verified TLS readiness and restricted test key mount passed. |
| Controlled Linux composite | Shell steps, wheel lock and a live pinned Git API read passed. Generated JSON, Markdown and SARIF for one workflow at risk 0.00/100. No GitHub-hosted run. |
| Workflow self-audit | Repository workflows scored 0.0/100. The inactive consumer example scored 36.0/100 with R010 Medium for the pinned external publisher. |

The missing path, malformed and partially malformed workflow cases returned failure without a successful report. The tests verified CLI, API and Action score parity and rejection of unsupported event contexts. Early action tests exposed an incorrect expectation for the number of Git tree reads and a Windows text fixture that used the default encoding. Both were corrected and the suite rerun.

## Remaining limits

The Action is unpublished and requires approval before a GitHub-hosted run. The example targets public standard runners. Private runner minutes and artifact storage depend on the caller's plan and billing controls. Hosted report uploads, App webhooks, hosted scheduling and public deployment remain deferred. The older App key was left in place pending action-time confirmation for irreversible deletion. **Expenditure was zero.**

[Integration guide](../GITHUB_ACTION_INTEGRATION.md) · [Distributed scanning](../DISTRIBUTED_SCANNING.md) · [Technical report](ZEROVANT_Technical_Development_Report.md) · [PDF](ZEROVANT_Technical_Development_Report.pdf)
