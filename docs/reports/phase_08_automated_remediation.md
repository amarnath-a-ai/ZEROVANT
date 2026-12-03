# Phase 8 · Automated remediation

Completed locally on 30 November 2026. Implementation revision `4f5759c` on `codex/zerovant-platform`. Expenditure ₹0.

## Verified cleanup

The protected App key authenticated successfully and matched the newer GitHub key. The byte-identical Downloads duplicate was removed and the protected copy was retained. The two setup helpers were identified by their script paths, executable and loopback listeners before shutdown. Both listeners closed. The confirmed older unused key was revoked with owner authorization. GitHub showed one remaining key, matching the active key.

After cleanup the App again minted a short-lived installation token with exactly Metadata Read and Contents Read, verified access to its single selected repository, and was denied token minting for an excluded repository. The same pinned public commit yielded one workflow, zero findings, zero chains and 0.00 risk. Webhook delivery stayed disabled. The cleanup incurred no charges and added no resource or repository access.

## Implemented and verified

| Area | Behavior |
| --- | --- |
| Missing job timeout | Adds a 15-minute job timeout to supported ordinary jobs. Long-running jobs can be interrupted sooner and need owner review. |
| Checkout credentials | Adds or changes the literal `persist-credentials: false` input in supported checkout steps. Subsequent Git operations needing checkout credentials may fail. |
| Validation | Fetches the authorized pinned snapshot. Parses, patches and checks the intended structure, retains other lines and compares two full rescans for targeted resolution, unrelated finding changes, new findings and risk increase. Workflow code is never run. |
| History and approval | Stores bounded evidence under forced tenant RLS. The approval route requires a workspace owner, rechecks repository access and regenerates the pinned plan. It records who approved and when. |
| Draft PR lifecycle | Exercises explicit authorization, scope checks, stale revision, isolated branch selection, idempotency and safe failure handling with a controlled writer. The web application records approval without issuing a GitHub write. |

The main code is in `app/explain/validation.py`, `app/explain/remediation_pr.py`, `app/api/remediation.py`, `app/storage/postgres_remediation.py` and migration `20261130_07_remediation.py`. The remediation dashboard uses the existing controls and text rendering. [Implementation and examples](../AUTOMATED_REMEDIATION.md) · [Security and permissions](../REMEDIATION_SECURITY.md)

## Actual verification

| Check | Result |
| --- | --- |
| `python -m pytest -ra` · Windows | `458 passed, 1 skipped in 62.56s`. The skip was the PostgreSQL module, which needs separate admin and runtime URLs. |
| `python -m pytest tests/test_postgres_storage.py` · disposable PostgreSQL 17.12 | `24 passed in 21.57s` |
| `python -m pytest tests/test_browser.py` · Chromium | `18 passed in 37.44s` |
| `python -m pytest tests/test_validated_remediation.py` | `21 passed in 0.17s` |
| `python -m ruff check` | `All checks passed!` |
| Compose configuration and Podman | Passed. Verified UID 10001, SQLite and PostgreSQL restart persistence, local TLS and restricted test-key mount. |
| `python cli.py scan .github/workflows` | 0.0/100. This is the static audit result for the scanned workflows. |

## Limits and deployment gates

- Ambiguous or unsupported YAML stays in human review. Static validation cannot establish behavior equivalence or guarantee security.
- Live draft PR creation needs owner approval, a GitHub writer with verified conditional cleanup or a safe ambiguity-recovery design, and GitHub App Contents Write, Workflows Write and Pull requests Write. The registered App keeps only Metadata Read and Contents Read. [GitHub repository permissions](https://docs.github.com/en/rest/authentication/permissions-required-for-github-apps)
- Live provider callbacks, approved HTTPS webhook delivery, public hosting and published Action execution remain gated separately. No push, merge, deployment or release was performed.

The comprehensive [Markdown report](ZEROVANT_Technical_Development_Report.md) and [PDF](ZEROVANT_Technical_Development_Report.pdf) preserve the earlier phase evidence and include the new validation and approval flow.
