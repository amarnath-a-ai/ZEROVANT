# ZEROVANT GitHub Action

The composite Action at the repository root audits committed GitHub Actions YAML without checking out the scanned repository. It can run independently of the ZEROVANT dashboard and GitHub App. It uses the caller job's `contents: read` token against GitHub's API. The resulting JSON, Markdown and SARIF files remain on the runner unless a caller explicitly publishes them.

## Use from a workflow

Use the [public runner example](../deploy/zerovant-action.yml.example) in a repository you are authorized to scan. It pins published revision `76a65501a419cdb9bae3ad11581d56e7b8ba4156`, which passed [Phase 11 hosted verification](reports/phase_11_public_deployment.md#github-hosted-action-verification). Save the example under `.github/workflows/`. Phase C verified the current implementation locally with controlled GitHub responses. Update the pin when the matching release is available.

| Input | Default | Use |
| --- | --- | --- |
| `target` | `.github/workflows` | Scan immediate `.yml` and `.yaml` files in a repository-relative directory, or choose one workflow file. A path may contain up to eight segments using letters, numbers, dots, underscores and hyphens. |
| `max-risk` | Unset | Matches when the 0–100 repository risk strictly exceeds the threshold. Equality passes. Use up to two decimal places. |
| `fail-on-severity` | Unset | Matches when any finding is at or above INFO, LOW, MEDIUM, HIGH or CRITICAL. |
| `fail-on-threshold` | `'false'` | Change to `'true'` to fail CI when either configured condition matches. A report-only run still records threshold status. |

These are example step settings for a pinned Action call:

```yaml
with:
  target: .github/workflows
  max-risk: '65'
  fail-on-severity: HIGH
  fail-on-threshold: 'true'
```

For a basic audit, omit `with`. On `pull_request`, the Action audits the repo and merge SHA assigned to the caller run by GitHub. Put the call in a dedicated Linux x64 runner job with read-only contents and no secrets. Keep the caller workflow and pin under ordinary review and branch protections. A trusted Action revision cannot make a contributor's modified caller workflow trustworthy. Do not use a fork checkout, `pull_request_target`, or other privileged PR job with this Action. [GitHub secure Actions usage](https://docs.github.com/en/actions/reference/security/secure-use) · [Actions event semantics](https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows#pull_request)

Push and manual dispatch are included in the example. To schedule a public audit, add this to the example's trigger mapping. GitHub executes scheduled workflows from the default branch and can delay or disable schedules. [GitHub schedule behavior](https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows#schedule)

```yaml
schedule:
  - cron: '23 7 * * 1'
```

## Outputs and reports

| Output | Meaning |
| --- | --- |
| `json-report` | Runner-local path to versioned JSON containing repository, exact commit, event, run ID and attempt, risk and counts, finding locations, chain types and policy. |
| `markdown-report` | Runner-local Markdown. The same summary appears on the Actions run summary. |
| `sarif-report` | Runner-local SARIF with commit provenance and finding locations for local tooling. |
| `risk-score` | Numeric 0–100 risk for a completed audit. Lower is safer. |
| `status` | `passed` or `threshold_exceeded` for a completed audit. |

Reference these outputs from a later trusted step in the same job, using the step's ID and passing values through `env`. Do not evaluate report text as shell code. Reports omit YAML, raw evidence, commands, tokens, fix diffs and job names. JSON and SARIF can still reveal repository identity and finding locations. Keep publication appropriate to the repository's visibility. The Action installs no artifact publisher and requests no `security-events` write access.

An optional public artifact step can publish only the JSON on non-PR runs. Leave it out to avoid consuming artifact storage.

```yaml
- name: Keep the JSON audit
  if: ${{ !cancelled() && github.event.repository.private == false && github.event_name != 'pull_request' && steps.zerovant.outputs.json-report != '' }}
  uses: actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02 # v4.6.2
  with:
    name: zerovant-audit
    path: ${{ steps.zerovant.outputs.json-report }}
    if-no-files-found: error
    retention-days: 1
```

| Exit result | Meaning |
| --- | --- |
| 0 | The scan completed. Threshold matches can be report-only. |
| 1 | The scan completed and the enabled risk or severity gate matched. Reports are written before this exit. |
| 2 | Missing context, invalid input, absent or malformed workflow, network error, or report error. No successful audit is reported. |
| 124 | The caller's execution timeout stopped a command. Treat this as incomplete. Setup and environment failures may also fail the job before a report exists. |

Do not treat a missing report as proof of a clean repository. The Action reads the committed snapshot only. To scan working-tree edits locally, use `python cli.py scan .github/workflows --chains --format json`.

## Packaging and operating limits

A composite Action works with the existing Python scanner and a dependency lock of hash-pinned wheels. A Docker Action would give consistent packaging but would add a Docker build or image pull on each use and another image to maintain and pin. Phase 7 uses the composite on Linux x64 with Python 3.11. It has no automatic artifact uploads, hosted dashboard dependency or private-repo fallback token.

The example is public-only and uses a standard hosted runner with a five-minute job timeout. Private repositories use plan-specific included minutes and storage. Owners should verify account limits and keep paid usage disabled before enabling a private schedule. Use periodic scans sparingly and keep optional artifact retention short. [GitHub Actions billing and usage](https://docs.github.com/en/actions/concepts/billing-and-usage)

See [distributed scanning](DISTRIBUTED_SCANNING.md) for the trust boundaries and [Phase 7 completion](reports/phase_07_github_action.md) for actual checks.
