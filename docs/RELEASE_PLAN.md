# ZEROVANT 1.1.0 release plan

Prepare GitHub prerelease `v1.1.0`. The Python package, CLI scanner and extension use version 1.1.0. Pin the Action by full reviewed commit SHA. Result schemas version independently of the release.

| Gate | Required action |
| --- | --- |
| Publication branch | Keep the development branch local. Review the exact candidate tree and commit range for sensitive data and metadata. Build from the prior approved public history with reviewed attribution. Approve the exact range and remote destination before pushing. |
| Hosted Action | Verify the immutable candidate in the existing public harness with a standard Linux runner, read-only contents, and no checkout of untrusted code. Check exact SHA, JSON, Markdown, SARIF, and both passing and failing policy outcomes. |
| Merge and release | Review a pull request and request explicit approval before merging into main. Verify the final target and asset hashes before separately authorizing the tag and GitHub prerelease. |
| Website | Use the existing approved HTTPS origin. Before enabling public repository scans, verify HTTPS and ingress trust, origin and request limits, anonymous public-only GitHub reads, restart recovery, and the exact image and free-plan conditions. Keep the initial core release stateless, with authentication, workspace access, private repository access, monitoring and webhooks restricted. |
| Browser extension | Attach the reviewed ZIP and checksum and document unpacked installation. The public handoff works for repository scans after the website gate passes. Preserve local browser and CLI alternatives. |
| Assets | Attach the reviewed wheel, ZIP and SHA-256 manifest. Exclude logs, browser profiles, databases and private review material. |
| Optional channels | GitHub Marketplace, PyPI and Edge Add-ons require separate authorization. Chrome Web Store fees are outside the budget. |

Operate with one canonical HTTPS origin, a verified proxy trust boundary, bounded scans and free-plan usage monitoring. Recheck official service limits before provisioning. A standalone CLI and Action require no ZEROVANT service.

To roll back, restore the last verified hosted digest and configuration or restore the prior immutable Action pin. Preserve previously verified assets for users and communicate affected versions without silently replacing an asset under an existing version. Local release preparation expenditure is INR 0.

See the [security policy](../SECURITY.md), [Phase A evaluation](reports/phase_a_security_engine.md), and [Phase 11 deployment evidence](reports/phase_11_public_deployment.md).

## Verification checkpoint

The local run passed 793 tests with 90.02% statement coverage. Unpacked Chromium and clean wheel installation passed. Review the comprehensive technical report for test scope and limitations. Direct push of the development branch is blocked by personal-email attribution in 47 of 48 commits beyond the recorded public main. Start a separately reviewed candidate from the prior public publication commit `76a65501a419cdb9bae3ad11581d56e7b8ba4156`. Review content and history independently of the wheel and ZIP checks. The exact release revision must be verified after authorized publication.

For the website preflight, use hosted mode and set `ZEROVANT_PUBLIC_ORIGIN` to the exact approved HTTPS origin. Only set `ZEROVANT_TRUSTED_PROXY_IPS` after the hosting ingress peer and forwarded scheme are verified. Both current Render preview modes restrict scans to YAML. A repository-capable production configuration needs a separately reviewed release that keeps the guest route narrow and preserves the existing origin, rate and repository checks. Keep operator passwords, database migration credentials, OAuth secrets and GitHub App credentials out of the guest-only deployment. Retain one bounded scan slot during the initial check and measure upstream throttling and restart behavior before expanding traffic.

The existing Action rehearsal is `.github/workflows/phase11-hosted-verification.yml` on the prior hosted verification ref. Review the test inputs, replace the harness pin with the approved immutable release SHA and record the run URL and output evidence. Keep the live example on the previously verified pin until the new run passes.
