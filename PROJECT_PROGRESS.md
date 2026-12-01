# ZEROVANT platform upgrade

This is the handoff record for the upgrade on the dedicated development branch. The published main branch and its local dashboard remain the baseline until an explicit release.

## Baseline

- Starting commit `45bdabb`. Windows Python 3.11.9 passed 320 tests in 33.30s. Ruff reported `All checks passed!`.
- The existing engine already parses workflow YAML, implements 30 rules and 10 chain types, scores risk, suggests fixes, renders graphs, stores scan history and supports local and GitHub ingestion. Preserve those paths, tests and data formats.
- The existing API trusts the operator. One database, a process-wide GitHub PAT and a server-wide webhook allowlist cannot provide multi-user repository authorization.
- The baseline had no repository-wide license file. The owner subsequently approved MIT licensing for original ZEROVANT code they have the right to license.

## Roadmap checkpoint

The owner-supplied roadmap is the authority for phase numbering. The earlier platform milestone numbers below predate it. Public hosting remains deferred until roadmap Phase 11 and separate owner authorization.

| Roadmap phase | State | Evidence |
| --- | --- | --- |
| 0. Permanent instructions | Complete | [AGENTS.md](AGENTS.md) records the roadmap, preservation requirements and zero-expenditure limits. |
| 1. Existing project audit | Verified and refreshed | [Current architecture](docs/CURRENT_ARCHITECTURE.md), [readiness](docs/PRODUCTION_READINESS.md) and [test report](docs/TEST_REPORT.md). The refresh fixed successful-looking results from empty or invalid scan sources. |
| 2. Zero-cost architecture | Refreshed and verified locally | [Architecture and recovery](docs/ZERO_COST_ARCHITECTURE.md) compares provider limits and defines guest, authenticated, monitoring and deployment paths. |
| 3. PostgreSQL and private user records | Implemented and tested locally | Hosted Flask uses PostgreSQL for accounts, tenant-scoped API queries, scans and monitoring. [Database design](docs/DATABASE_ARCHITECTURE.md) · [Isolation](docs/TENANT_ISOLATION.md) · [Migration](docs/DATABASE_MIGRATION.md) |
| 4. GitHub and Google authentication | Implemented and verified locally | [Authentication architecture](docs/AUTHENTICATION_ARCHITECTURE.md) · [External setup](docs/OAUTH_SETUP.md) · [Identity security](docs/IDENTITY_SECURITY.md). Live provider verification is pending account configuration and authorization. |
| 5. GitHub App integration | Read-only installation access verified live | [Architecture](docs/GITHUB_APP_ARCHITECTURE.md) · [Setup](docs/GITHUB_APP_SETUP.md) · [Security](docs/GITHUB_APP_SECURITY.md). One installed repository and denial for an excluded private repository verified. Webhook delivery is disabled. |
| 6. Continuous monitoring | Implemented and verified locally | [Monitoring](docs/CONTINUOUS_MONITORING.md) · [Webhooks](docs/WEBHOOK_PROCESSING.md) · [Jobs](docs/BACKGROUND_JOBS.md). Live delivery and private App access depend on external verification. |
| 7. Reusable GitHub Action | Verified locally with a live GitHub API read | [Integration guide](docs/GITHUB_ACTION_INTEGRATION.md) · [Distributed scanning](docs/DISTRIBUTED_SCANNING.md). Publication and a GitHub-hosted run remain pending. |
| 8. Automated remediation | Validated plans and approval verified locally | [Remediation](docs/AUTOMATED_REMEDIATION.md) · [Security](docs/REMEDIATION_SECURITY.md) · [Completion report](docs/reports/phase_08_automated_remediation.md). Draft PR execution uses a controlled writer. Live writes remain disabled. |
| 9. Professional dashboard and platform integration | Implemented and verified locally | [Dashboard](docs/DASHBOARD.md) · [Local launcher](docs/LOCAL_PLATFORM.md) · [Phase 9 report](docs/reports/phase_09_dashboard_ux.md). Live provider configuration and publication remain deferred. |
| 10. Security review | Verified locally, conditionally ready | [Assessment](docs/SECURITY_ASSESSMENT.md) · [Readiness and gates](docs/DEPLOYMENT_READINESS.md) · [Phase 10 report](docs/reports/phase_10_security_assessment.md). Phase 11 requires explicit authorization. |
| 11. Public activation | In progress | Both Supabase Free projects exist in Frankfurt. Live PostgreSQL migrations and restricted runtime readiness passed over verified TLS. The local production image builds with pinned and hash-verified dependencies. [Production configuration](docs/PRODUCTION_CONFIGURATION.md) · [Remaining release gates](docs/DEPLOYMENT_READINESS.md#phase-11-checkpoint) |
| 12. Maintenance | Deferred | Begins after Phase 11 and separate owner authorization. |

## Earlier platform milestones

| Phase | State | Scope and release evidence |
| --- | --- | --- |
| 1. Identities and isolated workspaces | Verified on the development branch | Separate opt-in hosted mode, operator-provisioned accounts, revocable sessions, exact-origin protection, public-only GitHub reads and a separate scan database per account. See [hosted mode](docs/hosted_mode.md). |
| 2. Monitoring and remediation tracking | Verified on the development branch | The hosted monitor worker checks public default branches. Durable leases and commit-bound scans support retry and two-scan remediation comparisons. See [monitoring](docs/monitoring.md). |
| Repository licensing | Verified on the development branch | The original code uses MIT. A built and installed wheel exposed `License-Expression: MIT` and carried the license, third-party notices, and vendor assets. |
| 3. Signed monitoring automation | Verified on the development branch | Signed allowlisted public pushes advance matching monitors. A separate signed worker checks one due monitor. Hosted private access remains disabled until an installation and revocation boundary is verified. See [automation](docs/monitoring_automation.md). |

## Decisions

- The existing `local` mode keeps its database, CLI, local files where explicitly configured, PAT and signed webhook. It remains on loopback by default.
- `hosted` requires an HTTPS origin. Its independent SQLite setup uses a private data directory. The PostgreSQL setup requires a restricted runtime connection and current migrations. The operator provisions a personal workspace, and persistent identity references can map a verified provider subject to a membership.
- Hosted mode begins with public repository ingestion and pasted YAML. It blocks the local filesystem, process-wide GitHub credentials and the legacy shared webhook. Host authentication and existing data safety checks apply independently.
- Findings and remediation remain static. The dashboard can record a validated plan and owner approval. Scans never run repository code or require a paid inference service.
- The owner's maximum authorised cost is zero. No paid plans, optional overages, payment details, paid CI execution or domain purchases.

## Phase 1 verification

- `python -m pytest -q --tb=short` reported `333 passed in 44.80s` on Windows, including the existing Chromium tests. `python -m ruff check` reported `All checks passed!`.
- An HTTPS Chromium smoke test reached sign-in, submitted pasted YAML (`201`), opened findings and signed out with no browser console errors.
- The workflow self-audit completed at `0.0/100`. The hosted regression tests cover account lifecycle, exact origin and HTTPS, legacy integration denial, and cross-account scan, repository, history and comparison isolation.

## Phase 2 verification

- `python -m pytest -q --tb=short` reported `341 passed in 48.76s`. Ruff passed, and the workflow self-audit remained `0.0/100`.
- Four concurrent claims acquired one lease. Restart, expired-lease recovery and a retry after scan persistence were exercised without a duplicate scan. Account-scoped controls and malformed-input behavior are covered in `tests/test_monitoring.py`.
- The worker made anonymous requests to the live public ZEROVANT repository and stored one scan at `45bdabb0e748c784898fbeb50b0c4f2a0d6aae90` with zero findings. Chromium created, paused and removed a monitor and opened the exact pair of scan results from two controlled fixture commits.

## Licensing verification

- `python -m pytest -q --tb=short` reported `341 passed in 48.15s` and Ruff passed. Git confirmed no vendor JS or font changes.
- Built and installed `zerovant-1.0.0-py3-none-any.whl` in scratch. Its package metadata reported `License-Expression: MIT`. The wheel contained notices and served the dashboard, SQLite stats and a bundled chart asset.

## Phase 3 verification

- `python -m pytest -q --tb=short` reported `345 passed in 53.06s`. Ruff passed. Both the repository's workflow and the inactive scheduler example passed the ZEROVANT self-audit at `0.0/100`.
- The standard-library scheduler sender returned `Monitor worker HTTP 200` over a local TLS endpoint and caused a live anonymous scan of the public ZEROVANT commit. Regression tests cover raw-byte signatures, private repository denial, isolation, capacity input limits, replay, and persisted scheduler cooldown.
- The example workflow is deliberately outside `.github/workflows`. No live webhook or scheduled runner is activated.

## Roadmap Phase 2 verification

- Refresh after the Phase 1 audit at `9bed0e8`. The Windows baseline reported `360 passed, 1 skipped in 52.16s`. The updated suite reported `362 passed, 1 skipped in 51.27s`, including all 14 Chromium tests. The PostgreSQL module was skipped on Windows without configured disposable connections. A dedicated PostgreSQL 17.12 run reported `7 passed in 1.41s`.
- Ruff reported `All checks passed!`. The workflow self-audit returned `0.0/100`. Compose validation passed. A Podman rebuild ran as UID 10001 and retained a real scan across restart. Gunicorn rejected the spoofed scheme with HTTP 400 and served readiness over locally verified TLS with HTTP 200.
- Render Free with Supabase Free is the first bounded pilot candidate. Neon is a database alternative. PythonAnywhere needs outbound and auth verification, and Hugging Face Docker Spaces currently require a paid plan. No providers were provisioned. Public activation, OAuth consent, App registration and ingress validation are deferred to the roadmap gates.

### Earlier local staging verification

- `python -m pytest -q --tb=short` reported `352 passed in 56.16s`. Ruff passed, the workflow self-audit remained `0.0/100`, and `docker compose config --quiet` validated the Compose configuration.
- Podman built the Dockerfile and ran the image as UID 10001. A fresh process on the same local volume reported `Retained 1 scan across container restart` after readiness and a scan.
- Gunicorn 27.0.1 passed configuration checks, an HTTP liveness check and a scan. Hosted staging rejected an untrusted forwarded scheme with HTTP 400 and returned HTTP 200 over verified local TLS.
- Hosted operations tests verified SQLite page-limit rollback, account and request limits, generic readiness failures, and backup and restore with scan and monitor records intact and previous sessions revoked.

## Roadmap Phase 3 foundation verification

- The Windows suite reported `352 passed, 1 skipped in 56.17s`. The skip is the PostgreSQL module when the disposable database URLs are absent. Ruff passed and the workflow self-audit remained `0.0/100`.
- The separate Linux integration suite ran against disposable PostgreSQL 17.12 and reported `5 passed in 1.07s`. It exercised Alembic upgrade, downgrade and upgrade, legitimate and denied membership, database-enforced cross-tenant access denial, viewer write denial, concurrent writes, and atomic SQLite import of existing scan IDs and fingerprints.
- At this checkpoint, regular Flask and CLI scans used SQLite. Hosted PostgreSQL, cloud database activation and live OAuth or App integration remained pending.

## Roadmap Phase 3 scan persistence verification

- The full Windows suite reported `352 passed, 1 skipped in 56.48s`. Ruff passed and the self-audit stayed `0.0/100`. The Windows run intentionally excluded the optional database-dependent module, which ran separately below.
- The local PostgreSQL 17.12 integration suite reported `7 passed in 1.29s`. It exercised two real scanner writes, the existing findings and comparison contract, paginated history, cross-account denial and concurrent creation of the same repository.
- This checkpoint exercised the PostgreSQL adapter through the real `run_scan` pipeline. Hosted PostgreSQL control-plane integration followed in the work below.

## Roadmap Phase 3 hosted integration

- Added a control-plane revision on top of the existing scan schema. It keeps scan records and IDs through upgrade and supports a clean, repeatable migration. The restricted web and worker runtime uses the same PostgreSQL repository and bounded pool.
- Server-side session resolution selects the workspace. The application checks active membership and PostgreSQL enforces row-level policies. Transactional quotas, audit entries and a leased monitor schedule protect writes. The hosted guest endpoint supports public GitHub and pasted YAML with no retained records.
- Before edits, the full suite reported `362 passed, 1 skipped in 53.78s`. After the changes, it reported `363 passed, 1 skipped in 53.99s`, including 14 Chromium tests. The PostgreSQL module ran separately against disposable PostgreSQL 17.12 and reported `13 passed in 6.53s`. Ruff passed, Compose config validated, and the workflow self-audit returned `0.0/100`.
- Podman ran the Dockerfile image as UID 10001 in both modes. The local image retained one SQLite scan across restart. Hosted PostgreSQL gave HTTP 200 readiness over verified local TLS, migrated with a non-superuser schema owner, and retained an authenticated session and identical scan across restart.
- The hosted application supports operator-managed test accounts and can resolve a provider-verified issuer and subject. OAuth, GitHub App enrollment, private hosted repository scans, automated remediation PRs, cloud provisioning and public deployment remain deferred.

## Deferred external verification

- [PythonAnywhere Free](https://help.pythonanywhere.com/pages/FreeAccountsFeatures/) is a candidate for a small pilot. Its current free tier has a worker and disk limits, restricted internet access, and monthly app expiry. New free accounts lack provider scheduled tasks. Test outbound GitHub requests, persistence and actual resource use before relying on it. [Scheduled tasks](https://help.pythonanywhere.com/pages/ScheduledTasks/) · [Free account internet access](https://help.pythonanywhere.com/pages/403ForbiddenError/)
- The public pilot is deferred by the owner until roadmap Phase 11. External provider limits, ingress, retention and recovery must be verified on the approved free service at that point. No host account was created or billed.
- A live GitHub App integration will need owner registration and a narrowly scoped installation. The operator must inject secrets through the hosting environment or equivalent private mechanism.

## Roadmap Phase 4 authentication

- Reused PostgreSQL users, memberships and durable session records. Supabase OAuth exchanges happen on the server. Locally verified callbacks create or recognize tenant users, enforce one-use browser state, rotate sessions and preserve existing role checks.
- Use one Supabase Auth project per enabled provider to isolate upstream email linking. ZEROVANT keys identities on the verified issuer and upstream subject. Linking requires recent sign-in and a new provider callback bound to the existing session.
- Guests use the existing bounded scanner through a new page for public GitHub repositories and pasted YAML. Profiles, workspace selection, revocation and application account deletion stay inside the PostgreSQL authorization boundary.
- The baseline reported `363 passed, 1 skipped in 60.05s`. Final verification reported `379 passed, 1 skipped in 53.99s`, including 16 Chromium checks and 14 tests using locally signed JWTs or controlled transport failures. The skipped module ran against disposable PostgreSQL 17.12 and reported `19 passed in 10.56s`. Ruff passed, Compose validated, and the workflow self-audit returned `0.0/100`.
- The Dockerfile image ran locally through Podman. SQLite and PostgreSQL scans survived restarts. The hosted image passed HTTPS readiness and rendered both configured OAuth buttons with test values. Chromium separately followed the GitHub navigation to an intercepted provider while retaining the self-only CSP and exercised guest findings and remediation on local TLS.
- No external Auth projects or OAuth apps were created. Live consent, projects and client registration, redirect behavior, key rotation and provider-side session termination require external verification. Public hosting remains deferred to Phase 11. Phase 5 was not started.

## Free-tier decision and external setup plan

- Supabase Free permits two active projects. Use one project for GitHub Auth and the ZEROVANT database, and the second for Google Auth. The second project's incidental PostgreSQL allocation needs no application schema. A separate third project would exceed the allowance. Keep distinct authentication projects for provider identity isolation. [Supabase pricing](https://supabase.com/pricing)
- At review, Free listed 500 MB per database, 50,000 monthly active Auth users, 5 GB egress and 5 GB cached egress, and a pause after a week of inactivity. These caps, absent automatic backups, owner account eligibility, use by unrelated projects, provider pause recovery, and the application's retention policy remain launch checks. Local testing avoids all of those dependencies.
- Real GitHub and Google OAuth do not gate Phase 5. The App ownership flow runs separately from account sign-in, and disposable PostgreSQL plus controlled providers exercise the authorization boundary. Live consent, exact callbacks, project separation, JWT rotation, environment secrets, managed database role grants and TLS, and provider logout remain deployment verification requirements.
- Once authorized, use the owner's existing GitHub and Google accounts and automate provider setup with available tools. The owner handles only required sign-in, approvals, consent, or account verification. Use the [OAuth setup](docs/OAUTH_SETUP.md) and [App setup](docs/GITHUB_APP_SETUP.md) instructions. Do not enable payment methods or paid services. Public activation remains deferred to Phase 11.

## Roadmap Phase 5 GitHub App

- Added read-only GitHub App repository management, separate from GitHub and Google sign-in. The existing scanner reads verified repositories at an exact commit SHA. Signed lifecycle events connect revocation to the existing PostgreSQL workspace and scan policies.
- The baseline reported `379 passed, 1 skipped in 59.23s`. The final suite reported `390 passed, 1 skipped in 61.78s`, including 17 Chromium checks. The PostgreSQL module ran separately against disposable PostgreSQL 17.12 and reported `20 passed in 13.35s`. Ruff passed, the Compose config validated, and the workflow self-audit returned `0.0/100`.
- The Dockerfile image passed local SQLite and PostgreSQL smoke tests under Podman, including persistence across a container restart and hosted HTTPS readiness. With the App enabled, the non-root image loaded a generated test key from a restricted secret mount and served the authenticated connections page.
- GitHub confirmed registration of the private **ZEROVANT Security** App and accepted installation with only `amarnath-a-ai/ZEROVANT` selected. Metadata and Contents are read-only. Organization and account permissions are empty. Webhook delivery is disabled. The GitHub-side acceptance is separate from application access verification.
- At the Phase 6 checkpoint, Edge had blocked the first key download. The owner authorized independent monitoring work. The replacement key and live verification results are recorded below. Organization consent, live OAuth and live webhook delivery remain separate launch checks.

## Roadmap Phase 6 monitoring

- Extended the PostgreSQL monitor lease and existing signed scheduler. Connected public or private App repositories get durable exact-commit push jobs. Polling reconciles missed events. Sorted workflow paths and contents distinguish unchanged commits from additions, edits, renames and removals.
- Added one workspace lease at a time, bounded event retries and queue capacity, rate-limit and quota deferral, role and installation rechecks, and dashboard summaries of risk, findings lifecycle and retry activity. The standalone and SQLite paths remain available.
- Baseline Windows suite reported `390 passed, 1 skipped in 56.56s`. Final Windows suite reported `393 passed, 1 skipped in 62.55s`. The PostgreSQL module passed separately with `23 passed in 17.38s` using disposable PostgreSQL 17.12. The standalone Chromium suite reported `17 passed in 36.27s`. Ruff and Compose configuration passed. Repository workflow self-audit returned `0.0/100`.
- Podman verified UID 10001, SQLite scan persistence across restart, PostgreSQL HTTPS readiness and persistence, and the GitHub App connection page using a protected test key mount. These are local tests, with controlled upstream fixtures.
- No live webhook, scheduler, account or permission was enabled. The pilot remains Metadata Read and Contents Read. PR events and Check Runs require separate approval. Default-branch polling recovers the latest posture when an event is missed and can skip intermediate commits. Total expenditure remains zero. Public hosting is deferred to Phase 11.

## Technical development report

- The [Markdown report](docs/reports/ZEROVANT_Technical_Development_Report.md) and [PDF](docs/reports/ZEROVANT_Technical_Development_Report.pdf) describe the original auditor, the current platform, measured results and remaining roadmap gates.
- Windows verification for the report baseline returned `390 passed, 1 skipped in 66.76s`. The skipped PostgreSQL module has the separate Phase 5 result above.
- Phase 6 updated both report formats and added a [concise completion report](docs/reports/phase_06_continuous_monitoring.md).

## Phase 5 and 6 live GitHub App verification

- Imported the replacement PEM into the protected local credential store outside Git and verified the file ACL. Compared its public fingerprint to GitHub's newer key entry. The earlier unused key remains pending action-time deletion approval.
- Authenticated with the App JWT and verified the personal owner, selected-repository mode and sole repository `amarnath-a-ai/ZEROVANT`. The minted token granted exactly Metadata Read and Contents Read and had 3,598 seconds remaining when checked. Expired-token rejection remains covered by controlled tests.
- At commit `45bdabb0e748c784898fbeb50b0c4f2a0d6aae90`, the scoped read returned one workflow and the scan reported zero findings, zero chains and 0.00 risk. GitHub refused to mint a token for an unselected repository and returned HTTP 404 for metadata of a separately confirmed excluded private repository. No attempt was made to retrieve its workflow contents.
- No additional App permission, OAuth registration, repository installation, hosting or webhook delivery was enabled. Organization enrollment, managed hosting, live browser sign-in and event delivery remain separate verification items.

## Roadmap Phase 7 reusable GitHub Action

- `fb6b41c` adds a Linux x64 composite, hash-pinned Python wheel dependencies and a fixed-host Git object reader. The CLI, Flask pipeline and Action use one analysis implementation.
- The Action audits the caller's push, pull request, manual dispatch or scheduled commit. It retrieves only workflow blobs, avoids checkout and publishes no artifacts or hosted results by default. Optional risk and severity gates preserve runner-local JSON, Markdown and SARIF.
- The final Windows suite reported `436 passed, 1 skipped in 63.69s`, including 43 new Action cases. The separate PostgreSQL 17.12 suite reported `23 passed in 17.59s`. Chromium reported `17 passed in 34.99s`, and Ruff and Compose passed. Podman verified the local and hosted images, persistence, TLS readiness and the protected test key mount.
- The actual composite Bash steps and lock ran in a controlled Linux runner simulation against the authorized live Git API. One workflow at the pinned commit generated three reports and a 0.00 score. No GitHub-hosted run was started. The repository self-audit reported 0.0/100. The inactive consumer example reported 36.0/100 with one Medium finding for calling an externally published Action.
- No publication, push, public hosting, new permissions or paid services were activated. Hosted uploads remain deferred. The complete Markdown and PDF reports and the [Phase 7 completion report](docs/reports/phase_07_github_action.md) contain the detailed evidence.

## Development access policy and activity review

- Recorded the owner's workspace, system, credential, external-action and ₹0 spending limits in `AGENTS.md`. Routine local development and non-destructive verification remain authorized. External publication, deployments, permission changes and credential lifecycle actions require explicit owner approval.
- Reviewed the recorded ZEROVANT activity, worktree and reachable Git history, remote refs, and authorized credential file metadata. The initial worktree was clean at `069c6ab`. Remote `main` still points to the recorded pre-upgrade revision and the development branch was absent from the queried remote refs. The credential-pattern review found four matches in redaction tests and no evidence of live credentials in the checked Git material.
- The active App credential directory and files have access rules for the current Windows user alone. The original PEM download is an identical copy with a broader ACL. Two setup helpers were still listening on loopback after verification. They were left in place for this non-destructive review. The previous browser trace also showed an excluded private repository's label during verification. Its contents were never requested and its identity is omitted here.
- Available records showed the owner-authorized private one-repository App installation and read-only checks. The audit made no account or credential changes. The subsequent owner-authorized cleanup is recorded below.
- The Windows suite reported `436 passed, 1 skipped in 56.13s`. The disposable PostgreSQL module was skipped in this run because the test connections were absent. Ruff passed. The updated 24-page PDF opened and the audit page was checked visually.

## Authorized signing-key cleanup

- Verified that the protected, user-only private key matched the newer registered public fingerprint and authenticated successfully. Removed the confirmed byte-identical Downloads duplicate and verified that the protected copy remained. No forensic erasure was verified.
- Verified the two App setup helpers by their exact local script paths, executable and loopback listeners. Stopped both helpers and confirmed that both listeners closed.
- Revoked the confirmed older unused GitHub signing key with the owner's approval. Verified that the only remaining registered key matched the protected newer key.
- Repeated live App authentication and installation token generation. GitHub returned the authorized selected repository and exactly Metadata Read and Contents Read. Minting for an excluded repository was denied. The same pinned public commit returned one workflow, zero findings, zero chains and 0.00 risk before and after cleanup. Webhook delivery stayed disabled.

## Roadmap Phase 8 automated remediation

- Source revision `4f5759c` adds validated literal edits for missing job timeouts and checkout credential persistence. The validator requires ordinary GitHub Actions structure and compares the complete pinned workflow snapshot before and after. It rejects an unresolved target, new findings, unrelated resolved findings and increased risk.
- PostgreSQL stores a bounded tenant-scoped record without raw workflow text. Owner approval is separate from preview, runs under the existing session and workspace authorization, and regenerates the plan before approval. The draft PR workflow uses a controlled writer with explicit authorization, duplicate handling and conditional cleanup. GitHub repository writes remain disabled.
- Windows reported `458 passed, 1 skipped in 62.56s`. The skipped PostgreSQL module separately reported `24 passed in 21.57s` on disposable PostgreSQL 17.12. Chromium reported `18 passed in 37.44s` and targeted remediation tests reported `21 passed in 0.17s`. Ruff, Compose validation, Podman smoke checks and workflow self-audit passed. The audit reported 0.0/100.
- [Technical report source](docs/reports/ZEROVANT_Technical_Development_Report.md) · [PDF](docs/reports/ZEROVANT_Technical_Development_Report.pdf) · [Phase 8 verification and limits](docs/reports/phase_08_automated_remediation.md). Expenditure was ₹0.

## Roadmap Phase 9 platform UX

- `49cdd9a` integrates public and authenticated views on one canonical HTTPS origin. The protected workspace and exports use the existing session and repository authorization. The Windows launcher uses the checkout's `.venv`, retains the PostgreSQL volume and uses the protected local store. Standalone SQLite remains optional.
- The overview shows real scan data, monitor changes and queued owner approvals. History includes commit identifiers, workflow changes derived from content digests, and bounded recurrence. Legacy scans report uncertainty when a digest is missing. The dashboard keeps its original visual identity.
- The full suite reported `462 passed, 1 skipped in 63.54s`. Disposable PostgreSQL separately reported `24 passed in 27.54s` and Chromium reported `18 passed in 35.77s`. Ruff, Compose, Podman and the workflow self-audit passed. Local stop and restart preserved the data volume.
- Public deployment, live provider callbacks and authorized webhook delivery remain deferred. The GitHub App remains Metadata Read and Contents Read. No external configuration changed and expenditure was ₹0. [Screenshots and verification](docs/reports/phase_09_dashboard_ux.md)

## Roadmap Phase 10 security assessment

- `3c03ab4` adds stricter YAML and GitHub listing checks, bounded local inputs and saved findings, redaction, safer suggestions, stable unique scan IDs, exact hosted browser origin and fixed packaging tools. The UI and risk formulas remain unchanged.
- Full Windows pytest returned `470 passed, 1 skipped in 60.53s`. The separately run PostgreSQL module returned `24 passed in 27.07s`. Chromium returned `18 passed in 35.53s` and overlaps the Windows count. Ruff, Compose, Podman, restart and workflow self-audit passed. A disposable PostgreSQL dump and restore recovered a scan and its monitor.
- The 90-workflow reference rerun retained 89.04% precision, 100% recall and 94.20% F1 against author and tool-assisted labels. The structural panel rejected all four invalid cases and exposed one policy coverage difference. Windows pip-audit found zero known issues among 32 indexed packages after upgrades, with the local package skipped.
- [Performance](docs/PERFORMANCE_BENCHMARKS.md) · [Accuracy](docs/SCANNER_ACCURACY.md) · [Privacy draft](docs/PRIVACY_AND_DATA_RETENTION.md) · [Threat model](docs/THREAT_MODEL.md). A limited beta remains conditional on approved deployment, managed recovery, HTTPS, rate controls, live OAuth and production artifact verification. No provider settings, App grants or billing changed. Expenditure was ₹0.
