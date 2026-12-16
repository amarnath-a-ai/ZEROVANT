# Changelog

## Local research candidate

- Add opt-in static evidence for bounded command-file and artifact provenance patterns.

- Add an optional SBOM path discrepancy check for documented adjacent action pairs.
- Record two unseen cross-step advisory misses and the academic citation review.

- Add bounded cross-step provenance to R004.
- Record reproducible holdout, baseline, comparative and performance evidence.

## 1.2.1 candidate

- Detect untrusted event data interpolated back into script source through a known environment binding. Recognize pull request merge refs in checkout and use job and step guards to exclude unreachable checkout paths.
- Measure accuracy against paired public advisory snapshots and retain the original reference benchmark. See `docs/reports/advisory_accuracy_release.md`.
- Include the local permission evidence and contextual detection changes listed under Next patch.

## 1.2.0 prerelease (2026-12-16)

- Pin the container's libc6 and libc-bin security update to 2.41-12+deb13u6; application code and release wheel/extension contents are unchanged.
- Prepare app-only authentication for bounded public GitHub REST scans, with the dedicated quota confirmed locally.
- Add opt-in, in-popup extension scans and compact findings for the combined public scanner candidate.

- Add an ephemeral guest security overview, severity and workflow filters, and verified GitHub Release download links in Developer Tools.
- Support one explicitly selected workflow at a pinned commit in repository-enabled guest environments and carry the optional selection through the extension handoff.
- Prepare a stateless public repository pilot with a shared scan limit, bounded GitHub traffic and upstream cooldown. The hosted trial rolled back after GitHub rate limiting. Local diagnostics distinguish the application budget from upstream throttling and cooldown.
- Include the guest-form initialization fix merged after 1.1.0 and add branded Manifest V3 icons. The published v1.1.0 assets retain their original source.

## Next patch

- Resolve event reachability, permission overrides, credential bindings, shell option order and action identity in existing detection rules.

- Narrow confirmed contextual OIDC and artifact-consumer false positives without changing the 32-rule inventory, ten attack-chain definitions or frozen benchmark labels. The separate local patch is not part of immutable v1.2.0.

## 1.1.0 prerelease candidate

- Add commit-pinned guest source links and ephemeral reports.
- Install a standalone CLI with Markdown reports and shared CI policy thresholds.
- Add a minimal-permission extension with public and local scanner handoff.

## Unreleased — Integrated Phase A (2026-12-03)

- Expand R005 and scoped output redaction; add contextual TLS and world-writable chmod checks (32 total).
- Correct OIDC overrides, checkout/download contexts, chain IDs, duplicate scoring and fail-closed rule errors. Preserve legacy interfaces and add internal result schema.
- Add author-labelled gap benchmarks, privacy/parity regressions and measured performance evidence. See docs/reports/phase_a_security_engine.md for limitations, 780 unique passing tests and review gate. No deployment.

## Revised Phase A · Investigation checkpoint

- Expand existing cross-interface parity checks to the synthetic corpus and hosted guest route, including malformed-input rejection.
- Record the revised A–F priorities and bounded live/local latency observations; preserve current production and authentication gates.


## Roadmap Phase 11 · Public YAML-only preview

- Serve the existing landing page and in-memory YAML scanner on Render Free with risk scores, findings, attack-path diagrams and suggested fixes.
- Limit the public route set and apply exact host and origin checks and shared request budgets. Workspace, authentication, repository ingestion and monitoring routes stay disabled.

## Roadmap Phase 10 · Security assessment

- Reject incomplete workflow listings and ambiguous YAML. Bound expanded scalar processing, local input and saved results.
- Redact recognized secrets at scan storage and read boundaries. Suppress secret-bearing suggestions and preserve unique finding IDs within a scan.
- Require the configured hosted browser origin and update launcher, CI and image bootstrap dependencies. Add measured accuracy, performance and recovery evidence.

## Roadmap Phase 9 · Unified platform

- Unified the existing ZEROVANT landing, guest scan, provider sign-in, onboarding, and workspace on one canonical origin. Added a loopback-only Windows launcher and retained standalone mode.
- Integrated workspace activity and pending remediation, repository filters, historical finding status, commit details, workflow changes, and authorized scan and validation downloads.
- Preserved the original glass design, chart and graph libraries, read-only GitHub permissions, OAuth verification and PostgreSQL tenant authorization.

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Validated remediation

- Added pinned-snapshot validation for missing job timeouts and checkout credential persistence.
- Added tenant-scoped preview evidence and local owner approval. Draft PR creation and recovery are exercised with controlled fixtures. The GitHub App remains read-only.

### Reusable GitHub Action

- Added a Linux composite Action that reads exact-commit workflow blobs, shares the CLI and API analysis engine and applies optional risk and severity gates.
- Added JSON, Markdown and SARIF output plus the GitHub job summary. The release example uses a full commit pin and read-only access. Publishing and hosted report intake remain deferred.
- Verified the new protected GitHub App key, live installation scope, token expiry metadata and exact-commit scanning. GitHub denied access to an excluded private repository.

### Continuous workflow monitoring

- Added PostgreSQL monitoring for connected GitHub App repositories, exact-commit push jobs, scheduled default-branch reconciliation and changed-workflow detection.
- Added leased retries, quota deferral, commit-scoped storage and tenant-isolated monitoring history, with dashboard controls and posture summaries.
- Verified the implementation locally. The App remains private and read-only with live webhook delivery disabled.

### GitHub App repository access

- Added separate GitHub App authorization, selected repository grants, read-only manual scans at a full commit SHA, and signed removal handling backed by PostgreSQL tenant policies.
- Added a hosted connections page, workspace revocation, and conditional configuration. Existing local and guest scanning remain available.

### Hosted authentication

- Added server-side Supabase social PKCE for GitHub and Google with local JWT signature verification, browser-bound callbacks, and revocable PostgreSQL sessions.
- Added first-sign-in workspaces, explicit provider linking, profile and workspace selection, account deletion, and a guest scan page with temporary results.

### Hosted platform foundation

- Integrated PostgreSQL with hosted sign-in, private dashboards, scan history, quotas, and scheduled monitoring. Kept standalone and hosted SQLite paths. Hosted PostgreSQL validates the runtime role, TLS configuration and schema at startup.
- Added a provider-neutral identity mapping, workspace audit events and an anonymous scan endpoint with request-only results.
- Documented the zero-cost cloud design and deployment gates. Invalid Gunicorn proxy settings report the setting name without exposing its value.
- Reject empty, malformed and partially malformed workflow sources before writing scan history. API and signed legacy webhook callers receive HTTP 422.
- Added the optional PostgreSQL tenant schema, forced row-level policies and atomic SQLite scan import.
- Verified that the existing scanner can write, retrieve and compare scans through a restricted PostgreSQL repository without changing the normal Flask or CLI entry points.
- Added local Gunicorn and Compose staging, SQLite readiness and recovery commands, and hosted account, storage and scan limits. Public hosting remains deferred.
- Completed the roadmap baseline audit and verified file-backed SQLite scan and history reads after a Flask restart.
- Added opt-in signed public push scheduling and a signed, replay-protected monitor worker callback with an inactive public-runner example.
- Applied the approved MIT license to original ZEROVANT code and recorded its SPDX package expression and third-party notices.
- Added workspace-scoped public repository monitoring with a bounded worker, crash recovery, commit-pinned scans and direct links to remediation comparisons.
- Added opt-in HTTPS hosted mode with operator-provisioned accounts, revocable sessions and separate SQLite workspaces. Hosted access uses public GitHub scans or pasted YAML.
- Retained the local CLI and dashboard while preventing hosted accounts from accessing local paths, the legacy shared webhook, or the server's GitHub PAT.

### UI follow-up

- Added the ZEROVANT project guide in Markdown and PDF with demo screenshots, tested Windows commands, a GitHub integration matrix and measured results.

- Matched the supplied dashboard reference with a 12-column overview, scrollable findings explorer, a three-column real attack graph and separate suggested-fix panels.

- Ported the supplied landing design and connected it to the real app routes, engine counts, and saved theme.

- Kept the local template synchronized with its static assets and isolated dashboard screen startup so a failing screen cannot disable navigation.
- Added inline finding details and sorting, copy controls for suggested snippets and unified patches, and scan history links and comparison guards.
- Added Chromium interaction and CSP checks to development requirements and CI.

### Phase 12

- Reworked landing and workspace chrome with a CSS glass crystal, system-aware light/dark themes, three accents, and bundled Inter.
- Used stored scan data for overview and analytics, added a graph/list view with computed path statistics, and presented only supported scan sources and copyable remediation suggestions.
- Verified local assets, strict CSP, and theme tokens with frontend regression tests.

### Phase 11

- Added a reproducible, anonymous public workflow study and offline SQLite replay. The measured run scored 54 repositories and 843 workflows from 60 attempted listings.
- Added a 40-finding, non-independent source review with per-rule sample sizes, verdicts and inspected line ranges.
- Added optional OSV advisory metadata for action findings in CLI JSON. Advisory lookups are off by default and do not affect scoring.

### Phase 10

- Read the GitHub PAT from server configuration. Require HMAC verification for all webhook events and deduplicate signed scan bodies in SQLite.
- Restrict GitHub destinations and redirects, put limits on outbound and YAML processing, enforce trusted Host values, and omit request content from logs.
- Escape dashboard data, validate repository links, strengthen CSP, and make external explanation enrichment opt-in.
- Pin direct dependencies and CI actions. Run pytest, Ruff and the workflow self-audit in CI.
- Add the ten-chain local demo, Windows and POSIX entry points, and the security review, usage and viva guides.

### Phase 9 benchmark corrections

- Report precision, recall and F1 by cohort and add a shared-rule recall view.
- Record 190 manually reviewed additions and retire four stale real-world SHA-pinning labels with source references.
- Count each Zizmor diagnostic once. Report qualitative differences, measured timing and the full real-world diagnostic comparison. Poutine was not run.

## [0.5.0] - 2026-11-16

### Phase 3: Attack Chain Correlation Engine
#### Added
- Declarative, data-driven Attack Chain Correlation Engine in `app/correlation/chains.py`:
  - 10 composite attack chains modeled (5 core + 5 extension):
    1. `pwn-request`: `pull_request_target` + untrusted PR head checkout (`R003`) + elevated write permissions / secrets (`R002`).
    2. `injection-to-exfil`: Script injection via untrusted event payloads (`R004`) + reachable secrets in job scope.
    3. `supply-chain-takeover`: Unpinned third-party action (`R001` + `R010`) + elevated repository write permissions.
    4. `deploy-blast-radius`: Unprotected deployment job lacking environment gates (`R008`) + long-lived cloud credentials (`R007`).
    5. `runner-persistence`: Persistent self-hosted runner (`R009`) executing untrusted pull request or issue workloads.
    6. `artifact-poisoning`: Privileged `workflow_run` downloading unverified fork artifacts (`workflow-run-untrusted-artifact`) in write context.
    7. `comment-trigger-takeover`: Issue/PR comment trigger lacking author authorization (`comment-trigger-no-auth`) + script execution / write tokens.
    8. `credential-persistence`: Checkout without `persist-credentials: false` (`persist-credentials`) followed by unpinned third-party actions or artifact leak.
    9. `cache-poisoning-escalation`: Shared dependency cache in release/deployment jobs (`cache-poisoning-risk`) vulnerable to upstream cache poisoning.
    10. `oidc-abuse`: Untrusted OIDC token minting (`oidc-write-untrusted` / `id-token: write`) paired with unpinned actions or untrusted triggers.
  - Data-driven `ChainDefinition` specifications and `JobContext` abstraction capturing permissions, triggers, secrets reachability, and runners.
  - Same-job scoping boundary preventing cross-job false correlations while inheriting workflow-level security contexts.
  - Multi-chain membership support allowing shared vulnerabilities (e.g. `R002`) to link across multiple distinct attack vectors.
  - Isolation of uncorrelated findings in `CorrelationResult.standalone_findings`.
- Attack Graph Generator and Cytoscape.js Export in `app/correlation/graph.py`:
  - Directed Acyclic Graph (DAG) construction representing attack stages: `trigger` -> `misconfiguration` -> `privilege` -> `impact`.
  - Schema-validated `to_cytoscape_elements()` export compatible with Cytoscape.js web visualization.
  - Strict graph integrity validator verifying edge source and target node existence.
  - Consolidated multi-chain graph generation (`AttackGraph.from_chains`).
- Extended CLI in `cli.py`:
  - Added discovered attack chains table output displaying chain IDs, chain types, jobs, and component findings.
  - Added `--chains` CLI option for structured JSON output including attack chain topologies.
- Comprehensive Test Suite in `tests/test_correlation.py`:
  - 8 rigorous tests covering all 10 positive chain fixtures, 10 negative near-miss fixtures, clean fixtures, multi-chain membership, standalone retention, Cytoscape schema validation, and ground-truth corpus consistency.
  - Total test count reached 102 passing tests with 100% pass rate.
- Comprehensive Documentation in `docs/attack_chains.md` covering threat narratives, node/edge templates, Cytoscape schema, scoping rules, and CSE viva defensibility.

## [0.4.0] - 2026-11-01

### Extension Phase 2B: 20 Extension Security Rules (30 Rules Total)
#### Added
- Implemented 20 extension static security rules across four functional batches:
  - **Batch A (Credential and Secret Handling)**:
    - `persist-credentials`: Flags `actions/checkout` lacking `persist-credentials: false` in jobs uploading artifacts or invoking third-party actions.
    - `secret-to-unpinned-action`: Flags passing secrets to third-party actions pinned to mutable tags or branches.
    - `overprovisioned-secrets`: Flags dynamic serialization or indexing of secret contexts (`toJSON(secrets)`, `secrets[var]`).
    - `artifact-leak`: Flags `actions/upload-artifact` targeting workspace root (`.`, `./`), `.git`, or `.env`.
    - `secrets-inherit`: Flags reusable workflow calls passing all repository secrets via `secrets: inherit`.
  - **Batch B (Untrusted Input and Trigger Abuse)**:
    - `github-env-injection`: Flags untrusted event context written directly into `$GITHUB_ENV`, `$GITHUB_PATH`, or `$GITHUB_OUTPUT`.
    - `workflow-run-untrusted-artifact`: Flags `workflow_run` workflows downloading untrusted artifacts from upstream runs without validation.
    - `comment-trigger-no-auth`: Flags `issue_comment` and `pull_request_review_comment` triggers lacking `author_association` authorization.
    - `dispatch-input-injection`: Flags workflow dispatch inputs interpolated directly into shell `run:` strings.
    - `bot-actor-spoofing`: Flags authorization checks relying solely on `github.actor == 'dependabot[bot]'` username matching.
  - **Batch C (Supply Chain and Execution Hygiene)**:
    - `unpinned-reusable-workflow`: Flags reusable workflow calls referenced by mutable branch or tag instead of 40-character commit SHA.
    - `unpinned-docker-image`: Flags container and service images referenced by mutable tags instead of sha256 digests.
    - `curl-pipe-shell`: Flags downloading remote scripts via curl/wget piped directly into shell interpreters.
    - `insecure-commands-enabled`: Flags enabling `ACTIONS_ALLOW_UNSECURE_COMMANDS: true` or using deprecated runner commands (`::set-env`, `::add-path`).
    - `cache-poisoning-risk`: Flags restoring `actions/cache` in privileged workflows with write permissions or release triggers.
  - **Batch D (OIDC, Permissions, and Reliability Hygiene)**:
    - `oidc-write-untrusted`: Flags granting `id-token: write` on untrusted triggers (`pull_request`, `issue_comment`).
    - `permissions-overbroad-job`: Flags jobs requesting write permissions while executing strictly read-only commands.
    - `continue-on-error-security-step`: Flags security scanner and signing steps configured with `continue-on-error: true`.
    - `missing-timeout`: Flags execution jobs that omit `timeout-minutes`, risking 6-hour runner starvation.
    - `known-vulnerable-action`: Flags action versions matching verified published security advisories (e.g. CVE-2025-30066 for `tj-actions/changed-files`).
- Curated Action Advisories Database in `app/data/action_advisories.json`.
- Standardized `build_finding` helper on `BaseRule` for consistent finding creation.
- Enhanced AST parser and workflow object model in `app/parser/`:
  - Captured `if_condition` and `if_line` on `Job` and `Step`.
  - Captured `container`, `container_image_line`, and `services` on `Job`.
  - Captured `continue_on_error` and `continue_on_error_line` on `Step`.
  - Captured `permission_lines` on `Workflow` and `Job`.
  - Captured `env_lines` on `Workflow`.
- Expanded CLI table formatter with severity summary breakdown (CRITICAL, HIGH, MEDIUM, LOW, INFO).
- Full test suite expansion: 95 passing tests with 0 failures, 100% precision and recall on synthetic benchmark corpus.

## [0.3.0] - 2026-11-01

### Phase 2: Vulnerability Detection Engine
#### Added
- Complete implementation of all 10 core static security rules in `app/rules/`:
  - `R001` (`UnpinnedActionRule`): Flags mutable tags and branches on actions and reusable workflow calls in favor of immutable commit SHAs.
  - `R002` (`ExcessivePermissionsRule`): Flags omitted permissions blocks (MEDIUM severity, defaults to write-all) and explicit `write-all` permissions (HIGH severity).
  - `R003` (`PrTargetCheckoutRule`): Flags dangerous checkout of untrusted pull request head commits under privileged `pull_request_target` workflows (CRITICAL severity).
  - `R004` (`ScriptInjectionRule`): Flags direct inline interpolation of untrusted GitHub event contexts inside shell `run:` commands (CRITICAL severity).
  - `R005` (`PlaintextSecretRule`): Flags hardcoded static secrets, API keys, and private keys while strictly preserving legitimate `${{ secrets.* }}` references (HIGH severity).
  - `R006` (`SecretInLogRule`): Flags steps that print, echo, or dump secret values into build logs (MEDIUM severity).
  - `R007` (`LongLivedCredentialsRule`): Flags static AWS access keys and cloud credentials in favor of OpenID Connect (OIDC) identity federation (MEDIUM severity).
  - `R008` (`DeployEnvironmentRule`): Flags deployment-like jobs lacking protected GitHub environment approval gates (MEDIUM severity).
  - `R009` (`SelfHostedRunnerRule`): Flags persistent self-hosted runners assigned to untrusted triggers (e.g. `pull_request`) (HIGH severity).
  - `R010` (`ThirdPartyActionRule`): Flags actions published by third-party owners outside verified vendor organizations (MEDIUM severity).
- Stable cryptographic finding fingerprint:
  - Formulated as `sha256(rule_id:file:job:step:evidence)[:16]`.
  - Fully immune to line number shifts or step reordering across commits.
- Support for reusable workflow caller jobs (`job.uses`):
  - Evaluates action ref pinning and third-party vendor risks at the job level.
  - Safely skips step-level and runner-level checks for caller jobs.
- CLI static scanner tool in `cli.py`:
  - Scans files, directories, or remote GitHub repositories.
  - Emits results in table, JSON, and SARIF formats.
  - Supports `--exit-code` for CI gate blocking on high/critical findings.
- Comprehensive test coverage in `tests/test_rules.py`:
  - 17 unit tests, negative tests, fingerprint stability tests, and CLI tests.
  - Ground-truth evaluation against benchmark dataset (Precision: 94.6%, Recall: 97.2%, F1-Score: 95.9%).
  - Total test suite now stands at 71 passing tests.

## [0.2.1] - 2026-11-01

### Phase 1: Hardening Follow-ups
#### Added
- Strict SSRF protection on GitHub client `download_url`:
  - Host must strictly equal `raw.githubusercontent.com` (HTTPS, standard port 443).
  - Explicitly rejects lookalike domains, credentials, non-standard ports, and metadata endpoints.
  - HTTP redirects (301, 302, 307, 308) during download are strictly blocked with `GitHubSSRFError`.
- Local loader path traversal defense:
  - Supports configurable `allowed_root` boundary.
  - Blocks directory traversal sequences (`../`) and external absolute paths resolving outside the allowed root.
- Security and line accuracy test suites:
  - `caplog` test proving `GITHUB_TOKEN` is never leaked in log output even across authentication and network error paths.
  - Line accuracy verification for workflow root, triggers, jobs, runs-on, and step entities across fixtures.
- Architectural and operational documentation:
  - Documented `RefType` classification heuristic and handling of `${{ ... }}` expressions as `RefType.UNKNOWN`.
  - Documented milestone roadmap limitations (Explainability engine scheduled for Phase 5; full REST API / Web Dashboard for Phase 7).

## [0.2.0] - 2026-11-01

### Phase 1: Ingestion and YAML Parser
#### Added
- Safe filesystem ingestion in `app/ingest/local_loader.py`:
  - Discovers `.github/workflows/*.yml` and `*.yaml` files across local repository structures.
  - Symlink escape prevention via canonical path validation.
  - Strict file-size limit enforcement (default 1 MB) to guard against Denial-of-Service via massive inputs.
- Read-only GitHub REST API client in `app/ingest/github_client.py`:
  - SSRF protection: strictly validates `github.com` HTTPS URLs, rejects non-standard ports, credentials in URLs, and path traversal.
  - Fetches workflow configurations via GitHub Contents API with ref/branch support.
  - Secure credential handling: optional `GITHUB_TOKEN` is never logged or exposed in string representations.
  - Handles rate limits (HTTP 403/429 with reset tracking), 404 resource errors, timeouts, and oversized responses.
  - Fully mockable network interface with zero live network calls during testing.
- Structured AST object model in `app/parser/model.py`:
  - Typed dataclasses: `Workflow`, `Job`, `Step`, `ParsedUses` (`ActionRef`), `ParseError`, `ParseResult`.
  - Line-level source tracking across every workflow element.
- Line-preserving safe YAML parser in `app/parser/loader.py`:
  - Parses workflow content using `yaml.compose()` AST node traversal.
  - Resolves YAML 1.1 `on` -> `True` boolean tag quirk without data loss.
  - Normalizes trigger formats (single string, list, mapping) and captures trigger source lines.
  - Parses workflow- and job-level permissions (string, mapping, empty, or omitted).
  - Normalizes `runs-on`, `needs`, and `environment`.
  - Comprehensive `uses` classifier distinguishing SHA-pinned commits, version tags, branches, local actions, and container images.
  - Non-crashing structured error handling for malformed YAML, empty files, non-mapping roots, and missing jobs.
- Public `load_workflows()` unified entry point supporting files, directories, and raw YAML strings.
- Test suites in `tests/test_parser.py` and `tests/test_ingest.py` (49 passing tests).

## [0.1.0] - 2026-10-30

### Phase 0: Foundation and Test Corpus
#### Added
- Full modular project directory layout according to architecture specification.
- Python virtual environment configuration and pinned `requirements.txt`.
- Code quality configuration: `pytest.ini` and `pyproject.toml` (Ruff linter).
- Clean importable stub modules with type annotations and stable contracts for `app/`, `tests/`, `benchmark/`, and `docs/`.
- Hand-crafted test fixture corpus (`tests/fixtures/vulnerable/`, `tests/fixtures/safe/`) covering all 10 security rules, safe counterparts, 5 attack-chain combinations, and edge cases.
- Real-world test fixture corpus (`tests/fixtures/real_world/`) with verified public GitHub Actions workflows, license provenance, and `SOURCES.md`.
- Hand-reasoned benchmark ground truth dataset (`benchmark/ground_truth.json`).
- Fixture corpus validation and smoke test suite (`tests/test_fixtures.py`).
- Architecture, rules, attack chains, scoring, testing, and limitations documentation in `docs/`.

