# ZEROVANT

## Technical Development Report

**Version 1.8 · 1 December 2026**

**Engineering baseline:** `codex/zerovant-platform` · `e1d403e` plus the Phase 11 resource and recovery checkpoint

**Audience:** project owner, computer science students, examiners and maintainers

**Scope:** original auditor, roadmap Phases 0–10, and the Phase 11 gated pilot checkpoint

<!-- report-cover-end -->

## Research addendum for candidate review

The immutable experimental baseline is ZEROVANT v1.2.1 at
`f9a310834bb9774baea0c20375befd312168544a`. The local research candidate adds
bounded symbolic provenance to R004 for supported environment and output
transfers, leaving all 32 rule identifiers, ten chain definitions and risk
scoring intact. Two known advisory misses became development regressions.

Frozen reference results were 260 matched, 29 unmatched and zero missed labels,
with 89.97% precision, 100% recall and 94.72% F1. Two new externally labeled
vulnerability/patch pairs produced two detections and two correct negative
decisions under both versions after aligning diagnostic locations. Independent
cross-step recall remains unmeasured. The initial location-mapping result and its
correction are retained. Paired exact-source measurement found a corpus median
of 159.453 ms for v1.2.1 and 163.021 ms for the candidate.

The verification record includes 860 general Python tests, 30 disposable
PostgreSQL tests and six extension tests. See `docs/research/RESULTS.md` for
comparators, performance, raw evidence and reproducibility, `SEMANTICS.md` for
semantic limits, `TRACEABILITY.md` for gap status and `PAPER.md` for the
research manuscript. The six-paper IEEE bibliography and access limits are
recorded in `BIBLIOGRAPHY.md` and `LITERATURE.md`. Research was local, with INR 0
expenditure and no external account or production changes.

The final refinement tested two additional, previously unused cross-step
advisories on frozen commit `60d1b59976a451abcfb8e2257dcd64a968fa5330`.
Advisory-specific scoring found zero detections, two misses and two patched
controls without matched findings. A general artifact warning appeared on
both revisions of one family. Command-file record integrity and cross-workflow
artifact provenance remain unresolved. The two known gains remain development
evidence.

The new optional SBOM path check compares literal JSON paths between adjacent
generation and attestation steps using documented action inputs. The nine
regression cases cover mismatches, matching paths and excluded inputs.
Discrepancies are configuration evidence and do not affect risk scores.
See `docs/research/ORIGINALITY_REVIEW.md` for citation verification, attribution
and separation of prior work, original findings and future proposals.
The final refinement passed 869 main Python tests, 30 separate disposable
PostgreSQL tests, six extension tests and Ruff.

A subsequent focused cycle added optional evidence for raw command-file sibling
record writes and named artifact producer-to-checkout relationships. Thirteen
authored controls passed. Both original cross-step misses remained unresolved
when reused as development cases. The archived unseen evaluation was retained.
The 90-input performance comparison returned 289 scored findings in each mode.
Median time rose from 163.807 ms to 165.569 ms with the optional checks.
The consolidated suite passed 882 Python tests and Ruff, with the PostgreSQL
module skipped for lack of a disposable database connection in that run.
See `docs/research/BOUNDARY_REFINEMENT.md` for the mechanism, reproducibility
and comparator scope. The optional checks were kept outside standard scanning.

The final architectural assessment defers both end-to-end mechanisms.
Command-file integrity requires a shell and file-provenance model with
interpreter-specific semantics. Artifact provenance requires revision-aware
producer and consumer modeling with explicit trust evidence. Additional
detectors were outside this final review.

Final verification passed 912 unique Python tests, comprising 882 main-suite
and 30 disposable PostgreSQL tests. Six extension contract tests, an offline
unpacked Chromium popup smoke test and Ruff passed. The earlier 899 combined
tests preceded thirteen boundary controls. The intervening 882 count covered
the main suite alone. See the consolidated report in
`docs/research/COMPLETION_REPORT.md` for evidence boundaries and academic deliverables.

## Executive summary

ZEROVANT reads GitHub Actions workflow files as data and reports security misconfigurations, how those misconfigurations interact, and ways to reduce the risk. Its original local scanner now also supports an opt-in hosted runtime with PostgreSQL workspaces, guest scanning, and adapters for GitHub and Google sign-in. The GitHub App integration separates access to a repository from the identity used to sign in.

The scanner, tenant database and identity controls have local verification. The private ZEROVANT Security App has live verification for its sole selected repository, exact read-only token grants, a commit-pinned scan and denial for an excluded private repository. Phase 6 added durable push jobs and recovery polling. Phase 7 adds an unpublished composite Action that reads committed Git objects and emits JSON, Markdown and SARIF with optional CI gating. Its Bash steps ran in a controlled Linux container against the live Git API. Live browser sign-in, webhook delivery, hosted execution and public hosting remain pending. Total expenditure was **zero**.

Phase 8 adds validated edits for missing job timeouts and checkout credential persistence. An authorized workspace can preview the change and an owner can record approval. Draft pull-request execution was verified with a controlled writer. Live repository access remains read-only. The authorized credential cleanup preserved the active signing key and revoked its confirmed unused predecessor.

Phase 9 unifies the existing landing page, guest scanner, sign-in and workspace under one HTTPS origin. The interface keeps the original ZEROVANT visual identity and adds authorized activity, historical comparisons and report downloads. A local launcher reuses the PostgreSQL volume and a stable project environment. No public infrastructure or external permissions changed.

Phase 10 hardens parsing, hosted origin checks, secret redaction, saved scan limits and build tooling. Disposable PostgreSQL recovery and a local load assessment support a conditional pilot decision. Public TLS, managed recovery, live OAuth, ingress admission and production artifact scanning still gate deployment. Expenditure remains zero.

Phase 11 provisioned two Supabase Free projects and verified live PostgreSQL migrations and restricted runtime readiness over authenticated TLS. OAuth credentials are staged in Supabase. The Render workspace has no card on file and the Free compute tier is selectable in the preview. The public service requires separate approval and completion of the remaining release gates. [Phase 11 checkpoint](phase_11_public_deployment.md)

### Table of contents

1. [Project overview](#1-project-overview)
2. [Phase-wise development](#2-phase-wise-development)
3. [System architecture](#3-system-architecture)
4. [Technology stack](#4-technology-stack)
5. [Security engine and algorithms](#5-security-engine-and-algorithms)
6. [Authentication and platform security](#6-authentication-and-platform-security)
7. [External services and account activity](#7-external-services-and-account-activity)
8. [Source code walkthrough](#8-source-code-walkthrough)
9. [Testing and benchmark evidence](#9-testing-and-benchmark-evidence)
10. [Practical user guide](#10-practical-user-guide)
11. [Infrastructure and financial report](#11-infrastructure-and-financial-report)
12. [Platform roadmap and gates](#12-platform-roadmap-and-gates)
13. [Technical interview and viva](#13-technical-interview-and-viva)
14. [Glossary](#glossary) and [References](#references)

## 1. Project overview

A CI workflow can test, publish or deploy code under a service identity. A workflow configuration therefore describes a trust boundary. Common mistakes include granting repository-wide write privileges to a read-only task, selecting an action by a mutable tag, or accepting inputs in a way that crosses into shell interpretation. Reviewing these properties before or alongside a code review helps developers identify security issues before they become deployment incidents.

| Original auditor | Current platform baseline |
| --- | --- |
| Local Flask dashboard and CLI | The same scanner plus opt-in hosted workspaces and a guest entry point |
| Local directories, pasted YAML and public GitHub workflows | The same inputs, with a separately authorized GitHub App path for selected private repositories |
| SQLite scan history | SQLite locally and PostgreSQL with explicit tenant authorization and migrations |
| Findings, chains, deterministic scoring and suggested fixes | The same engine viewed through the dashboard, APIs and tenant-bound history |
| Interactive scanning | Bounded default-branch monitoring, durable push jobs, missed-event polling and a reusable runner-local audit. Live App delivery remains disabled. |

The intended users include developers maintaining workflows, reviewers triaging CI risk and students explaining why a particular combination matters. The project's concrete differences are its job-scoped chain model, visible deterministic scoring, historical comparisons and a local dashboard with remediation explanations. Zizmor is the external comparator exercised in the tracked benchmark. The measured rows in Chapter 9 are cohort results, with label and coverage caveats.

## 2. Phase-wise development

### 2.1 Original auditor development

The original phase numbers describe the scanner and UI releases. The platform upgrade restarted numbering. The entries below use Git evidence and recorded verification. Early phases with missing exact counts are marked accordingly.

| Phase and commits | Objective, implementation and trade-off | Evidence and remaining limit |
| --- | --- | --- |
| 0 / 0b · `20ebc07`, `7969ecd` | Established repository layout, synthetic workflow fixtures and ground truth, then added extension fixtures. This enabled reproducible development. | Fixture tests are retained. Exact original run counts are unavailable here. Author labels constrain evaluation. |
| 1 · `741fda1`, `b6359a0` | Added local and GitHub ingestion and a line-aware YAML parser in `app/ingest/` and `app/parser/`. Follow-ups hardened input handling. | Parser and ingest suites cover malformed inputs, limits and data-model fidelity. Original run count unrecorded here. |
| 2 / 2b · `d08447f`, `8f0b898`, `cf26994`, `4f9627c`, `775a08e`, `d295414` | Added the rule registry and extended coverage to 30 checks, with rule docs and CLI breakdown. Rule auditing improved evidence and severity consistency. | `tests/test_rules.py` verifies the rule layer. Static heuristics require review. Original phase count unrecorded here. |
| 3 · `e4697d1` | Introduced declarative chains and graph structure in `app/correlation/`. Job and workflow identity constrain matches. | Correlation tests check expected matches and prevent unrelated jobs joining a chain. Inferred paths depend on inputs and modeled prerequisites. |
| 4 · `d163341`, `b50c979` | Added finding, chain and repository scoring and refined accumulation so many minor issues have diminishing influence. | `tests/test_scoring.py` verifies formula and bounds. The result is a triage index. |
| 5 · `5dd752d`, `1a5edfe` | Added What/Why/How explanations, suggested diffs and optional LLM integration with a template fallback. | Explanation tests check evidence handling and fallback. Changes need human review. |
| 6 · `a6e0551`, `e54e715` | Created SQLite persistence and historical tracking in `app/storage/`, with engineering documentation. | Storage tests check history and comparisons. SQLite was designed for local use. |
| 7 · `a8baba6`, `2de6649` | Added Flask REST routes, request schemas and reviewed error behavior. | API and integration tests exercise scan creation and retrieval. Hosted tenant boundaries came later. |
| 8 · `db57a45` | Added a browser dashboard for scans, findings, graphs and scores. | Frontend and later Chromium tests exercise the interface. Browser assets remain deliberately framework-light. |
| 9 · `1fb5338`, `aaf4bd8` | Added benchmark harness and corrected labelling and precision disclosure. | Approved baseline recorded 242 tests. Measured cohort results appear in Chapter 9. Poutine was unavailable. |
| 10 · `65592e7`, `82e1faa`, `cc95aa1`, `e450218`, `7358406` | Hardened GitHub, CSP, YAML, storage and allowlists. Added demo and security documentation. Corrected asset handling and clarified evaluation. | Security regression suites and `docs/security_review.md` record the controls. Static coverage and local trust remain limitations. |
| 11 · `a0a16a4`, `1f23b9b`, `e30af2d` | Ran the public workflow study, added opt-in advisory enrichment and repaired CI. | Recorded 303 tests and Ruff. Study source review is non-independent. Advisory enrichment stays outside scoring. |
| 12 · `16d9fea`, `3446d5c`, `a4c3389` through `45bdabb` | Added adaptive styling, repaired dashboard interactions, ported the reference UI and published the user guide. | Guide verification recorded 320 tests and 86% Python statement coverage at that revision. Coverage is historical. |

### 2.2 Platform roadmap work

| Phase and commit evidence | Objective and changes | Challenges, verification and limits |
| --- | --- | --- |
| 0 · `be238be`, `678091c`, `0c61b56` and subsequent standing brief updates | Turned the existing AGENTS brief into a phase-by-phase mandate. `AGENTS.md` and `PROJECT_PROGRESS.md` record local-first verification, explicit external authorization, and a dedicated branch. `a0fa085` records the authorized MIT license for the original work and preserves third-party terms. | Documentation-only phase. No separate Phase 0 test run was established. The supplied roadmap remains the phase authority. |
| 1 · `678091c`, `9bed0e8` | Mapped current architecture and traced the scanner, API and storage. Empty or partly invalid input had produced successful scans. Updated `app/pipeline.py`, the affected tests and architecture/readiness/evidence docs to reject incomplete results before persistence. | SQLite restart regression verified a real write and read. Current-branch audit reported 360 passed, 1 skipped, including 14 Chromium cases. Separate PostgreSQL run passed 7. Rules still need independent validation. |
| 2 · `0c61b56`, `66d91b9` | Prepared Gunicorn, container configuration, production startup checks, liveness/readiness and bounded operation. Documented zero-cost options in `docs/ZERO_COST_ARCHITECTURE.md`. | Verified Gunicorn behind local TLS, forwarded-scheme rejection, non-root Podman and persistence. Windows reported 362 passed, 1 skipped. Disposable PostgreSQL passed 7. Free-tier reliability and egress need a launch check. |
| 3 · `fa3cef9`, `d1b15ab`, `4c2f644` | Connected PostgreSQL stores to Flask and scheduled public monitoring. Extended SQLAlchemy, Psycopg and Alembic infrastructure with tenant-specific repository/scan access, durable quotas and audit records. Retained SQLite and an explicit migration path. | Tested runtime role enforcement, concurrent writes, import integrity and hosted isolation. Windows reported 363 passed, 1 skipped. PostgreSQL 17.12 passed 13. Managed-service role and upstream TLS verification remain pending. |
| 4 · `2086358` | Added Supabase authentication adapters, identity routes and hosted account templates. Used separate provider issuers, one-time PKCE challenges, verified JWTs, persistent revocable application sessions, and an unpersisted public/YAML guest path. | Local provider substitutes exercised success, cancellation and failure. Windows reported 379 passed, 1 skipped, including 16 Chromium. Real PostgreSQL passed 19. Live provider consent and rotation remain pending. |
| 5 · `a7cd2f5` | Added App adapter, workspace connections, lifecycle webhooks, repository selection and exact-commit scanning using read-only scoped GitHub tokens. The migration added tenant-owned installation grants and replay state. | Windows reported 390 passed, 1 skipped, including 17 Chromium. PostgreSQL passed 20. The live scope and scan were verified in Phase 7 after importing the new key. |
| 6 · `64680f2` | Extended PostgreSQL leases, scanner and dashboard with exact App push jobs, reconciliation, snapshot digests and retries. | Windows reported 393 passed and 1 skipped. PostgreSQL passed 23 and Chromium passed 17. Approved public ingress remains pending. |
| 7 · `fb6b41c` | Packaged a Linux composite with hash-pinned dependencies. One analyzer now serves the CLI, Flask and Action. Added provenance, runner reports and optional gates. | Windows reported 436 passed and 1 skipped. PostgreSQL passed 23. Local composite steps read live Git objects successfully. Publishing and hosted execution remain pending. |
| 8 · `4f5759c` | Added deterministic edits, pinned rescans, bounded PostgreSQL evidence and owner approval. The draft PR workflow checks scope, source freshness and duplicates using a controlled writer. | Windows reported 458 passed and 1 skipped. PostgreSQL passed 24 and Chromium passed 18. Complex YAML and behavior-sensitive changes require human review. Live GitHub writes remain disabled. |
| 9 · `49cdd9a` | Joined public pages and authenticated workspace behind one origin. Added a stable Windows launcher, scoped workspace activity, workflow history comparisons and exports using the original UI. | Windows reported 462 passed and 1 skipped. Disposable PostgreSQL passed 24 and Chromium passed 18. Live OAuth remains unconfigured. |
| 10 · `3c03ab4` | Hardened workflow completeness, resource budgets, origin, evidence redaction, legacy suggestions, scan IDs and packaging tools. Added repeatable assessments and a Python SBOM. | Windows 470 passed with 1 skip. PostgreSQL passed 24, Chromium passed 18, and disposable backup recovery succeeded. Deployment remains conditional. |

The preceding hosted milestones introduced local access boundaries in `b786c4f`, durable public monitoring in `f4603bc`, and signed automation callbacks in `dc879a2`. These foundations explain why the roadmap phases extend the existing stores and worker paths instead of creating parallel systems. Chapter 12 records pending phases separately.

For the exact added, modified and deleted files for any listed commit, substitute its hash in the command below. For a row spanning successive commits, inspect each hash in that row. This also gives the parent-relative scope of small follow-up fixes.

```powershell
git show --format=short --name-status a7cd2f5
```

## 3. System architecture

Each flow labels its operational status. In diagrams, arrows show direction of data or control.

### 3.1 Overall system and HTTP boundary · implemented

```flow
Browser or CLI → Flask route or direct CLI entry point → Scan service → Rule, chain and scoring engine → SQLite or PostgreSQL
Browser dashboard → Same-origin JSON request → Route validation and workspace check → Scoped results → Tables, charts and graph
```

The CLI and web routes share the scan pipeline. The dashboard renders Jinja templates and fetches JSON using local JavaScript. Chart.js charts and Cytoscape graphs are generated from the returned scan data. Static assets are served on the same origin under a restrictive Content Security Policy.

### 3.2 Security scanning · implemented

```flow
GitHub API, YAML or local files → Validate input → Parse YAML and source lines → Run rules → Link findings → Score and explain → Respond or store
```

The scanner reads workflow definitions only. It does not execute scanned commands or import modules from repositories. Empty, invalid or incomplete input fails before becoming successful scan history.

### 3.3 Persistence · implemented locally

```flow
Local route or CLI → SQLite transaction → Repository, scan and child records
Hosted request or worker → Restricted PostgreSQL role → Transaction-local identity context → Membership and row policies → Repository, scan and child records
Migration operator → Separate privileged connection → Alembic revisions and optional SQLite import
```

The data model includes users, provider identities, sessions, workspace memberships, repositories, scans, findings, chains, explanations, monitoring records and job leases. Provider-verified App installations also carry repository grants. Hosted authorization uses both server checks and PostgreSQL policies.

### 3.4 Sign-in · implemented locally, live provider verification pending

```flow
Browser chooses provider → Server persists short-lived OAuth state and PKCE details → Supabase redirects through provider → Exact callback consumes state and exchanges code → Signature and issuer checks → Server issues its own revocable session
```

The application resolves users by stable provider identity. Provider email addresses do not merge accounts. GitHub identity sign-in does not grant access to repository data.

### 3.5 App ownership and repository authorization · implemented locally

```flow
Workspace owner → GitHub App installation on selected repositories → Explicit user authorization to discover installations → Verify GitHub owner or organization authority → Save workspace scoped grants
Authorized manual scan → Revalidate installation and repository ID → Mint repository-scoped token → Read exact commit and workflow YAML → Run scanner
```

Registration, single-repository installation, installation-token grants and a pinned scan are live-verified. The hosted browser consent flow and organization enrollment remain separate checks.

### 3.6 Tenant isolation · implemented locally

```flow
Opaque session cookie → Resolve active user and workspace on server → Check owner, editor or viewer rights → Set database transaction context → Forced row-level policies → Return eligible rows only
```

Workspace selection is authorized against active membership. Client-supplied repository or scan IDs select an object only within the authorized data boundary. Management operations have stronger role checks than viewing.

### 3.7 Webhooks · implemented locally, GitHub App delivery inactive

```flow
Bounded raw HTTP body → Verify HMAC and event → Find active grant → Claim delivery receipt → Queue exact SHA or quarantine grant
```

The legacy signed public path retains an explicit allowlist. The GitHub App path intersects numeric installation and repository IDs with verified grants and enabled monitors. A transaction stores both the delivery receipt and App push job before acknowledgment. The receiver does no network reads. Event delivery still needs an authorized reachable endpoint. [Processing details](../WEBHOOK_PROCESSING.md)

### 3.8 Continuous monitoring · locally verified

```flow
Public or App monitor → Scheduled check or signed push → Claim workspace lease → Verify access and exact commit → Compare workflow snapshot → Save changed scan
```

The worker runs a bounded batch. A CLI scheduler or a separate signed tick can wake it. A full SHA pins every read. Sorted path and content digests detect additions, edits, renames and deletions. A verified empty snapshot can resolve previous findings. The current default-branch baseline is independent of late event history. Monitoring shows the last successful scan, risk and new, resolved, persistent or recurring findings. [Monitoring guide](../CONTINUOUS_MONITORING.md)

### 3.9 Background processing · bounded local implementation

```flow
Authorized tick or CLI → Claim due check → Apply workspace quota → Verify repository and scan → Complete matching lease
Expired lease or network failure → Find durable attempt → Retry with jitter → Record terminal failure after four push attempts
```

A five-minute lease recovers interrupted work. Stable App repository and commit IDs prevent duplicate scan storage. Quota exhaustion moves eligibility to the reset time. GitHub throttling backs off the monitor and stops the current worker batch. A repeated push reuses receipt and job keys. The dashboard shows recent job attempts and a single view of the latest comparison. [Background jobs](../BACKGROUND_JOBS.md)

### 3.10 Automated remediation · verified locally

```flow
Stored finding → Verify workspace and pinned snapshot → Build literal YAML edit → Parse and compare structure → Rescan full snapshot → Store evidence
Owner confirmation → Recheck repository grant and default SHA → Rebuild and compare evidence → Record approval
Controlled PR writer → Verify explicit authorization and write scope → Create isolated branch → Commit expected change → Open draft
```

The validator checks that the intended issue disappears, other finding counts remain consistent and risk does not increase. It displays the literal diff and warns about runtime or credential behavior. Evidence and approval are tenant-scoped. The controlled draft PR workflow uses deterministic branch names and handles stale source, duplicate requests and failures. The registered App has read-only access. A live writer requires separate approval, write permissions and verification. [Remediation design](../AUTOMATED_REMEDIATION.md)

### 3.11 Cloud deployment · proposed

```flow
Public browser and GitHub → Free HTTPS web service and Gunicorn → Restricted PostgreSQL connection → Managed persistent storage
Sign-in request → Separate GitHub and Google Supabase projects → Verified callback → App session
Free external scheduler or authorized Actions → Signed bounded request → Durable jobs and quotas
```

The cloud web filesystem is assumed ephemeral. Database migrations run with a separate role. Fail-closed deployment, quotas and recovery need live verification before an owner-approved public pilot. No paid workers or Redis are required by the current design.

### 3.12 Distributed GitHub Action · locally verified with a live API read

```flow
Push, PR, manual run or schedule → Pinned composite and wheels → GitHub commit, trees and YAML blobs → Shared analyzer → Runner reports and policy gate
```

The Action reads the exact caller event SHA with a repository-scoped read token. It skips checkout entirely, so a fork's workflow files cannot alter the pinned scanner code or its wheel lock. Scheduled or PR callers still need a reviewed, trusted workflow and GitHub branch controls. Reports can be consumed in the caller job. Hosted uploads are deferred until an out-of-run producer identity and tenant-write policy can be verified. [Distributed scanning](../DISTRIBUTED_SCANNING.md)

## 4. Technology stack

| Technology | What it is and how ZEROVANT uses it | Status |
| --- | --- | --- |
| Python and PyYAML | Python runs the scanner, command line and web app. PyYAML builds workflow models from bounded input using safe loaders and tracks source locations through parser nodes. | Implemented |
| Flask and Jinja | Flask maps HTTP paths to Python handlers. Jinja renders the dashboard, landing and account screens. | Implemented |
| Gunicorn | A process manager and WSGI server for production-style Linux serving. Worker bounds and timeouts constrain web resource consumption. | Verified locally |
| SQLite | Embedded database for local, single-operator history and standalone scans. | Implemented, including restart persistence |
| PostgreSQL, Psycopg and SQLAlchemy | Persistent relational database. Psycopg is the driver. SQLAlchemy manages relational connections and pooling. PostgreSQL enforces row-level policies. | Verified with a real disposable instance |
| Alembic | Applies ordered schema revisions and supports the separate administrative migration process. | Implemented |
| Supabase | Proposed external Auth provider and persistent PostgreSQL host. Auth serves signed identity tokens. | Adapter verified locally. No live projects. |
| GitHub OAuth and Google OAuth | Upstream sign-in consent providers reached through Supabase. GitHub App user authorization also verifies installations through a distinct flow. | Provider adapters local. Live sign-in pending. |
| GitHub Apps | Installation-scoped repository access with signed App JWTs, a read scope and short-lived tokens. | Live read-only scope and pinned scan verified for the selected repository. |
| GitHub Actions | Existing CI and a Linux composite that audits a caller commit and writes reports. | Composite steps tested locally with a live API read. Published run pending. |
| Docker and Podman | Build and run the same OCI-compatible application image. Compose describes local services. Phase verification used Podman for the image and tested persistent data. | Local verification |
| Pytest and pytest-cov | Regression tests and measured Python statement coverage. | Implemented |
| Playwright and Chromium | Exercise real browser behavior, page actions, assets and policy enforcement. | Local verification |
| Ruff | Automated Python lint reports violations without changing behavior. | Implemented |
| Chart.js, Cytoscape and Inter | Vendored charts and graph rendering plus a self-hosted interface font. | Implemented |
| Render, PythonAnywhere and Neon | Candidate web hosts and an alternate managed database. Service and account restrictions must be verified at launch. | Proposed |

## 5. Security engine and algorithms

### 5.1 Ingestion and parsing

The local loader enumerates supported workflow files in an authorized path. Remote scanning uses the restricted GitHub API client and accepts only supported GitHub repository URLs. App scans additionally use scoped authorization and require complete source at a specific commit. A pasted workflow is routed through the same parsing logic. The typed model records workflow triggers, permissions, jobs and steps, with line numbers for evidence. Parser limits bound bytes, YAML depth and alias use. Reusable-workflow callers lack ordinary steps and receive applicable special handling.

### 5.2 Detection, severity and chains

The registry maps each rule to an implementation, metadata and severity. Checks inspect normalized content and emit findings with evidence and contextual severity. For example, omission of a permission declaration and explicit write-all differ in severity. Correlation evaluates declarative prerequisites in the same job or permitted workflow scope and constructs graph nodes and edges. A chain describes a modeled relationship between findings. A real environment may prevent the modeled path.

```yaml
name: Read-only example
on: push
permissions:
  contents: read
jobs:
  describe:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      - name: Print a static message
        run: echo "Review workflow permissions before release"
```

This is illustrative source for static analysis. It grants read-only contents, declares a timeout and contains no third-party action or credentials. Removing the timeout provides a simple comparison exercise. The parser never runs the command in the file.

### 5.3 Scoring

Finding score is `min(10, severity weight × trigger multiplier)`. Weights are Critical 9, High 7, Medium 4, Low 2 and Info 0.5. Trigger multipliers are 1.3 for modeled high-risk triggers, 0.8 for workflow_dispatch, and 1.0 for neutral triggers. A workflow with multiple triggers takes the maximum applicable multiplier.

Chain score is `min(10, strongest member × chain factor + 0.25 × sum of other members)`. The chain factor is 1.3 for two members or 1.5 for at least three. A repository score sorts item scores descending and then computes:

```text
R = 100 * (1 - product(1 - (s_i/10) * 0.9 * 0.8^i))
```

The highest item gets rank zero and lower ranks get progressively less weight. Findings already represented by a chain are excluded as standalone repository items. For a neutral push with a single Low finding, a local call to `compute_scores` returned a finding score of 2.0 and a repository score of 18.0, from `100 × (1 − (1 − 0.2 × 0.9))`. Lower is safer. This mathematical rule is a triage index, with no incident probability calibration.

### 5.4 Remediation and comparison

The template engine produces What, Why, How and a candidate diff for supported findings. Optional LLM explanations have a bounded, redacted payload and template fallback. The model cannot change the risk score. Fingerprints use rule, file, job and stable step identity, excluding source line and index. Comparisons use fingerprints for added, resolved and persistent records among scans of the same authorized repository. A renamed file or sufficiently different step can still change identity.

### 5.5 Accuracy

False positives flag a condition whose practical risk is absent, whose evidence is insufficient or whose label is missing. False negatives occur when a real pattern is outside scope or hidden by indirection, reused workflows or missing context. Static analysis has limited access to organization settings and runtime expressions. The benchmark matches labelled rule/location observations. The study manually reviewed a separate sample, with the limitations in Chapter 9.

## 6. Authentication and platform security

| Concept | Plain meaning and ZEROVANT control | Threat addressed |
| --- | --- | --- |
| OAuth 2.0 | A provider authorizes a short-lived code exchange. ZEROVANT uses a configured Supabase project and a strict callback. Repository authorization is separate. | Redirect abuse and excess access |
| JWT | A signed assertion. The App adapter signs GitHub App assertions. The identity adapter independently verifies provider tokens with trusted keys and checks issuer, audience and expiry. | Forged identity and expired claims |
| PKCE | A one-time proof ties the code exchange to the original request. The browser-facing challenge does not expose the server-held verifier. | Intercepted authorization code |
| Session management | After identity verification, the app issues an opaque session and holds its state in the database. Expiry, rotation, logout and revocation are enforced server-side. | Cookie theft persistence and fixation |
| App installation access token | A temporary credential issued after App JWT authentication. The scan path asks for one authorized repository and read-only capabilities. | Cross-repository access and long-lived credential exposure |
| Webhook signature | HMAC SHA-256 authenticates the raw body using constant-time comparison. Delivery claims prevent repeated processing. | Forged events and replays |
| Row-Level Security | PostgreSQL automatically scopes what its restricted runtime role can select or change, using transaction-bound identity and membership. | Missing application filter and cross-tenant disclosure |
| Role-Based Access Control | A workspace membership assigns owner, editor or viewer abilities. Repository connection and sensitive changes require stronger authority. | Privilege escalation |
| Multi-tenancy | Independently authorized workspaces share one database. Session, handler and row checks scope each request, export, comparison and supported job. | Access between workspaces |
| CSRF | Mutations use anti-CSRF checks, with separately verified one-time OAuth state on callbacks. | A browser issuing an unwanted authenticated action |
| SSRF | Server requests go to permitted GitHub endpoints. Input validators, bounded HTTP and redirect policy constrain arbitrary connections. | Access to internal services from a crafted URL |
| IDOR prevention | A numeric scan or repository ID is looked up within the authorized workspace every time. | Guessing a private object's identifier |
| Replay prevention | One-time auth state, event claims, signature validation and timestamp checks where applicable reduce repeated processing. | Duplicate callback or event re-use |
| Secrets and logging | Credentials live in restricted runtime configuration. Runtimes use bounded outbound requests and sanitized errors and avoid logging tokens or full workflow bodies. | Credential disclosure and operational abuse |
| Least privilege | The App has read-only Contents and Metadata for one repository. Database administration has its own connection. | Excess access if a credential is compromised |

Verification in disposable environments demonstrates the exercised boundaries. Live provider lifecycle, reverse proxy behavior and permission and key rotation need end-to-end testing in an approved environment.

## 7. External services and account activity

| Service | Actions, effective permission and activity | Credentials and revocation |
| --- | --- | --- |
| Existing GitHub account and repository | Used the owner's already signed-in Edge session to administer the existing ZEROVANT repository's App installation. No paid usage activated. | Existing credentials stayed with GitHub and Edge. Account access can be managed in GitHub settings. |
| ZEROVANT Security GitHub App | Private and installed only on `amarnath-a-ai/ZEROVANT`. Live token grants are Metadata Read and Contents Read. Organization and account permissions are empty. Webhook delivery is disabled. | Client secret and verified signing key are stored outside Git in the protected local App-registration directory. The locally generated webhook secret is inactive. Uninstall from Installed GitHub Apps or revoke credentials from App settings. |
| Supabase Auth and PostgreSQL | Two projects proposed. One would serve GitHub identity and application PostgreSQL. The other would isolate Google identity. No projects were provisioned. | No live Supabase credentials issued. Revoke future service keys or remove a provider from the authorized project if provisioned. |
| GitHub OAuth and Google Cloud OAuth | Future Supabase sign-in provider setup. The App's client credentials serve a separate GitHub App ownership flow. No standalone login OAuth apps or Google Cloud projects were created. | Future client secrets belong in provider settings and an approved secret store. Revoke an app through provider account settings or delete its client registration. |
| Render, PythonAnywhere, Neon and public hosting | Evaluated as options. No service provisioned, public ingress enabled or payment setup performed. | No service credentials. A future deployment can be disabled from its approved provider console. |

Exact initial local URLs are `https://localhost:5086/github-app/callback` and `https://localhost:5086/github-app/setup`. The dormant webhook route is `/github-app/webhook`. These paths are taken from the implementation and setup guide. The local callback requires trusted local HTTPS. GitHub-side App settings have user-token expiry enabled and automatic authorization during installation disabled. A workspace owner must explicitly verify installations after sign-in. GitHub's installation-token documentation specifies a one-hour token lifetime. The app uses bounded discovery caches and passes repository scope explicitly for scan access.

The replacement PEM passed a local ACL check, and its public fingerprint matched the newer key in GitHub. Live App authentication verified the authorized owner and sole selected repository. The token had 3,598 seconds remaining when checked. At `45bdabb0e748c784898fbeb50b0c4f2a0d6aae90`, GitHub returned one workflow and the scan reported zero findings, zero chains and 0.00 risk. GitHub refused token minting for an unselected repository and returned HTTP 404 for an excluded private repository's metadata. Its workflow contents were left untouched. Controlled expired-token tests cover rejection after expiry. [App setup](../GITHUB_APP_SETUP.md)

Before Phase 8, the owner authorized removal of the byte-identical Downloads duplicate, shutdown of two individually verified loopback setup helpers, and revocation of the confirmed older unused key. The protected key remained present and matched the sole remaining registered fingerprint. Authentication and token minting again succeeded. GitHub returned exactly Metadata Read and Contents Read, denied minting for an excluded repository, and returned the same pinned scan outcome. Webhook delivery stayed disabled. No new account, scheduler or paid service was activated. File removal was verified. Forensic erasure was outside the check.

### 7.1 Development access and activity review

The owner limited full host access to authorized ZEROVANT work. `AGENTS.md` records the filesystem limits, dependency-source checks and approval gates for credential lifecycle changes, external account security, App permission changes, installations, remote Git operations, publication and deployment. Spending remains limited to ₹0.

| Area reviewed | Evidence and finding |
| --- | --- |
| Git changes and remote refs | The starting worktree was clean at `069c6ab`. The worktree reflog and Phase 7 diff matched the recorded development work. GitHub `main` still pointed to the recorded pre-upgrade revision. The queried development ref was absent remotely. |
| Git credential patterns | No tracked key, database or exact `.env` path was found in the reachable history checked. The added-text scan found four token-shaped matches in two redaction tests. Those were fixture values. The scan covers the specified patterns and reachable tracked material. |
| Active credential storage | The protected directory, active signing file and runtime configuration each had a single access rule that allowed the current Windows user. The original download was byte-for-byte identical to the active key and had additional allow entries. This is a local handling concern. The review found no evidence that another person read it. |
| Local setup activity | Two setup helper processes were still listening on loopback. The earlier private-repository denial check surfaced the excluded repository label in the browser tool trace. The verification made a metadata request only. The label is omitted from the reports. |
| External actions | Available records show the authorized private App registration, one-repository installation and scoped verification. No account, permission, key or webhook change occurred during that review. The later authorized cleanup is recorded above. |

The review covered available project activity records, scoped Git material, and metadata for the authorized credential files and setup helpers. It left both key files, the helpers and GitHub settings unchanged. These results describe the inspected evidence and establish no security assurance for the rest of the computer.

## 8. Source code walkthrough

| Location | What to study |
| --- | --- |
| `run.py`, `cli.py`, `app/__init__.py`, `app/config.py` | Entrypoints, Flask application factory and environment selection |
| `app/pipeline.py` | `run_scan` connects input selection, parser, rules, correlation, score, explanation and persistence |
| `app/ingest/`, `app/parser/` | GitHub client, local loader, workflow models, limits and source locations |
| `app/rules/registry.py`, `app/rules/base.py` | Rule registration and stable finding fingerprints |
| `app/correlation/chains.py`, `app/correlation/graph.py` | Declarative chain scope and graph data |
| `app/scoring/scorer.py`, `app/scoring/weights.py` | Transparent per-finding, chain and repository score |
| `app/explain/` | Templates, fix generation, redaction and optional LLM fallback |
| `app/explain/validation.py`, `app/explain/remediation_pr.py` | Safe literal edits, structural comparison, complete rescans and the controlled draft PR workflow |
| `app/api/remediation.py`, `app/storage/postgres_remediation.py` | Tenant-scoped preview, owner approval, commit binding and validation evidence |
| `app/storage/`, `migrations/postgres/versions/` | SQLite schema, PostgreSQL repositories, identities, sessions, quotas, App grants and migrations |
| `app/web/identity.py`, `app/integrations/supabase_auth.py` | Provider sign-in, token verification and local session boundary |
| `app/web/github_app.py`, `app/integrations/github_app.py` | Workspace-owned connection flow and scoped GitHub API access |
| `app/api/routes.py`, `app/api/automation.py`, `app/monitoring.py` | HTTP scan contract, signed scheduling, exact workflow snapshots and monitoring |
| `app/storage/postgres_monitors.py`, `migrations/postgres/versions/20261130_06_monitor_jobs.py` | Tenant leases, durable exact-commit jobs and posture summaries |
| `action.yml`, `action-requirements.txt`, `app/action_scan.py`, `app/analysis.py` | Composite packaging, hash-locked wheels, immutable Git object reads and shared analysis |
| `app/web/templates/`, `app/web/static/` | Dashboard, sign-in, guest and connections pages |
| `tests/`, `benchmark/`, `study/`, `demo/` | Regression tests, controlled evaluation, public workflow study and disposable demo |
| `.github/workflows/`, `Dockerfile`, `compose.yaml`, `docs/` | Project CI, reproducible runtime and design/evidence records |

Study the entrypoint and `run_scan` first. Follow a single timeout finding through the parser, rule, score, explanation and stored API response. Next trace one authorized workspace request and one denied request through the session guard and PostgreSQL policy. Finally study the GitHub App adapter and its negative integration tests.

```python
# Read the actual engine interfaces in app/scoring/scorer.py.
from app.scoring.scorer import score_finding

# Given an emitted Finding, use the workflow's trigger mapping.
value = score_finding(finding, {"push": {}})
```

```powershell
# Exercise the same scanner from the CLI against this project's workflows.
python cli.py scan .github/workflows --format json
```

The first snippet is representative interface use with a `Finding` emitted by the rule engine. The second is directly runnable from the checkout. It analyzes YAML as data.

## 9. Testing and benchmark evidence

### Phase 10 trust boundaries and measured evidence

```flow
Guest or member → Canonical HTTPS and admission limits → Scoped web operations
Source workflow or signed event → Structural validation → Static findings → Redacted evidence → Scoped storage and exports
Provider session → Verified issuer and claims → Local opaque session → Membership and forced row policy
```

| Phase 10 evidence | Observed result |
| --- | --- |
| Regression and role coverage | Windows 470 passed, 1 skipped in 60.53s. PostgreSQL 24 passed in 27.07s. Chromium 18 passed in 35.53s as a subset of the Windows suite. |
| Recovery and operation | Disposable PostgreSQL dump and restore recovered an authenticated scan and monitor. Local stop took 4.57 s, restart took 11.15 s, and both HTTPS probes returned 200. |
| Detection | 90 reference workflows reproduced 89.04% precision, 100% recall and 94.20% F1. Author and tool-assisted labels limit interpretation. |
| Performance | A 120-job scan took 65.682 ms median and 69.436 ms p95. The benchmark process peaked at 94.70 MiB. Guest contention produced deliberate 429 responses. |
| Dependencies and privacy | The fixed Windows Python environment reported zero known advisory matches among 32 indexed packages. One local package was skipped. Seven application and tooling findings were fixed. Earlier evidence and backups require retention decisions. |

STRIDE organizes threats by spoofing, tampering, repudiation, information disclosure, denial of service and elevation of privilege. Several threats cross the browser, external provider and database boundaries. A local pass cannot establish managed service behavior or a production capacity budget. [Threat model](../THREAT_MODEL.md) · [Security assessment](../SECURITY_ASSESSMENT.md) · [Performance](../PERFORMANCE_BENCHMARKS.md) · [Accuracy and formula](../SCANNER_ACCURACY.md) · [Privacy draft](../PRIVACY_AND_DATA_RETENTION.md)

### Phase 11 resource and recovery checkpoint

The Render pilot uses a shared limiter of 60 matched HTTPS requests per minute and 96 web scan attempts per 24 hours. It retains per-client and per-account limits and one concurrent web scan. The added counters reset with the worker. The workspace quota and pilot operations remain the monthly cost boundary.

With 0.1 CPU and 512 MB configured, eight local synthetic 120-job guest scans had a median latency of 0.593 s and a maximum of 0.695 s. Peak process RSS was 76.68 MiB. The largest response was 304,980 bytes. At the test response size, 96 responses a day for 30 days would use about 0.88 GB. This estimate covers scan responses only. Render edge traffic and cold starts remain unmeasured.

Windows pytest reported 482 passed and one skip, including Chromium. The PostgreSQL module passed separately with 25 tests. Managed isolation and rollback passed over Supabase TLS. An application dump from Supabase restored locally, and the restored runtime and forced RLS checks passed. The existing administrator password worked and no reset occurred. Operational backup retention and provider Auth recovery remain separate. [Operations and recovery](../OPERATIONS_AND_RECOVERY.md) · [Pilot configuration](../PRODUCTION_CONFIGURATION.md)

| Area | Evidence and limits |
| --- | --- |
| Unit tests | Parser, rules, correlation, score and evidence tests cover branch-specific behavior and API input limits. |
| Integration tests | Flask routes exercise scan creation, history, comparisons and guest restrictions. A real SQLite database persists across process restart. |
| PostgreSQL | Separate Phase 5 disposable PostgreSQL 17.12 session reported 20 passed in 13.35s. It exercised migrations, tenant authorization and App repository isolation. |
| Browser | Phase 5 recorded 17 Chromium scenarios, including guest and account flows. Controlled providers replace external login during these tests. |
| Security | Test suites cover validated identity, malformed inputs, signatures, replay, security headers and unauthorized access. Coverage is scoped to exercised conditions. |
| Containers | Phase 5 validated Compose and ran SQLite and PostgreSQL images via Podman. Tested restart persistence, local HTTPS readiness and a restricted test key mount. |
| Workflow self-audit | Phase 5 recorded 0.0/100 on the project's audited workflows. This score reports model findings for those files and gives no complete-security guarantee. |
| Phase 6 Windows suite | **393 passed, 1 skipped in 62.55s**. The PostgreSQL module ran separately because the disposable DB URLs were absent from Windows. Ruff passed. |
| Phase 6 PostgreSQL and browser | Disposable PostgreSQL 17.12 reported **23 passed in 17.38s**, covering concurrent signed receipts, authorization, exact commits, lifecycle changes, crash recovery and retry. Standalone Chromium reported **17 passed in 36.27s**. |
| Phase 6 container and self-audit | Podman verified non-root startup, local HTTPS readiness, restart persistence and the restricted test key mount. Compose validation passed. The workflow self-audit returned **0.0/100**. |
| Phase 7 Windows suite | **436 passed, 1 skipped in 63.69s**. The 43 Action cases covered invalid and empty sources, fork context, thresholds, output and scanner parity. |
| Phase 7 PostgreSQL and browser | **23 passed in 17.59s** on disposable PostgreSQL 17.12. Chromium reported **17 passed in 34.99s**. Ruff and Compose passed. |
| Phase 7 composite and containers | Podman verified both app modes. A controlled Linux runner executed the composite Bash steps and created all three reports from one live commit. GitHub-hosted execution awaits publication approval. |
| Phase 8 Windows and browser | **458 passed, 1 skipped in 62.56s** in the full Windows run. The separate Chromium run reported **18 passed in 37.44s**. Targeted remediation tests reported **21 passed in 0.17s**. Ruff passed. |
| Phase 8 PostgreSQL and containers | Disposable PostgreSQL 17.12 reported **24 passed in 21.57s**. Compose and Podman verified startup, local TLS, restricted key mounting and SQLite and PostgreSQL restart persistence. Workflow self-audit reported **0.0/100**. |

Phase-specific test counts and evidence sources are recorded in Chapter 2. No current coverage percentage was measured for this report. The benchmark data below is the tracked Phase 9 result, reproduced by the Phase 1 audit.

| Cohort | Tool | Precision | Recall · all labels | F1 | Shared-rule recall |
| --- | --- | --- | --- | --- | --- |
| 80 synthetic workflows | ZEROVANT | 73.50% | 100.00% | 84.73% | 100.00% |
| 80 synthetic workflows | Zizmor | 55.56% | 46.51% | 50.63% | 64.52% |
| 10 real-world workflows | ZEROVANT | 99.43% | 100.00% | 99.71% | 100.00% |
| 10 real-world workflows | Zizmor | 87.69% | 65.52% | 75.00% | 80.28% |
| Combined | ZEROVANT | 89.04% | 100.00% | 94.20% | 100.00% |
| Combined | Zizmor | 76.24% | 59.23% | 66.67% | 75.49% |

Precision is matched predictions divided by predictions. Recall is matched labels divided by labels. F1 is the harmonic mean of precision and recall. The combined ZEROVANT row was 260 true positives, 32 unmatched predictions, and zero unmatched labels. Zizmor was version 1.32.0. Poutine did not run. The corpus is small and ground truth is author-labelled and partly tool-assisted. Shared-rule recall addresses differences in supported rule scope. Chain output is a capability difference. Neither benchmark nor self-audit determines the true error rate in the wild.

The separate public study scored 54 repositories and 843 workflows. Its 40-finding source review was non-independent. The repository selection, result tables, advisory scope and sample method are versioned in `study/results/` and `docs/study.md`.

## 10. Practical user guide

### 10.0 Unified Windows platform

```powershell
.\deploy\local-platform.ps1 start
.\deploy\local-platform.ps1 stop
```

Start ZEROVANT at `https://localhost:5086/`. The launcher needs local CPython, Ubuntu WSL and an available PostgreSQL 17 Podman image. It checks HTTPS health and readiness, retains PostgreSQL history, and leaves standalone SQLite history available. Configure a local owner from the existing account helper if necessary. [Startup and account guide](../LOCAL_PLATFORM.md)

```flow
Canonical HTTPS origin → Public landing, guide and guest scan
Sign in or sign up → Existing provider verification → Private workspace → Tenant-scoped PostgreSQL
Workspace owner → Separate GitHub App authorization → Read-only scan, monitoring and remediation preview
```

The following figures show the Phase 9 browser flow. Scan numbers come from submitted test YAML. The connection interface contains a controlled example installation.

#### Landing and entry choices

![Public landing with guest, sign-up and sign-in choices](phase09-ui/landing.jpg)

#### Login in local development

![Local login with unavailable provider status and local account inputs](phase09-ui/login.jpg)

#### Guest scanner

![Guest scanner and an actual local scan result](phase09-ui/guest.jpg)

#### Authenticated workspace

![Workspace overview with authorized activity and stored scan data](phase09-ui/overview.jpg)

#### Read-only repository connections

![GitHub App connection interface in a controlled local workspace](phase09-ui/connections.jpg)

At desktop, tablet and mobile widths, the glass hero, emerald palette, typography and dashboard shell were retained. The toolbar wraps at smaller widths. Public and account screens share a theme. A keyboard link skips workspace navigation, and the charts and graphs retain textual labels and supporting lists. [Dashboard guide](../DASHBOARD.md)

### 10.1 Local Windows start

```powershell
git clone https://github.com/amarnath-a-ai/ZEROVANT.git
Set-Location ZEROVANT
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt -r requirements-dev.txt
.\.venv\Scripts\python.exe -m playwright install chromium
.\.venv\Scripts\python.exe run.py
```

Open [the local dashboard](http://127.0.0.1:5000). Use **Scanner** to submit a supported public GitHub URL or paste the safe YAML from Chapter 5. Read severity and evidence in **Findings**, expand a row for What/Why/How, and use **Attack Graph** for paths and **Comparison** for differences between scans of the same target. Scores are triage indices and lower is safer. Copy remediation suggestions for review in a normal repository change.

```powershell
.\.venv\Scripts\python.exe cli.py scan .github/workflows --exit-code
.\.venv\Scripts\python.exe -m pytest -ra
.\.venv\Scripts\python.exe -m ruff check
powershell -NoProfile -ExecutionPolicy Bypass -File .\demo\run_demo.ps1
```

The demo uses bundled fixtures and a hand-hardened replacement. It creates disposable scan history and shows a risk comparison. Consult `docs/api.md` for programmatic requests and `docs/usage.md` for CLI formats.

### 10.2 Hosted features on local test infrastructure

1. Read `docs/DATABASE_MIGRATION.md` and bring up disposable PostgreSQL. Apply migrations with the administrative connection, then start ZEROVANT with a restricted runtime role and verified HTTPS.
2. Follow `docs/OAUTH_SETUP.md` for isolated GitHub and Google issuer settings, callbacks and environment configuration. Live login requires authorized provider accounts. Guest mode remains available for public URLs and YAML.
3. After authorized live App configuration and successful sign-in, open **Connect GitHub** as workspace owner. Verify installations, choose an authorized repository, start a manual scan and inspect its commit. Use **Disconnect** when access should end.
4. For monitoring, register a public URL or select a connected App repository. Set its interval, run the CLI worker or configure a locally authorized scheduler, and use the monitor list to inspect activity and compare scans. App webhook delivery and Check Runs remain inactive.
5. For a CI gate, use the approved public caller example after its full Action pin is published. Set the path and optional risk or severity thresholds. The summary appears in the run, and JSON, Markdown and SARIF remain runner-local unless published. [GitHub Action guide](../GITHUB_ACTION_INTEGRATION.md)

| Symptom | Check |
| --- | --- |
| Blank UI or buttons do nothing | Open the Flask HTTP origin. The templates use same-origin assets and APIs. |
| Port already in use | Stop the process you own that holds the port or set a documented local port and open the matching address. |
| GitHub request denied | Verify repository visibility, configured authorization, App installation scope and exact target. Check rate limits before retrying. |
| HTTP 422 after YAML submission | Repair syntax or unsupported/empty workflow structure and resubmit. History is created for successful scans only. |
| Auth provider button unavailable | Verify the provider is configured, issuer and callback match, and local HTTPS is trusted. |
| Readiness fails | Check database reachability, TLS, runtime role and schema version. Hosted PostgreSQL requests fail closed. |
| App token unavailable | Verify the private key is securely mounted, readable to the service account and matches the registered App. |

## 11. Infrastructure and financial report

**Actual expenditure: zero.** The current infrastructure is the owner's local workspace, Git repository, local Flask/Python environment, disposable databases and containers, followed by the authorized private GitHub App. No domain, paid plan, billing account or public deployment was created. Short-lived local services can be stopped without losing data written to a configured persistent database.

| Candidate | Constraints and decision |
| --- | --- |
| Render Free | Official docs list idle suspension after 15 minutes, an approximate one-minute wake-up, 750 free instance hours per workspace per calendar month and ephemeral web storage. Bandwidth and build usage can affect billing. Recheck account conditions, including behavior without a payment method, before selecting a free pilot. Never rely on ephemeral SQLite for hosted history. |
| Supabase Free | The pricing page lists two active projects, 500 MB per database, 50,000 monthly active Auth users, 5 GB egress, 5 GB cached egress and pausing after one week of inactivity. Combine application PostgreSQL with the GitHub identity project. Use the second for Google identity, keeping issuers separate. |
| PythonAnywhere Free | Documented restricted outbound internet and limited execution make it a fallback pending verification of provider API reachability and app renewal. |
| Neon | Alternative managed PostgreSQL if the approved free allowance and network conditions fit. Pricing and inactivity terms need verification at deployment. |
| GitHub Actions and App | Existing CI and selected-repository App access can be bounded. Review public/private Actions usage conditions before enabling scheduled activity. Paid runners, overages and extra App permissions remain outside authorization. |

Potential future costs include always-on workers, greater egress, retention, backups, additional identity projects and custom domains. Keep a free subdomain, measure usage, refuse excess work via quotas, retain only needed history, use bounded retries and pause automation when capacity is exhausted. Launch requires verifying the chosen account can continue at zero cost. Cold starts and provider pauses can delay webhooks and interrupt sign-in. Durable jobs help recover after wake-up.

## 12. Platform roadmap and gates

| Phase | Status | Dependencies, remaining work and proof required |
| --- | --- | --- |
| 0 · Standing instructions | Complete | Maintain scope, progress and technical reports after each subsequent phase. |
| 1 · Existing project audit | Verified locally | Repeat audit where new ingestion or trust boundaries are introduced. |
| 2 · Zero-cost architecture | Verified locally, cloud design proposed | Confirm no overage risk, database roles, quotas and availability on the selected service. |
| 3 · PostgreSQL and private records | Verified locally | Validate managed instance roles, TLS, backup and recovery under the real account. |
| 4 · Authentication | Verified locally, live pending | Configure two issuer projects and consent clients. Verify callback, token expiry, rotation and logout in approved environments. |
| 5 · GitHub App | Personal installation access verified live | The protected key, scope, exact commit and denial checks passed. Browser consent, organization enrollment and lifecycle delivery remain separate. |
| 6 · Continuous monitoring | Default-branch monitoring verified locally | Public and selected App repositories use change detection, reconciliation and retries. Approved HTTPS ingress is pending. App PR events and Check Runs require separate permissions. |
| 7 · Reusable GitHub Action | Controlled local run verified with live Git reads | Publication and a GitHub-hosted run remain pending. Runner reports have caller provenance. Hosted uploads remain deferred. |
| 8 · Automated remediation | Validated plans and approval verified locally | Two deterministic edits, immutable validation evidence, opt-in owner approval and a controlled draft PR writer. Live writing requires explicit authorization, a production adapter and the additional GitHub permissions documented in the Phase 8 report. |
| 9 · Public website and dashboard | Unified platform verified locally | One origin for landing, sign-in, guest, guide and workspace. Credentialed provider callbacks and live webhooks await approved external configuration. |
| 10 · Security assessment and benchmark | Verified locally, conditionally ready | Local hardening, recovery and measurements passed. The deployment checklist covers public TLS, managed backups, live identity, ingress limits, artifact security and privacy. |
| 11 · Actual free cloud deployment | Deferred | Requires explicit approval, approved external accounts, verified zero-billing setup, exact endpoints and live security checks. |
| 12 · Automatic deployment and maintenance | Planned | Require protected CI gates, migration checks, rollback, notifications and dependency maintenance. |

## 13. Technical interview and viva

1. **What does ZEROVANT inspect?** GitHub Actions workflow definitions and their declared security-relevant behavior.
2. **Why inspect CI workflows?** They can run with repository and deployment trust, so configuration mistakes can have operational consequences.
3. **What value does a chain add?** It groups related findings into a concrete review path rather than leaving every observation isolated.
4. **Who benefits from the dashboard?** A maintainer can review evidence, check risk changes and discuss fixes with a reviewer.
5. **Why keep a CLI?** It allows local and future CI use with the same engine and no browser dependency.
6. **Why use static analysis?** It can inspect definitions cheaply and safely without executing untrusted workflow code.
7. **What is preserved in parsing?** Structured workflow context and line locations for reviewable evidence.
8. **Why bound YAML aliases?** Repeated references can expand work enough to exhaust memory or CPU.
9. **Why reject an incomplete scan?** Otherwise history can imply a repository's posture improved when a workflow actually failed to parse.
10. **What is a stable fingerprint?** A semantic finding identity derived from rule, file, job and stable step content.
11. **Why omit line numbers from the fingerprint?** Inserting unrelated lines should preserve finding identity.
12. **When can that fingerprint still change?** File, job or meaningful step renames can produce a different key.
13. **How do chains avoid unrelated jobs?** Definitions specify their scope and correlation checks each compatible context separately.
14. **Is the graph a proven exploit?** It is a model of combined conditions and requires environment-specific confirmation.
15. **What drives severity?** Rule and context represent the plausible impact of the emitted condition.
16. **How does a trigger affect a finding?** A deterministic multiplier changes the finding score using the workflow's most significant trigger.
17. **Why rank decay?** It limits the cumulative effect of numerous small findings on the repository score.
18. **How is double counting reduced?** A chain represents its member findings in the repository aggregate instead of counting those findings again as standalone items.
19. **Is a score a probability?** The score is a deterministic ranking index without empirical probability calibration.
20. **Can AI change the score?** Numeric results come from the deterministic engine. AI can only participate in bounded explanations.
21. **What happens when the optional LLM fails?** Templates remain available and scans can still complete.
22. **What does a comparison classify?** Added, resolved and persistent finding fingerprints between scans of the same eligible repository.
23. **Why pin fetched source to a commit?** It makes the snapshot reproducible even after a branch moves.
24. **What is an App installation?** The owner-approved association between a registered GitHub App and a selected set of repositories.
25. **Why separate identity from repository consent?** Authenticating a person does not establish authorization to read repository contents.
26. **Why grant only Contents and Metadata Read?** They support repository identity and source access without allowing modifications.
27. **What is an App JWT used for?** It proves the server holds the App key and can ask GitHub for installation credentials.
28. **Why scope installation tokens to one repo?** It reduces accessible data if a transient credential is exposed or a request is misrouted.
29. **What happens when a grant is revoked?** Lifecycle handling quarantines the grant when detected and subsequent operations revalidate permissions.
30. **Why protect webhook bytes before parsing?** The exact raw body is what the sender signed. Parsing or reserialization may change it.
31. **What stops a webhook replay?** Persisted delivery claims and endpoint-specific event/freshness validation prevent repeated processing.
32. **What does PKCE prove?** The code redeemer knows the verifier linked to the original browser authorization request.
33. **What is OAuth state?** A one-use value binding the returning authorization response to an initiated session.
34. **Why validate issuer and audience?** A correctly signed token for another provider or recipient cannot authorize this application.
35. **Why avoid email-only account linking?** A matching address is insufficient proof of control of an existing application identity.
36. **Why keep application sessions separately?** The application controls scope, expiry and revocation independently of upstream tokens.
37. **Why retain SQLite?** A local user can keep durable history with low operational effort.
38. **Why use PostgreSQL when hosted?** It provides transactional concurrency and database-enforced row policies for shared infrastructure.
39. **What does RLS add beyond route guards?** It denies rows even when a query omits a particular workspace filter.
40. **Why separate migration and runtime roles?** Schema and ownership privileges could let routine requests bypass constraints if combined.
41. **What is an IDOR?** Access to someone else's object by manipulating a visible identifier. Authorization must cover the specific object.
42. **How do guest sessions differ?** Guests can scan permitted public sources and submitted YAML without private workspace access or stored history.
43. **How do workers isolate jobs?** They claim bounded leases and resolve evaluation inside the explicitly authorized tenant context.
44. **What is the risk of a free host cold start?** An event or OAuth callback may time out while the service starts. Durable reconciliation helps compensate.
45. **Why test a real PostgreSQL instance?** A mock cannot validate policy semantics, transaction scoping or concurrent writes.
46. **Why test Chromium?** Browser tests exercise JS, CSP, layout entry points and navigation in an actual rendering engine.
47. **What does precision measure?** The fraction of predictions matching labels.
48. **What does recall measure?** The fraction of labelled instances the tool found.
49. **Why report shared-rule recall?** Two tools can cover different concepts. A shared-label view clarifies comparable coverage.
50. **What biases the benchmark?** Small corpus, author labels and partial tool assistance make the estimates corpus-specific.
51. **Why does a self-audit score of zero have limits?** It means the tested configuration produced no scored modeled condition at that revision.
52. **How do suggestions differ from an automated PR?** A suggestion is text for review. An automated PR would authenticate writes and need independent authorization, validation and audit.
53. **When should the pilot refuse a scan?** Refuse on missing authority, invalid input, quota exhaustion or incomplete source.
54. **What is verified live?** The new key authenticated the App, GitHub granted read-only access to one repository, an exact-commit scan succeeded, and GitHub denied a private repository outside the installation.
55. **What is the zero-cost design trade-off?** Strict spending controls reduce availability and throughput. Bounded jobs and retention make a small pilot feasible.
56. **Why reject a partial scan?** A missing workflow can hide findings. A failure keeps the prior successful result distinguishable from a newly clean scan.
57. **Why measure tenant isolation against real PostgreSQL?** Row policies, grants and transaction scope can behave differently from mocked responses.
58. **What does a 429 during a load test mean?** Admission rejected the request. Count it separately from useful throughput and from server faults.
59. **What does an SBOM tell an operator?** It records component versions in the measured environment. Advisory coverage and the deployed OS still need separate verification.

## Glossary

| Term | Meaning |
| --- | --- |
| CI/CD | Continuous integration and delivery/deployment. |
| Finding | A rule's evidence-bearing observation at a source location. |
| Chain | A group of scoped findings that form a modeled path. |
| Tenant | An independently authorized workspace in shared infrastructure. |
| RLS / RBAC | Database row restrictions and operation privileges assigned through roles. |
| PKCE / JWT | A code-exchange proof mechanism and a signed claims format. |
| HMAC | A keyed message-authentication digest. |
| CSRF / SSRF / IDOR | Browser request forgery, server-side request forgery and access to an unauthorized object by its reference. |
| CSP | Browser policy restricting which assets and actions a page may load or execute. |
| Lease | A time-limited durable claim on a job. |
| Cold start | Start-up delay before an idle service can process a new request. |

## References

- Project evidence: [Progress](../../PROJECT_PROGRESS.md), [changelog](../../CHANGELOG.md), [architecture](../CURRENT_ARCHITECTURE.md), [readiness](../PRODUCTION_READINESS.md) and [test report](../TEST_REPORT.md).
- Technical foundations: [scoring](../scoring.md), [rules](../rules.md), [chains](../attack_chains.md), [security review](../security_review.md), [identity](../IDENTITY_SECURITY.md), [database](../DATABASE_ARCHITECTURE.md) and [tenant isolation](../TENANT_ISOLATION.md).
- Integration and setup: [App architecture](../GITHUB_APP_ARCHITECTURE.md), [App setup](../GITHUB_APP_SETUP.md), [OAuth setup](../OAUTH_SETUP.md), [monitoring](../monitoring.md) and [hosting options](../ZERO_COST_ARCHITECTURE.md).
- Phase 6 operations: [continuous monitoring](../CONTINUOUS_MONITORING.md), [webhook processing](../WEBHOOK_PROCESSING.md) and [background jobs](../BACKGROUND_JOBS.md).
- Phase 7: [Action integration](../GITHUB_ACTION_INTEGRATION.md), [distributed scanning](../DISTRIBUTED_SCANNING.md) and [completion report](phase_07_github_action.md).
- Evaluation artifacts: [benchmark report](../../benchmark/results/benchmark_report.md), [benchmark CSV](../../benchmark/results/summary.csv) and [public workflow study](../../study/results/report.md).
- [GitHub App registration documentation](https://docs.github.com/en/apps/creating-github-apps/registering-a-github-app/registering-a-github-app) and [installation access tokens](https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/generating-an-installation-access-token-for-a-github-app).
- [Supabase pricing](https://supabase.com/pricing), [Render Free documentation](https://render.com/docs/free) and [PythonAnywhere free account features](https://help.pythonanywhere.com/pages/FreeAccountsFeatures/).
- [Phase 8 completion and security evidence](phase_08_automated_remediation.md) · [Remediation permission and isolation model](../REMEDIATION_SECURITY.md)
- [Phase 9 completion evidence and accessibility measurements](phase_09_dashboard_ux.md) · [Dashboard onboarding](../DASHBOARD.md) · [Local platform](../LOCAL_PLATFORM.md)
- [Phase 10 completion report](phase_10_security_assessment.md) · [Deployment readiness checklist](../DEPLOYMENT_READINESS.md)
- Source baseline is local Git revision `3c03ab416e042861574cb53e84d4236c8f7dd36a`. Run `git show --stat 3c03ab4` in the development checkout. The owner-supplied roadmap remains an external project brief.

<!-- Rebuild with python docs/reports/render_technical_report.py using the free Markdown and Playwright packages with Chromium installed. -->
