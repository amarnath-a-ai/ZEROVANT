# Current architecture

The Phase 9 platform serves the public landing, guest scanner, guide and protected workspace from one canonical HTTPS origin. The original standalone Flask and SQLite mode remains available for local use. The public deployment target remains separate from the current loopback runtime.

```mermaid
flowchart LR
    Browser --> Origin["One HTTPS origin"]
    Origin --> Public["Landing, guide, sign-up and guest"]
    Origin --> Login["Existing identity and session checks"]
    Login --> App["Private workspace and authorized exports"]
    App --> Postgres["PostgreSQL with workspace membership and RLS"]
    App --> GitHub["Separate read-only GitHub App grant"]
```

The workspace backs its existing dashboard with scan data, monitored activity and pending validation records. Scan comparisons use stored workflow paths and SHA-256 digests, without retrieving old raw YAML. Changes to older files without digests remain unverified. The launcher preserves the original PostgreSQL volume and standalone SQLite files. [Local launcher](LOCAL_PLATFORM.md) · [Dashboard and onboarding](DASHBOARD.md)

Phase 10 ties browser routes to the complete canonical HTTPS origin, rejects incomplete input before creating scan history, and applies redaction when saving or returning report data. Separate HMAC endpoints and scope checks protect machine-delivered events. [Threat model](THREAT_MODEL.md) · [Security assessment](SECURITY_ASSESSMENT.md)

```mermaid
flowchart LR
    CLI["CLI and demo"] --> Input
    API["Flask scan API"] --> Input
    Monitor["Tenant-bound monitor worker"] --> Input
    Action["Pinned GitHub Action"] --> Blobs["Exact-commit Git API blobs"]
    Blobs --> Parser
    Input["GitHub workflow files, pasted YAML, local files"] --> Parser["Bounded YAML loader"]
    Parser --> Rules["Workflow model and 30 rules"]
    Rules --> Chains["10 correlation patterns"]
    Chains --> Score["Deterministic scores"]
    Score --> Fix["Explanations and suggested patches"]
    Score --> RunnerReports["Runner reports and policy gate"]
    Fix --> Storage["SQLite or tenant-scoped PostgreSQL"]
    Storage --> View["REST reads, dashboard and comparison"]
    PublicPush["HMAC-verified public push"] --> Queue["Durable leases and schedules"]
    AppPush["HMAC-verified App push"] --> CommitJobs["Exact-commit queue"]
    CommitJobs --> Queue
    Queue --> Monitor
```

## Runtime boundaries

| Path | What it does | Current boundary |
| --- | --- | --- |
| Local CLI and Flask | Read public GitHub, paste or local files and scan through the same engine. CLI can export table, JSON or SARIF. | Flask defaults to loopback. Local-path HTTP needs an explicitly restricted root. The trusted operator can configure a read-scoped GitHub PAT for private repositories. |
| Accounts and sessions | Hosted PostgreSQL supports GitHub and Google sign-in through Supabase. The server resolves an opaque session to an active workspace. Existing operator staging remains available. | HTTPS, exact origin on writes, checked JWTs, one-use OAuth state and separate provider projects. Hosted requests cannot access the local filesystem or process PAT. |
| Guest scanning | `/guest` uses the existing bounded scan endpoint to show risk score, findings and suggestions for pasted YAML or public GitHub URLs. | Hosted only. Guest results remain available in the current page and are excluded from persistent history. |
| Monitoring | Track public default branches or explicitly connected App repositories. PostgreSQL compares pinned workflow snapshots and saves changed results. | Durable workspace leases, quota checks and retries bound each invocation. Signed App push jobs retain the exact SHA. Verified workflow removal can resolve findings. |
| Webhook intake | The local integration validates its supported signed events. Hosted public intake advances existing schedules. The App receiver can queue a default-branch push or quarantine a revoked connection. | Raw-body HMAC, replay controls, repository authorization and request bounds apply. A distinct signed tick dispatches one due check. |
| GitHub App | Hosted PostgreSQL workspaces separately authorize selected repositories for manual scanning and monitoring. | Owners manage access. Installation tokens are read-only, repository-scoped and revalidated by the worker. Controlled fixtures cover push and lifecycle handling. Live delivery is disabled. |
| Presentation | Inspect overview, evidence, graphs, scan history and suggested changes. | Requests read existing scan records. CSP is self-only and the browser libraries are vendored. Hosted stats, histories and comparisons are scoped to the active account. |
| Distributed Action | Audit the caller repository at its GitHub event SHA, including the merge snapshot for a PR. | Pinned scanner and wheel lock, repository read token, no checkout or execution of caller code, bounded Git API, runner-local JSON, Markdown and SARIF. No hosted ingestion. |
| Validated remediation | Read an authorized App scan at its pinned commit, make one narrow in-memory edit, and compare structure and scanner findings. Owners can approve the local plan after a fresh grant and SHA check. | Forced workspace row policies, static evidence and no registered remote writer. Draft creation and rollback have controlled verification. |

## Data flow and invariants

| Scan input | Entry and ingestion | Verification |
| --- | --- | --- |
| Public GitHub | Flask validates the repository URL and optional ref before `GitHubClient` reads workflow files. Hosted mode uses anonymous access. The public monitor additionally pins the commit and validates the download path. | Live anonymous scan of ZEROVANT at `45bdabb0e748c784898fbeb50b0c4f2a0d6aae90`. |
| Private GitHub | The local API uses its server-configured PAT. Hosted mode uses a fresh installation token scoped to one verified repository and fetches workflow files over the fixed GitHub Contents API. | Commit pinning, private ingestion and post-revocation history isolation are exercised locally. Live private access remains unverified. |
| Pasted YAML | The API accepts a bounded JSON string. The parser's explicit `pasted.yml` identifier keeps the input on the text path. | Valid and malformed input tests, plus file-backed SQLite verification across Flask instances. |
| Local files | The CLI accepts a file or directory. HTTP requires a configured local scan root. The loader discovers workflow YAML and enforces path containment and per-file limits. | Fixture demo, Chromium scanner tests, and empty and malformed directory regressions. |

`POST /api/scan` calls `app/pipeline.py`. The pipeline rejects discovered malformed workflows and empty scan submissions before it creates a repository or scan record. The PostgreSQL monitor can explicitly pass an empty snapshot once GitHub verifies the exact commit and absence of workflow source. The CLI uses the same parser, rules, correlation and scoring through its separate reporting path. The API and demo persist workflow metadata, findings, chains and explanations. The dashboard reads these via `/api/scans/<scan_id>`, `/api/stats` and the repository history and comparison endpoints. Its vendored chart and graph libraries render stored results.

The legacy webhook verifies its signature and allowlist before claiming a receipt and invoking the scanner at the signed commit. A rejected scan leaves the receipt claimed and creates no scan. Hosted automation uses the separate routes and scheduler described above. The repository's [CI workflow](../.github/workflows/zerovant-audit.yml) uses pinned actions, read-only contents, Chromium and the scanner's workflow audit.

- `app/ingest` and `app/parser` enforce source, size and structure limits and retain YAML source locations. Scan paths do not execute or import workflow code.
- `app/analysis.py` shares rule, chain, and score calculation across the CLI, Flask pipeline and Action. A fingerprint uses rule, file, job, stable step identity and redacted evidence. It excludes the line and step index.
- `app/explain` builds suggestions and validated optional CLI enrichment. The dashboard uses templates. Score and detection are independent of optional explanations and advisories.
- `app/storage` uses bound SQL values, foreign keys and atomic scan writes. PostgreSQL forces tenant RLS and verifies active membership on every workspace transaction. Stored findings keep fingerprints for historical comparison.
- `app/__init__.py` and `app/web/hosted.py` select the HTTP security boundary. `run.py` is the local development entry point. The signed automation receivers are registered only in hosted mode.

## Migration boundary

Hosted Flask and scheduled workers use PostgreSQL when configured. The CLI and standalone application preserve SQLite. Scan IDs, fingerprints, metadata and scoring semantics survive SQLite import. GitHub and Google sign-in callbacks were exercised with controlled providers. The App verified live read-only access to its single installed repository and denial of an excluded private repository. Live sign-in, hosted delivery, retention and recovery remain release work.

See [database architecture](DATABASE_ARCHITECTURE.md), [tenant isolation](TENANT_ISOLATION.md), [authentication architecture](AUTHENTICATION_ARCHITECTURE.md), [migration procedure](DATABASE_MIGRATION.md), [monitoring](CONTINUOUS_MONITORING.md), [webhooks](WEBHOOK_PROCESSING.md), [jobs](BACKGROUND_JOBS.md), [distributed scanning](DISTRIBUTED_SCANNING.md) and [current progress](../PROJECT_PROGRESS.md).
