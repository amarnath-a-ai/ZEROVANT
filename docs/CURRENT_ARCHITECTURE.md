# Current architecture

This audit distinguishes the original loopback tool from the opt-in account and monitoring features on the development branch. The roadmap's deployment target is separate from the current runtime.

```mermaid
flowchart LR
    CLI["CLI and demo"] --> Input
    API["Flask scan API"] --> Input
    Monitor["Public monitor worker"] --> Input
    Input["GitHub workflow files, pasted YAML, local files"] --> Parser["Bounded YAML loader"]
    Parser --> Rules["Workflow model and 30 rules"]
    Rules --> Chains["10 correlation patterns"]
    Chains --> Score["Deterministic scores"]
    Score --> Fix["Explanations and suggested patches"]
    Fix --> Storage["SQLite or tenant-scoped PostgreSQL"]
    Storage --> View["REST reads, dashboard and comparison"]
    PublicPush["HMAC-verified public push"] --> Queue["Durable leases and schedules"]
    Queue --> Monitor
```

## Runtime boundaries

| Path | What it does | Current boundary |
| --- | --- | --- |
| Local CLI and Flask | Read public GitHub, paste or local files and scan through the same engine. CLI can export table, JSON or SARIF. | Flask defaults to loopback. Local-path HTTP needs an explicitly restricted root. The trusted operator can configure a read-scoped GitHub PAT for private repositories. |
| Accounts and sessions | Hosted PostgreSQL supports GitHub and Google sign-in through Supabase. The server resolves an opaque session to an active workspace. Existing operator staging remains available. | HTTPS, exact origin on writes, checked JWTs, one-use OAuth state and separate provider projects. Hosted requests cannot access the local filesystem or process PAT. |
| Guest scanning | `/guest` uses the existing bounded scan endpoint to show risk score, findings and suggestions for pasted YAML or public GitHub URLs. | Hosted only. Guest results remain available in the current page and are excluded from persistent history. |
| Public monitoring | Track a public repository's default branch, resolve a full commit, fetch its exact workflows and write one result for each monitored commit. | An explicit worker claims and releases durable leases. The public GitHub client is anonymous. Incomplete workflow inputs do not replace an earlier complete result. |
| Webhook intake | The local integration validates a signed push or supported PR event and checks the signed commit. Hosted public intake advances existing schedules and a different signed endpoint executes one due check. | Raw-body HMAC, repository allowlists, replay controls and request bounds apply. The hosted routes require separate secrets and refuse private push signals. |
| GitHub App | Hosted PostgreSQL workspaces can separately authorize selected repositories and manually scan their workflows at an exact commit. | Owners manage access. Installation tokens are read-only. Signed App lifecycle events quarantine removed repository grants and inaccessible scan history. Verification uses controlled upstream responses. |
| Presentation | Inspect overview, evidence, graphs, scan history and suggested changes. | Requests read existing scan records. CSP is self-only and the browser libraries are vendored. Hosted stats, histories and comparisons are scoped to the active account. |

## Data flow and invariants

| Scan input | Entry and ingestion | Verification |
| --- | --- | --- |
| Public GitHub | Flask validates the repository URL and optional ref before `GitHubClient` reads workflow files. Hosted mode uses anonymous access. The public monitor additionally pins the commit and validates the download path. | Live anonymous scan of ZEROVANT at `45bdabb0e748c784898fbeb50b0c4f2a0d6aae90`. |
| Private GitHub | The local API uses its server-configured PAT. Hosted mode uses a fresh installation token scoped to one verified repository and fetches workflow files over the fixed GitHub Contents API. | Commit pinning, private ingestion and post-revocation history isolation are exercised locally. Live private access remains unverified. |
| Pasted YAML | The API accepts a bounded JSON string. The parser's explicit `pasted.yml` identifier keeps the input on the text path. | Valid and malformed input tests, plus file-backed SQLite verification across Flask instances. |
| Local files | The CLI accepts a file or directory. HTTP requires a configured local scan root. The loader discovers workflow YAML and enforces path containment and per-file limits. | Fixture demo, Chromium scanner tests, and empty and malformed directory regressions. |

`POST /api/scan` calls `app/pipeline.py`. The pipeline rejects discovered malformed workflows and empty input before it creates a repository or scan record. The CLI uses the same parser, rules, correlation and scoring through its separate reporting path. The API and demo persist workflow metadata, findings, chains and explanations. The dashboard reads these via `/api/scans/<scan_id>`, `/api/stats` and the repository history and comparison endpoints. Its vendored chart and graph libraries render stored results.

The legacy webhook verifies its signature and allowlist before claiming a receipt and invoking the scanner at the signed commit. A rejected scan leaves the receipt claimed and creates no scan. Hosted automation uses the separate routes and scheduler described above. The repository's [CI workflow](../.github/workflows/zerovant-audit.yml) uses pinned actions, read-only contents, Chromium and the scanner's workflow audit.

- `app/ingest` and `app/parser` enforce source, size and structure limits and retain YAML source locations. Scan paths do not execute or import workflow code.
- `app/rules` and `app/correlation` emit deterministic findings and chains before `app/scoring` computes risk. A fingerprint uses rule, file, job, stable step identity and redacted evidence. It excludes the line and step index.
- `app/explain` builds suggestions and validated optional CLI enrichment. The dashboard uses templates. Score and detection are independent of optional explanations and advisories.
- `app/storage` uses bound SQL values, foreign keys and atomic scan writes. PostgreSQL forces tenant RLS and verifies active membership on every workspace transaction. Stored findings keep fingerprints for historical comparison.
- `app/__init__.py` and `app/web/hosted.py` select the HTTP security boundary. `run.py` is the local development entry point. The signed automation receivers are registered only in hosted mode.

## Migration boundary

Hosted Flask and scheduled workers use PostgreSQL when configured. The CLI and standalone application preserve SQLite. Scan IDs, fingerprints, metadata and scoring semantics survive SQLite import. GitHub and Google callbacks and private repository authorization were exercised with controlled providers. Live provider verification and a public hosting retention and recovery exercise remain release work.

See [database architecture](DATABASE_ARCHITECTURE.md), [tenant isolation](TENANT_ISOLATION.md), [authentication architecture](AUTHENTICATION_ARCHITECTURE.md), [migration procedure](DATABASE_MIGRATION.md), and [current progress](../PROJECT_PROGRESS.md).
