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
    Fix --> SQLite["SQLite scan records"]
    SQLite --> View["REST reads, dashboard and comparison"]
    PublicPush["HMAC-verified public push"] --> Queue["SQLite leases and schedules"]
    Queue --> Monitor
```

## Runtime boundaries

| Path | What it does | Current boundary |
| --- | --- | --- |
| Local CLI and Flask | Read public GitHub, paste or local files and scan through the same engine. CLI can export table, JSON or SARIF. | Flask defaults to loopback. Local-path HTTP needs an explicitly restricted root. The trusted operator can configure a read-scoped GitHub PAT for private repositories. |
| Accounts and sessions | Provision a user through the operator CLI. A session selects the account's workspace and its SQLite file. | Requires HTTPS and exact origin for browser writes. Holds password hashes and revocable session digests in a separate database. Hosted requests cannot access the local filesystem or process PAT. |
| Public monitoring | Track a public repository's default branch, resolve a full commit, fetch its exact workflows and write one result for each monitored commit. | An explicit worker claims and releases durable leases. The public GitHub client is anonymous. Incomplete workflow inputs do not replace an earlier complete result. |
| Webhook intake | The local integration validates a signed push or supported PR event and checks the signed commit. Hosted public intake advances existing schedules and a different signed endpoint executes one due check. | Raw-body HMAC, repository allowlists, replay controls and request bounds apply. The hosted routes require separate secrets and refuse private push signals. |
| Presentation | Inspect overview, evidence, graphs, scan history and suggested changes. | Requests read existing scan records. CSP is self-only and the browser libraries are vendored. Hosted stats, histories and comparisons are scoped to the active account. |

## Data flow and invariants

| Scan input | Entry and ingestion | Verification |
| --- | --- | --- |
| Public GitHub | Flask validates the repository URL and optional ref before `GitHubClient` reads workflow files. Hosted mode uses anonymous access. The public monitor additionally pins the commit and validates the download path. | Live anonymous scan of ZEROVANT at `45bdabb0e748c784898fbeb50b0c4f2a0d6aae90`. |
| Private GitHub | The local API uses its server-configured PAT with the fixed GitHub API host. Raw downloads omit the Authorization header. Hosted mode disables the shared PAT and legacy integration. | Authenticated API scan and persisted output verified with a mocked upstream. Live private access remains unverified. |
| Pasted YAML | The API accepts a bounded JSON string. The parser's explicit `pasted.yml` identifier keeps the input on the text path. | Valid and malformed input tests, plus file-backed SQLite verification across Flask instances. |
| Local files | The CLI accepts a file or directory. HTTP requires a configured local scan root. The loader discovers workflow YAML and enforces path containment and per-file limits. | Fixture demo, Chromium scanner tests, and empty and malformed directory regressions. |

`POST /api/scan` calls `app/pipeline.py`. The pipeline rejects discovered malformed workflows and empty input before it creates a repository or scan record. The CLI uses the same parser, rules, correlation and scoring through its separate reporting path. The API and demo persist workflow metadata, findings, chains and explanations. The dashboard reads these via `/api/scans/<scan_id>`, `/api/stats` and the repository history and comparison endpoints. Its vendored chart and graph libraries render stored results.

The legacy webhook verifies its signature and allowlist before claiming a receipt and invoking the scanner at the signed commit. A rejected scan leaves the receipt claimed and creates no scan. Hosted automation uses the separate routes and scheduler described above. The repository's [CI workflow](../.github/workflows/zerovant-audit.yml) uses pinned actions, read-only contents, Chromium and the scanner's workflow audit.

- `app/ingest` and `app/parser` enforce source, size and structure limits and retain YAML source locations. Scan paths do not execute or import workflow code.
- `app/rules` and `app/correlation` emit deterministic findings and chains before `app/scoring` computes risk. A fingerprint uses rule, file, job, stable step identity and redacted evidence. It excludes the line and step index.
- `app/explain` builds suggestions and validated optional CLI enrichment. The dashboard uses templates. Score and detection are independent of optional explanations and advisories.
- `app/storage` uses bound SQL values, foreign keys and atomic scan writes. The local database shape stays separate from hosted identities and schedules. Stored findings keep fingerprints for historical comparison.
- `app/__init__.py` and `app/web/hosted.py` select the HTTP security boundary. `run.py` is the local development entry point. The signed automation receivers are registered only in hosted mode.

## Migration boundary

Preserve scan IDs, fingerprints, metadata, score semantics, CLI inputs and SQLite mode. Local PostgreSQL tests verified the scan repository, row-level security and SQLite import. Flask and scheduled workers still use SQLite. Hosted account and worker persistence, quota and retention policies, OAuth and private repository grants remain release work.

See [readiness audit](PRODUCTION_READINESS.md), [test evidence](TEST_REPORT.md), [current progress](../PROJECT_PROGRESS.md) and [security review](security_review.md).
