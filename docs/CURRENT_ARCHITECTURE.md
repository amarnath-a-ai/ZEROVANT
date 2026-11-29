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

- `app/ingest` and `app/parser` enforce source, size and structure limits and retain YAML source locations. Scan paths do not execute or import workflow code.
- `app/rules` and `app/correlation` emit deterministic findings and chains before `app/scoring` computes risk. A fingerprint uses rule, file, job, stable step identity and redacted evidence. It excludes the line and step index.
- `app/explain` builds suggestions and validated optional CLI enrichment. The dashboard uses templates. Score and detection are independent of optional explanations and advisories.
- `app/storage` uses bound SQL values, foreign keys and atomic scan writes. The local database shape stays separate from hosted identities and schedules. Stored findings keep fingerprints for historical comparison.
- `app/__init__.py` and `app/web/hosted.py` select the HTTP security boundary. `run.py` is the local development entry point. The signed automation receivers are registered only in hosted mode.

## Migration boundary

Preserve scan IDs, fingerprints, metadata, score semantics, CLI inputs and the existing SQLite mode. A future PostgreSQL-backed hosted path needs database policies and independent backend ownership checks. Its account, organization and provider grants require separate migrations and verified role boundaries. Hosted private repository access and OAuth are still future work.

See [readiness audit](PRODUCTION_READINESS.md), [test evidence](TEST_REPORT.md), [current progress](../PROJECT_PROGRESS.md) and [security review](security_review.md).
