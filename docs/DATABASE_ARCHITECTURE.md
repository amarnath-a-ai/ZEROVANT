# Database architecture

ZEROVANT keeps the scanner and its result contract shared across backends. The Flask application and worker inject the authorized repository before a scan starts. The CLI and the default loopback dashboard use SQLite. Hosted PostgreSQL uses the same scan repository operations with a database transaction bound to the authenticated workspace.

```mermaid
flowchart LR
    Local[Local CLI and dashboard] --> SQLite[(SQLite)]
    Member[Hosted signed-in operator] --> Flask[Flask]
    Provider[Verified Supabase identity adapter] --> Resolve[Resolve issuer and subject]
    Flask --> Resolve
    Resolve --> Scope[Workspace principal]
    Work[Signed ingress or operator worker] --> Lease[Claim one due monitor]
    Lease --> Scope
    Scope --> PG[(PostgreSQL with forced tenant policies)]
    Scope --> Scan[Shared static scanner]
    Scan --> PG
    Guest[Anonymous hosted request] --> Temporary[Request-local scan and result]
```

| Records | Purpose |
| --- | --- |
| `users`, `workspaces`, `memberships` | Active users, personal and organization workspaces, owner/editor/viewer authorization. The migration operator currently provisions personal accounts. |
| `hosted_logins`, `hosted_sessions`, `external_identities`, `oauth_flows` | Existing operator staging sign-in, expiring hashed browser sessions, provider-independent identity mappings, and short-lived single-use OAuth flows. |
| `repos`, `installations` | Repository registration and optional workspace-scoped GitHub installation references. Credentials and installation tokens are excluded. Live App enrollment is deferred. |
| `scans`, `workflows`, `findings`, `chains`, `explanations` | Atomic scan results, including suggested remediation in explanations. Composite keys keep relations within a workspace. Scan comparisons reuse existing fingerprints and record ordering. |
| `monitors` | One schedule and a recoverable job lease per registered watch. The schedule row also holds last and previous scan references, avoiding a separate queue for the current one-pending-job model. |
| `webhook_deliveries`, `monitor_tick_gate` | Replay and rate controls for the existing signed public events and bounded worker. The public delivery receipt keeps a digest and timestamp only. Tenant-specific GitHub App events await the App integration. |
| `usage_quotas`, `audit_events` | Durable admission counters and workspace events for scan admission and monitor changes. Events record actor, action and UTC timestamp, with no raw workflow, evidence or credential fields. |

Hosted PostgreSQL reuses two pooled connections per process with no overflow, a three-second checkout and lock timeout, a five-second connection timeout and a ten-second SQL statement timeout. Workspace settings are transaction-local. For a remote host, startup requires PostgreSQL certificate and hostname verification. The startup probe and `/ready` check the runtime role and database capabilities. `/health` checks application liveness independently.

Each PostgreSQL workspace can admit up to three manual scan attempts per fixed minute and 24 manual or scheduled attempts per UTC day. Admission and its audit event commit together. Monitor creation is serialized per workspace and capped at five monitors. Signed worker lease claims use row locks so concurrent claimers select distinct work. The guest endpoint uses the existing parser and repository in an isolated, request-local SQLite database that closes before the response is returned. It has no lookup ID accepted by the guest endpoint and stores no history.

Live provider verification, App repository authorization and remediation PR writes remain release work. The current worker uses anonymous GitHub reads and serves public repository inputs only. Persistent history and audit records require an operator-defined retention and backup policy before public activation. Process-local guest throttling and the concurrency slot assume the existing single-worker Gunicorn configuration.
