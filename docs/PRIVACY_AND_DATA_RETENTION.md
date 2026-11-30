# Privacy and data retention draft

Draft for owner review before public launch. This describes current behavior and deployment decisions still needed.

| Data | Why it is used | Storage and deletion |
| --- | --- | --- |
| Provider issuer, subject and display name | Recognize a verified user and label an account | Stored in PostgreSQL. Provider passwords and refresh tokens stay outside ZEROVANT's database. Provider-managed information is subject to its policies. |
| Workspace roles, configuration and sessions | Enforce memberships and role controls | Opaque tokens travel in a secure cookie and only digests persist. Sessions expire or are revoked on logout, disabling or account deletion. |
| GitHub installation and selected repository references | Authorize read-only access and track selected workflows | Workspace-owned records. Revocation removes access to restricted scan evidence. It does not guarantee deletion of historical rows or existing backups. |
| Scan findings, source locations, redacted evidence, scores and workflow fingerprints | Explain results and compare scans over time | Hosted workspaces use PostgreSQL. The scanner retains structured results and workflow digests, not raw workflow text. Snippets can contain parts of workflow content. |
| Monitor and remediation records | Schedule bounded checks, reconcile failures and record approvals | Scoped to the workspace. Backup access remains operator-only. |
| Guest scan data and client rate keys | Produce the current result and prevent abuse | Guest results use an in-memory workspace and are returned with no-store. Client buckets are process-local. Provider and proxy logging must be reviewed separately. |

Provider-backed users can request account deletion with recent authentication and explicit confirmation. The application revokes sessions and deletes personal-workspace data. Organization data and upstream provider accounts require separate handling. Local operator credentials follow the operator administration process, and local SQLite files remain under the operator's control.

Phase 10 confirmed redaction for supported token shapes and configured secrets on tested displays and exports. Legacy records and backups predate this change, and arbitrary text can contain credentials outside these patterns. Establish an approved retention and incident response policy, define a backup expiry period, review legacy exports, and determine how requests involving organization records will be handled before inviting users. The draft does not set retention periods that the hosted platform has yet to enforce.
