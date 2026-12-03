# GitHub App architecture

GitHub sign-in identifies a ZEROVANT user. App authorization is a separate flow available to workspace owners, including owners who signed into ZEROVANT using Google. The selected workspace and active role come from the existing PostgreSQL session.

```mermaid
flowchart LR
    User[Workspace owner] --> Auth[GitHub App authorization with state and PKCE]
    Auth --> Discovery[Verify personal owner or active organization admin]
    Discovery --> Install[Choose a verified installation]
    Install --> Register[Select repositories with current App grants]
    Register --> Scan[Manual scan at an exact commit]
    Scan --> History[(Tenant-scoped scan history)]
    GitHub[Signed GitHub events] --> Revocation[Scoped revocation and replay receipt]
    Revocation --> History
```

1. The owner installs the App on GitHub using **Only select repositories**. The setup callback can open the connections page. Its installation ID does not authorize a connection.
2. ZEROVANT exchanges a separate GitHub authorization code for a user token. It lists the App installations that token can access and verifies the user's numeric GitHub ID or active organization administrator role. The token is discarded after discovery.
3. The owner chooses an installation from a short-lived, session-bound offer. The server rechecks the installation with an App JWT and records the verified owner ID and installation ID. An installation belongs to one ZEROVANT workspace.
4. The owner selects individual repositories from that installation. Repository selection and manual scans mint a token restricted to a single repository and verify that the token returns that exact repository and owner. The existing scanner fetches workflow files from the fixed Contents API at the resolved full SHA.
5. Local disconnect, explicit repository revocation, detected upstream grant loss, and signed removal events quarantine private history through PostgreSQL policies. Owners must reverify and reselect repositories to restore access. GitHub-side uninstall and repository selection remain available on GitHub.

The schema extends existing installations, repository records, flow storage, and webhook replay receipts. Each repository grant has workspace, installation, and GitHub repository keys. Scope checks cover history, findings, comparisons, and dashboard aggregates. Phase 6 adds default-branch monitoring of connected repositories with exact-commit push jobs and scheduled recovery. The App webhook queues work without fetching or scanning source. [Continuous monitoring](CONTINUOUS_MONITORING.md) · [Webhook processing](WEBHOOK_PROCESSING.md)
