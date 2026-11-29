# Production readiness audit

Roadmap Phase 1 audited the current Flask app, CLI, persistence, dashboard, workflows, and documentation. Local verification supports the claims below. Public hosting remains deferred until roadmap Phase 11 and explicit owner approval.

| Capability | Evidence | Current limit |
| --- | --- | --- |
| Static workflow analysis and remediation | Rule, parser, correlation, scoring, and explanation tests. The bundled demo runs real before-and-after scans. | Static findings describe a condition in the input. They cannot establish runtime reachability or all organization and runner controls. |
| SQLite persistence and comparison | Durable file-backed scan writes and reads through a restarted Flask app. Monitor lease recovery and duplicate suppression have regression coverage. | Flask and workers use SQLite. Local PostgreSQL scan persistence and row-level security were verified separately. Control-plane migration, retention and cloud persistence are pending. |
| Local public, private, and pasted inputs | Public GitHub loading was verified anonymously. Private token handling is covered with fixtures. Pasted YAML and sandboxed local inputs are exercised through tests. | No live authorised private repository was used in the audit. The self-hosted operator controls the local PAT. |
| Hosted workspace isolation | Tests deny cross-account access to scans, repositories, history, comparisons and monitor actions. Chromium exercised HTTPS sign-in, scanning and sign-out in local staging. | Operator-provisioned accounts remain the current implementation. OAuth, guests, organization roles and a hosted private GitHub grant are pending. |
| Monitoring and signed automation | Public checks use immutable GitHub refs. Tests check bounded execution, stored replay protection and recovery. A loopback signed worker callback completed a live public scan. | No public runner schedule or live webhook has been configured. Authenticated hosted private repository monitoring and remediation PRs are pending. |
| UI and project CI | Chromium tests exercise real dashboard actions and CSP. The committed CI workflow and scheduler example are scanned by ZEROVANT. | Public ingress, provider availability, OAuth redirects and GitHub production permissions require separate external verification. |
| Rejected scans | Empty, malformed and partly malformed local and GitHub inputs return HTTP 422 and leave no repository or scan history. The signed local webhook also rejects malformed workflows. | The scanner remains limited to supported local files and workflow files returned by GitHub. An upstream listing that silently omits a file is outside this validation. |

## Before a public release

1. Reverify runtime quotas, privacy-preserving logs, health checks and recovery in the eventual hosting environment. Local staging and a SQLite restore have already been exercised.
2. Extend the locally verified PostgreSQL scan storage and tenant isolation to the web and worker control plane. Verify the final runtime role and recovery on the approved database.
3. Verify OAuth tokens, session handling and provider identity. Check installation grants and revocations before allowing private repository data.
4. Test monitoring retries, authenticated artifacts and opt-in remediation under cold starts and bounded free-tier resources.
5. Complete the roadmap security assessment and resolve critical authentication or data isolation findings before enabling public ingress.

No billing, account enrollment, or infrastructure activation is part of this audit. See [measured results](TEST_REPORT.md) and [roadmap checkpoint](../PROJECT_PROGRESS.md).
