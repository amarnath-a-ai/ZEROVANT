# Webhook processing

## GitHub App push and lifecycle events

`POST /github-app/webhook` is available when the hosted PostgreSQL App adapter is configured. It requires the configured HTTPS origin and a bounded raw request body. HMAC SHA-256 is checked with the shared constant-time verifier before trusting the JSON object. Allowlisted App lifecycle events preserve the Phase 5 quarantine behavior. A default-branch push uses the bounded GitHub delivery UUID, numeric installation and repository IDs, and the full nonzero `after` SHA. A branch deletion, other branch, tag, PR or fork event is ignored. A push to a fork's own default branch is eligible only if that repository itself was granted and enabled.

```mermaid
flowchart TD
    Input[Bounded raw HTTPS request] --> Signature{Valid HMAC?}
    Signature -->|No| Reject[401]
    Signature -->|Yes| Shape{Allowed event and valid payload?}
    Shape -->|Push| Scope[Find active grant and monitor by numeric IDs]
    Shape -->|Lifecycle| Revoke[Quarantine affected grants]
    Shape -->|Unsupported| Ignore[202 ignored]
    Scope --> Store[Atomically claim receipt and store exact SHA]
    Store --> Ack[202 accepted or duplicate]
    Store --> Full[503 if receipt or queue capacity exhausted]
```

The SQL function routes using the revalidated local installation and repository grant, never a workspace ID from the payload. It checks an enabled monitor and an active owner/editor. It records both a namespaced raw-body digest and a delivery UUID digest, deduplicating an identical body with a new UUID or a reused UUID with a different body. The commit job key adds a third idempotency boundary. The receipt transaction rolls back on a write failure. GitHub network reads and scans are left to the worker. Responses contain coarse states and exclude workflow and repository details. The database retains receipt digests for seven days with a shared cap of 10,000. The signed lifecycle path reuses its existing raw-body replay protection.

Processing ignores the payload's changed-file arrays and checks the canonical snapshot on GitHub. This handles paths added, removed or renamed across pushes whose change list may be incomplete. A late event still carries its exact SHA. The worker verifies the repository again before it uses a short-lived read-only token. If the SHA is no longer the default branch head, the result cannot replace the default-branch baseline.

## Other receivers

- The existing hosted `/api/monitoring/github/push` uses a separate secret and explicit public-repository allowlist. It brings forward the default-branch reconciliation time for an existing monitor. The App receiver provides exact event job persistence.
- `/api/monitoring/worker` uses a third secret and a fresh signed timestamp. Its durable cooldown bounds dispatch and blocks replay.
- The trusted standalone integration is unchanged and uses the separate local secret and repository allowlist.

**Live delivery is disabled.** Enabling it requires an authorized reachable HTTPS origin, configured webhook secret, consent and a verified delivery. No app permission change is required for the implemented push path. PR events need additional read permission. Writing Check Runs needs additional write permission. Pending callback and redelivery verification are tracked in the project progress log. Polling is necessary because GitHub does not automatically retry failed deliveries. [GitHub webhook events](https://docs.github.com/en/webhooks/webhook-events-and-payloads#push) · [Webhook signature validation](https://docs.github.com/en/webhooks/using-webhooks/validating-webhook-deliveries) · [GitHub redelivery](https://docs.github.com/en/webhooks/testing-and-troubleshooting-webhooks/redelivering-webhooks)
