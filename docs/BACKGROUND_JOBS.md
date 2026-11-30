# Background jobs and recovery

PostgreSQL migration `20261130_06` extends existing monitor rows with the last successful scan time and workflow digest. The companion job table stores only workspace, monitor, commit SHA, timestamps, status and attempt count. The monitor row remains the common lease for reconciliation and event work. Both tables have forced tenant row policies. Runtime users continue to operate through workspace transactions or narrow scheduler functions with fixed search paths.

```mermaid
flowchart LR
    Due[Due poll or event] --> Claim[Lock row and claim five-minute lease]
    Claim --> Scope[Use checked workspace principal]
    Scope --> Quota{Admitted by quota?}
    Quota -->|Yes| Verify[Recheck GitHub installation grant]
    Verify --> Scan[Pin source and save static scan]
    Scan --> Finish[Finish matching lease and commit metadata]
    Quota -->|No| Pause[Defer to quota reset]
    Verify -->|Transient error| Backoff[Backoff or terminal event failure]
    Claim -->|Worker interrupted| Recover[Recover after lease expires]
```

| Control | Behavior |
| --- | --- |
| Work claiming | PostgreSQL skips locked rows and coordinates with a transaction advisory lock. Only one unexpired lease is allowed per workspace, including for the same repository. Due reconciliation takes priority when picking work for a monitor. |
| Crash before completion | A later worker can reclaim the row after five minutes. A stale lease cannot finish. The same scope and exact App commit produce the same scan ID, so a crash between storing the scan and finishing the lease does not create a duplicate. |
| Retry | Transient upstream or storage errors retry with exponential delay and bounded random jitter. Base delays range from 60 to 480 seconds. A GitHub reset deadline can move eligibility later. A throttled worker stops its current batch. A commit job stops after four attempts, including expired attempt leases. A failed periodic check can be retried on the normal schedule. |
| Parse failure | No successful scan is saved. A job for immutable malformed YAML is terminal. Later commits remain eligible. |
| Quota | Admission counts against the existing daily workspace budget. Quota defers work to the next allowed time without spending an event retry. The separate manual scan path keeps its minute and daily quotas. |
| Queue size | Five monitors per workspace and at most 32 retained push job rows per monitor. Older terminal jobs are trimmed when enqueueing, with up to 23 retained before a new row is added. Pending jobs remain durable. |
| Revocation | Installation or repository grant revalidation occurs before reading App workflow bytes. On revocation the worker disables monitoring, terminates its remaining queued jobs and hides revoked scan results. |

No broker, paid worker or process-local queue is required. Run one bounded batch per invocation and allow persistent monitors to catch up following a cold start. Configure real ingress timeouts, retention/backups and the scheduler before launch. An already leased scan may finish after an operator pauses monitoring. Revocation remains enforced independently by forced PostgreSQL row policies. No service is currently deployed. See [monitoring](CONTINUOUS_MONITORING.md) and [zero-cost architecture](ZERO_COST_ARCHITECTURE.md).
