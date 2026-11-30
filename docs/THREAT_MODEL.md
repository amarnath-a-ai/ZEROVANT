# ZEROVANT threat model

Phase 10 assessment. Hosted mode is the deployment target. Standalone mode is a trusted operator utility bound to loopback by default.

```mermaid
flowchart LR
    V["Guest browser"] --> EDGE["Canonical HTTPS origin"]
    U["Workspace member browser"] --> EDGE
    EDGE --> APP["Flask validation and session boundary"]
    APP --> SCAN["Bounded parser and static analysis"]
    APP --> PG["Restricted PostgreSQL role and forced RLS"]
    ID["Supabase issuer per login provider"] <--> APP
    GH["GitHub REST and scoped App installation"] <--> APP
    GH --> HOOK["Signed delivery boundary"]
    HOOK --> PG
    PG --> JOB["Scheduler with scoped leases"]
    JOB --> SCAN
    VAULT["Protected operator secret storage"] --> APP
    MIG["Separate migration owner"] --> PG
```

Protect the session and PKCE state, provider and installation credentials, database credentials, workspace memberships, scan evidence, private repository identifiers, approval records, monitor leases, signatures, compute capacity and availability. Treat workflow YAML, webhook bodies, headers, repository metadata and evidence as untrusted. The dashboard renders data under a self-only CSP. The scanner reads workflows as text and never executes them. User, workspace and repository identifiers express intent and confer no access.

| STRIDE class | Actor and risk | Control | Residual risk and priority |
| --- | --- | --- | --- |
| Spoofing | Remote caller poses as a browser session, provider user or GitHub delivery | Opaque cookie, one-shot state and PKCE, signed JWT and issuer/audience checks, HMAC and durable receipt handling | High impact if a key or provider account is compromised. Verify live consent and rotation before exposure. |
| Tampering | Authenticated user changes a scan or approval target, or a contributor changes a ref during analysis | Membership and forced RLS, opaque IDs checked against workspace, owner-only approval, exact App commit and revalidation | Public manual scans of moving refs lack the monitoring/App snapshot guarantee. |
| Repudiation | User disputes an approval or monitor action | Stored actor and proposal approval time, scoped operational events and webhook receipts | Publishing the hosted service needs a tested retention and alerting procedure. |
| Information disclosure | Guest or another tenant accesses evidence. Contributor introduces secret-shaped data | Workspace policies, no-store, redaction, attachment exports, least-privilege App tokens, private local ACL | Pattern matching has finite coverage. Legacy backups can retain earlier material. Prioritize before private onboarding. |
| Denial of service | Guest floods scanning, or contributor submits large workflow structures | Body, YAML, file, time, output and concurrency caps, job leases and quotas | A public proxy may collapse client IPs. Protect admission at the edge and verify cold-start/abuse behavior. High operational priority. |
| Elevation of privilege | Viewer acts as editor or owner, or attacker tries to take over worker identity | Server role checks and database policy, separate migration account, runtime permission checks, signed scheduler | RLS assumes the server supplies the right principal. Database credentials and direct network paths need independent protection. |

Reviewer personas included anonymous guest and external caller at HTTP boundaries, authenticated owner, editor and viewer, a second tenant, a revoked or disabled member, and a contributor controlling workflow text. Test evidence and unresolved risks are in [Security assessment](SECURITY_ASSESSMENT.md).
