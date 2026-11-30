# Authentication architecture

Hosted PostgreSQL can use Supabase Auth for GitHub and Google. Supabase handles the upstream provider login. ZEROVANT handles tenant membership, workspace selection, private scan access, and its own browser sessions. The standalone SQLite tool and existing operator-provisioned staging configuration remain available. Supabase mode accepts only sessions established through the provider flow.

```mermaid
sequenceDiagram
    participant B as Browser
    participant Z as ZEROVANT
    participant S as Provider-specific Supabase Auth
    participant D as PostgreSQL
    B->>Z: POST sign-in or explicit link
    Z->>D: Store expiring browser binding and PKCE verifier
    Z-->>B: SameSite Secure cookie and same-origin continuation
    B->>S: Provider sign-in with S256 challenge
    S-->>B: Redirect with one-time code
    B->>Z: Exact provider callback with code and binding cookie
    Z->>D: Atomically consume bound flow
    Z->>S: Exchange code, fetch JWKS and authenticated user
    Z->>D: Resolve identity and issue an opaque local session
    Z-->>B: Clean redirect to dashboard or account
```

On first sign-in, a transaction creates a user, personal workspace, owner membership and identity reference. For returning users, the stable key combines the configured Supabase issuer with the validated upstream provider subject. The application syncs a bounded display name and keeps email out of its identity mapping. Owner, editor and viewer decisions still come from database memberships and tenant policies.

The continuation page opens the provider in a fresh top-level navigation. The existing CSP continues to restrict form submissions and all scripts to the application origin.

The Account menu opens profile and workspace management. Switching requires a real membership. To link a sign-in method, sign in to the existing account and start a second OAuth flow from Account within five minutes. The new identity must be verified and available. An identity already attached to another account stays attached there. Link completion rotates the browser session.

Guest scanning is available from the sign-in page. It uses the existing bounded scanner for public GitHub repositories and workflow YAML. Findings, risk score, and available suggestions appear on the guest page. Leaving the page ends access to the result.

Provider sign-in grants no repository access. Private repository authorization is handled in the later GitHub App phase. See [tenant isolation](TENANT_ISOLATION.md), [setup](OAUTH_SETUP.md), and [identity security](IDENTITY_SECURITY.md).
