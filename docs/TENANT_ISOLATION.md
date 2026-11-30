# Tenant isolation

## Identity and authorization

Hosted mode resolves an opaque Secure, HttpOnly, SameSite browser session to a user and default workspace on the server. The token digest expires after eight hours and password reset or account disable revokes sessions. The app checks the configured HTTPS origin on browser writes. A request header, JSON value, query parameter or path identifier cannot select an account or workspace.

The Supabase adapter verifies the signed access token and the authenticated provider identity before PostgreSQL maps the issuer and stable subject to a user and workspace. OAuth callbacks issue opaque application sessions. Workspace switching checks the session and target membership in PostgreSQL. The application accepts no browser bearer tokens and does not link by email. [Identity security](IDENTITY_SECURITY.md)

| Operation | Authorization |
| --- | --- |
| Hosted dashboard, scan details, repository history, stats and comparisons | Active membership. Every query is scoped, including queries for evidence and suggested fixes. Browser exports derived from those results inherit the same scoped API reads. |
| Scan admission and monitor changes | Owner or editor only. A viewer can read visible data. Likewise, PostgreSQL denies direct viewer writes. |
| Scheduled monitoring | Only correctly signed HTTP invocations or the trusted operator CLI can dispatch work. The scheduler claims a persisted row for an enabled owner or editor and the worker rechecks the stored principal before using the scanner. Completion requires the matching workspace, monitor and unexpired lease. |
| Guest scan | Synchronous result for pasted YAML or an anonymously accessible public GitHub repository. Guest input has no workspace credentials. Guests cannot access dashboard APIs or retrieve results using a scan ID. Responses use `Cache-Control: no-store`. |

Unauthenticated workspace calls return `401`. Authorization failure in a valid session returns `403`. Cross-tenant object identifiers are outside the scoped result set and return `404` on object endpoints.

## Database boundary

The restricted runtime login inherits `zerovant_runtime`. Startup rejects superuser and RLS-bypass access, membership in the schema/table/function owner roles, schema creation rights and common broad PostgreSQL data and server roles. The migration owner runs separately. Never share either database connection with end users.

The app binds its trusted principal with transaction-local settings and checks active membership independently. PostgreSQL forces RLS on scans and other tenant rows. Repository, scan and monitor references include workspace keys. Pooled transactions end before another principal uses the same connection. Private account control tables have no direct runtime grants. Fixed, schema-qualified routines expose narrow authentication and scheduler operations, with execution granted explicitly and a locked search path.

The runtime database login is a trusted server capability. RLS relies on the service to supply the correct transaction principal. It is not a defense against disclosure of that credential or arbitrary SQL execution inside the service. No direct browser database client is supported. Third-party database proxy or hosted role behavior requires verification before activation.
