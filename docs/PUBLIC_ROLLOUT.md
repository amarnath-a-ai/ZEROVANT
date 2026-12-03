# Public rollout checkpoint

The live Free service runs the approved YAML-only digest `sha256:3189995fdc5fab2a177721cfeb30611f181a91963f90a802aa6a513b56f4c29d`. Keep `ZEROVANT_RENDER_PREVIEW=yaml`, the existing HTTPS origin and the rollback deployment. GitHub v1.1.0 remains an immutable prerelease. The guest-form initialization fix was merged after its tag.

## Guest experience

The rollout branch uses the existing guest request and result surface. The dashboard shows the measured risk score, severity distribution, workflow count, findings and hypothetical attack paths. The request-local in-memory store is closed after the response. It exposes no guest history route. The landing page points to the existing GitHub release, installation guides and checksums.

In a repository-enabled local workspace, guests can select the repository, revision and optionally an immediate workflow filename. The server validates the repository and filename, resolves the revision, and reads the selected regular file only through the commit-pinned GitHub listing. Clearing the filename requests a repository scan. The download and GitHub source links refer to the actual scan scope and immutable commit. The extension only prefills the selection. The guest still submits it explicitly.

## Hosted repository gate

Render documents TLS termination at the load balancer. The existing image ignores forwarding headers and the recorded support exchange did not establish a trusted per-client identity contract for this service. The current shared limiter and exact browser origin do not establish client identity. Keep repository input disabled on Render pending an ingress signal whose provider-generated value cannot be supplied by the caller. Verify spoof resistance and rate isolation on two controlled clients before approving any broader exposure. Do not guess proxy peers or add a shared personal token. [Render web services](https://render.com/docs/web-services)

Retain one bounded scan slot and a shared request budget. Add a separate repository-specific budget sized to the measured anonymous egress quota, including GitHub REST calls per scan and secondary rate limits. Retest public-only retrieval, redirects, mismatched refs, malformed or oversized upstream payloads, response redaction, cross-origin and private-route denial. Measure Linux amd64 worst-case memory and timeout recovery within the existing Free service limits before enabling the repository route. The existing app presents an upstream backoff error while paste scanning remains available. [GitHub REST limits](https://docs.github.com/en/rest/using-the-rest-api/rate-limits-for-the-rest-api) · [Render Free constraints](https://render.com/docs/free)

## Authentication and workspaces

Reuse the separate Supabase provider projects, server-side PKCE and state checks, app-managed secure sessions, and PostgreSQL runtime roles. Live sign-in, callback and logout checks, identity linking, RLS isolation and tester enrollment belong in a separately authorized hosted verification window. Never enable workspace routes to test the guest replacement. Keep the GitHub App read-only. Treat continuous monitoring as on-demand until a verified free scheduler can tolerate Render cold starts and Supabase inactivity suspension. [Supabase PKCE](https://supabase.com/docs/guides/auth/sessions/pkce-flow) · [Supabase plan constraints](https://supabase.com/pricing)

## Release gates

1. Choose whether to ship the UI on an interim YAML-only image or wait for the repository gate. For either scope, create a reviewed image from an exact revision. Record its Linux amd64 digest, scan the final artifact, check resource limits, then seek approval for that artifact and its residual risks. Preserve the known-good digest and configuration.
2. If the guest release scope changes, verify its precise external route matrix, then test the real guest flow and rollback on the existing Free service only after approval.
3. Verify the extension with branded Chrome and Edge, and build the wheel and ZIP from one new version and revision. Keep the v1.1.0 assets intact. The release notes must state whether hosted repository handoff is available. Update website links only once the new downloads are published and independently verified.

### Interim YAML-only candidate

The local Linux amd64 manifest is `sha256:3189995fdc5fab2a177721cfeb30611f181a91963f90a802aa6a513b56f4c29d`. The saved archive checksum is `c34c7a26d6b6625274a897af4482b5547521e411658aec18fb3f78e15a3deb1b`. The existing reviewed image remains available for rollback at `sha256:badbe6e5bc4bca8de9a0a2f5a178d7956b0a978459f9e614a8009f00dddef27b` with YAML preview mode.

The replacement ran as 10001:10001 in a read-only loopback container limited to 0.1 CPU and 512 MiB. Readiness, Developer Tools, route denial, origin enforcement, 413/429, no-store and synthetic scan parity passed. The post-test snapshot was 52.74 MiB. This does not measure peak consumption or anonymous GitHub traffic. Trivy compared both images against its database updated 2026-12-03 19:06 UTC. The candidate had 53 High package entries across 13 CVEs, zero Critical findings, zero new High/Critical entries and zero detected secrets. The scan reported no fixes for those High rows.

The local 1.1.1 wheel and unpacked-extension ZIP passed archive and source checks. A clean environment installed the wheel and scanned the synthetic fixture with the CLI. The four Node extension tests and isolated Chromium popup smoke passed. Automated branded browsers did not load the unpacked extension, so Chrome and Edge manual verification is still required. See [distribution draft](EXTENSION_DISTRIBUTION.md).

The owner approved the interim scope. GHCR verified the public manifest under `v1.1.1-yaml-3189995fdc5f`, and Render deploy `dep-dc8smcq9lscs739p8hig` succeeded with the exact pinned digest, Free compute and auto-deploy disabled. Chromium verified visualizations, findings, attack paths, remediation, JSON download and Developer Tools on the live site. The original fixture matched 13 findings, three hypothetical chains and 99.528227 risk. HTTPS, readiness, no-store, redaction, absence of a session cookie, private route denial, origin rejection, repository-input rejection and HTTP 429 with Retry-After passed. The previously live YAML digest remains available for rollback.

## Phase 12.1 repository candidate

The repository mode is a separate, unpublished Linux amd64 image, `sha256:2ac6d5c1bea24346f4275f10bc04b7f62fd760cb244b16b5c04b157a599be574`. Archive SHA-256 is `d673cb3ea50f1982a0bdfe22225ecb8c19e60abd6333a5b4016cad4dbeec9d66`. It runs as 10001:10001. Trivy using the same database as the deployed YAML image found 53 High package entries across 13 CVEs, zero Critical, zero new High/Critical, zero secrets and no listed fixes for the High entries. These findings are not approved for the repository scope.

The opt-in mode holds one scan slot. Repository scans are limited to one per minute per verified client, twelve per hour shared and forty outbound GitHub API or raw file requests per hour per web process. Limits are 12 workflows, 128 KiB per file and 512 KiB of raw workflow content per scan. The hosted anonymous client has no token and contacts only fixed GitHub hosts. It refuses redirects, enforces exact commit provenance and reports upstream or local exhaustion with backoff guidance. YAML scans remain available when the repository budget runs out. The worker's rate state resets on restart, and shared Render egress can reach GitHub's quota sooner. [GitHub REST limits](https://docs.github.com/en/rest/using-the-rest-api/rate-limits-for-the-rest-api)

Repository mode requires explicit, provider-verified ingress socket addresses in `ZEROVANT_RENDER_REPOSITORY_PEERS`. It rejects an unverified peer, missing or ambiguous edge identity and prevents forwarding headers from influencing TLS trust. The per-client key hashes the canonical IPv4 address or IPv6 /64 with a process-only secret. Render's documentation establishes that its proxy terminates HTTPS and forwards client-IP information. Its own guidance still requires verification of caller-header handling and immediate ingress on the actual service. No confirmed peer list or client-header overwrite contract is available for this specific service yet. Do not populate the variable with guessed addresses. [Render proxy guidance](https://render.com/articles/how-to-proxy-analytics-through-your-own-domain)

With the candidate network disabled and a controlled upstream fixture, two 12-workflow scans of 504 KiB each ran at 0.1 CPU and 512 MiB with median 4.998 s, range 4.800–5.195 s and peak process RSS 50.65 MiB. At 40 outbound calls, a third scan returned 503 with Retry-After, and YAML still passed. One hundred affected Python tests and Ruff passed. This measures the candidate on the local Docker host and excludes real GitHub latency and Render cold starts. Render's Free dashboard showed the capacity limit but withheld application CPU and memory charts behind paid compute.

Before requesting expanded public exposure, obtain the provider's service-specific peer and header behavior, then agree to a bounded hosted ingress validation using only controlled test requests and no recorded client IPs. Verify per-client separation, actual egress availability and request timing on the existing Free service. Seek separate approval for the exact candidate, wider route scope and residual image risks. Keep the existing YAML deployment and rollback configuration until those conditions pass. Phase 12.2 stays gated behind Phase 12.1.

## Release numbering

The project follows Semantic Versioning. Version 1.1.1 fits a bug-fix-only release containing the already merged form fix. The rollout adds backward-compatible functionality through selected-workflow scanning and extension handoff. Use a 1.2.0 candidate for a release that includes those features. The current 1.1.1 wheel and ZIP remain verified local artifacts for the exact PR #2 source. Choose and approve the release scope before producing any differently versioned artifacts. Keep v1.1.0 intact. [Semantic Versioning](https://semver.org/spec/v2.0.0.html)
