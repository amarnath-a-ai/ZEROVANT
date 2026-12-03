# Public rollout checkpoint

The live Free service stays on the approved YAML-only digest `sha256:badbe6e5bc4bca8de9a0a2f5a178d7956b0a978459f9e614a8009f00dddef27b`. Keep `ZEROVANT_RENDER_PREVIEW=yaml`, the existing HTTPS origin and rollback deployment. GitHub v1.1.0 remains an immutable prerelease. The guest-form initialization fix was merged after its tag.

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

With separate owner authorization, the interim rollout can publish exactly this image to the existing public GHCR package and update the existing Free Render service by digest in YAML mode. Confirm the tag and manifest anonymously and retest hosted readiness, ephemeral scan behavior and forbidden routes. Roll back to the recorded live digest if a mandatory hosted check fails. Accepting this candidate's documented OS advisories requires separate approval. Nothing has been published or deployed from the rollout branch.
