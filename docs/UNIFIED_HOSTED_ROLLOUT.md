# Unified hosted rollout

Set `ZEROVANT_RENDER_PREVIEW=unified` only on the approved Render candidate. Use the existing exact HTTPS origin, Supabase identity projects, restricted PostgreSQL runtime connection with verified TLS, one Gunicorn worker and direct GitHub egress. The managed retention migration is required. Verify the active hourly retention job and its latest successful run before accepting persistent user data.

Guest YAML, public repository and extension results remain in memory and use no-store. Workspace sessions, saved scans, comparisons, exports and roles use PostgreSQL. Public GitHub data uses the existing dedicated public credential and global request budget. Guest repository scans, authenticated repository scans and on-demand monitor checks share two admissions per hour. YAML has its own admission limit. One execution slot bounds work across the service. The extension continues to reject session credentials.

GitHub App configuration is optional. Use only the existing read-only App, with explicit installation verification and repository selection. Validate pinned scans, revocation and tenant denial on an approved test repository. Validated remediation supports timeout and checkout credential persistence changes. Live PR writing stays off.

Check now runs one selected monitor in the caller's workspace. Existing lease expiry, workspace quotas and upstream throttling apply. Render Free sleeps when idle. Scheduled callbacks and webhooks stay disabled in this profile. An operator-controlled local `monitor-due --limit 1` run is a zero-cost option for intermittent checks. Review any hosted scheduling separately against current provider limits.

Before rollout, record the current healthy digest and configuration, verify anonymous access to the rollback image, confirm Free status and refresh the candidate vulnerability assessment. Obtain approval for the exact digest and enabled surface. Stage both approved provider tests, two test workspaces, export and comparison, an approved App installation, and native browser popup checks within the repository quota. Confirm guest access through the same origin. Switch back to the recorded deployment and guest profile if readiness, scope, isolation or essential functionality fails.

Reports use the v1.3.0-rc.1 research engine. Optional SBOM and cross-workflow research prototypes remain experimental. See `docs/research/RELEASE_SCOPE.md` for evidence and limits.
