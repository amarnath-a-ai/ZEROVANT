# Distributed workflow scanning

The reusable Action moves on-demand analysis to a caller-controlled runner. Hosted polling and App push monitoring remain separate paths. An external workflow's output has caller-run provenance and is not an independently verified ZEROVANT workspace scan.

```mermaid
flowchart LR
    Trigger[Push, PR, manual or schedule] --> Runner[Caller Linux runner]
    Trusted[Pinned Action and pinned wheels] --> Runner
    Runner --> Ref[GitHub-provided repository and exact SHA]
    Ref --> API[Read-only Git commit, tree and blob API]
    API --> YAML[Verified regular YAML files]
    YAML --> Engine[Shared parser, rules, chains and scorer]
    Engine --> Reports[Runner reports and job summary]
    Reports --> Gate[Optional CI threshold]
```

## Trust and resource boundary

- The runner takes the repository and commit from GitHub's reserved event context. It ignores event payload refs, fork head repository names, user-supplied URLs and caller commit overrides. The PR merge SHA identifies the proposed repository state. A missing merge ref fails closed. [GitHub Actions context](https://docs.github.com/en/actions/reference/workflows-and-actions/contexts)
- The Action never checks out or imports the scanned repository, runs its shell commands, invokes its actions, or uses its scripts to install dependencies. Requests use a fixed GitHub API host with no redirects. Only the caller's ephemeral read token is passed to the scanner. No ZEROVANT App key, installation token or shared PAT is needed. [Git tree API](https://docs.github.com/en/rest/git/trees) · [Git commit API](https://docs.github.com/en/rest/git/commits)
- Git object identifiers, sizes and mode are validated. The loader follows bounded directory trees and accepts only regular workflow blobs, verifies each Git blob digest and rejects unsupported paths, oversized snapshots, symlinks, empty targets and invalid workflow definitions. Limits are 50 workflows, 1 MiB per file, 2 MiB total decoded source, a 45-second Git API budget and a 120-second scan step limit.
- Operational errors leave no valid completion status. A successful scan writes fixed-name reports under a fresh temporary runner directory. Artifacts are neither uploaded nor sent to the application. The job summary omits repo-controlled evidence and shows the policy result and aggregate metrics.
- Run the pinned Action in a dedicated, minimal-permission job. Fork workflow content is untrusted, including changes to the caller workflow or attempts to avoid an audit. Protect any mandatory policy workflow through repository controls. A caller's JSON cannot prove to a third party it ran unmodified.

## Hosted uploads are deferred

Phase 7 introduces no external results endpoint or credential. This avoids opening a tenant-write path before live hosted deployment and producer identity are validated. A future integration should verify a repository-scoped workload identity, bind issuer, audience, repository ID, workflow identity, run ID, run attempt and SHA, and make the receipt single-use. It should rate-limit uploads, reject cross-tenant writes and label external attestations separately from independently reproduced scans.

## Free execution

Use the [example caller](../deploy/zerovant-action.yml.example) with a standard GitHub-hosted runner on an authorized public repository. The job policy can fail CI without a webhook or a continuously running worker. Keep the example inactive until the exact Action revision is published with owner approval. If a scheduled job is delayed, a later run audits the exact SHA assigned to that run. Verify current runner, storage and billing settings before any paid-risk activation. [GitHub Actions billing and usage](https://docs.github.com/en/actions/concepts/billing-and-usage)
