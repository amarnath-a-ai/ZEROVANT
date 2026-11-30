# Remediation security and permissions

## Boundaries

- The API accepts only stored scan and finding IDs and an explicit local approval flag. It looks up identifiers under the active workspace. User-provided source, diff, owner, branch name, commit SHA and destination URL are outside the request contract.
- PostgreSQL forces row-level security on proposals. Records follow the visibility of their scan and repository, so a revoked grant hides its proposals. Workspace writers may validate, while only owners may approve. Approval records the actor and time once and cannot be updated through the endpoint.
- GitHub App authorization is rechecked before source retrieval. The fixed-host client reads the exact stored SHA, and approval checks the current default branch around the revalidation. Admission reuses scan quotas and the hosted concurrency slot. At most 100 visible proposal records are admitted per workspace.
- Files are restricted to regular workflow YAML paths. Bounded parsing, structural comparison, exact finding reanalysis and a zero-context patch prevent unsupported or excessive changes from appearing as validated. No source is executed or sent to an AI. Proposals retain compact evidence and approval metadata, while full YAML is used only for in-memory validation. The API omits credentials and upstream error details.
- The controlled PR adapter enforces a separate branch, expected-head commits and an idempotent draft lookup. It rechecks authorization before mutations and opens only a draft. Its conditional rollback contract leaves branches alone when creation, ownership or PR status cannot be verified.

## App permissions

**Current App scope stays Metadata Read and Contents Read.** This suffices to verify repository access and fetch workflows at a pinned commit. A future writer would require separate project-owner and GitHub repository approval, and a separately scoped token for the exact repository.

| Additional future permission | Purpose |
| --- | --- |
| Contents Write | Create the remediation ref and commit the one approved file change on that ref. |
| Workflows Write | Required when modifying files in `.github/workflows/`. This permission affects CI/CD behavior and requires separate review. |
| Pull requests Write | Create and track the draft PR. Application rules must prohibit automatic merge. |

No administration permission is required by the proposed scope. Branch rules, fork restrictions and default-branch protections must remain in place. GitHub does not provide the simulated adapter's atomic conditional rollback contract as a general guarantee. A live adapter must resolve that risk, including ambiguous API failures, instead of blindly deleting refs. [GitHub App permissions](https://docs.github.com/en/rest/authentication/permissions-required-for-github-apps) · [Choosing App permissions](https://docs.github.com/en/apps/creating-github-apps/registering-a-github-app/choosing-permissions-for-a-github-app)
