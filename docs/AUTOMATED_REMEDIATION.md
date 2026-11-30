# Validated remediation

ZEROVANT keeps the existing explanations and suggested diffs for all rules. The **Validate at scanned commit** control is available for two rule types on connected GitHub App scans. Validation reads and rescans the exact stored commit. Repository monitoring still runs without opening changes automatically.

| Rule | Validated edit | Possible behavior change |
| --- | --- | --- |
| `missing-timeout` | Add `timeout-minutes: 15` to the selected runnable job. | A legitimate job that takes longer than 15 minutes would stop early. |
| `persist-credentials` | Set `persist-credentials: false` on the selected ordinary `actions/checkout` step. | Later Git commands may require explicit authentication. |

Other findings, including action pins, changes to permissions and architectural changes, retain human-review guidance. Pinning an action requires a verified version choice. A generated placeholder or a legacy suggestion never becomes an approved edit automatically. YAML anchors, aliases, tags, duplicate keys, ambiguous targets, inline target mappings and unusual checkout credential formatting require manual review.

```mermaid
flowchart LR
    Finding[Stored finding ID] --> Scope[Resolve workspace, grant and exact commit]
    Scope --> Read[Fetch pinned workflow YAML]
    Read --> Edit[Build a narrow in-memory edit]
    Edit --> Compare[Compare YAML structure and rescan both snapshots]
    Compare --> Preview[Tenant-scoped validation evidence]
    Preview --> Approve[Owner explicitly approves local plan]
    Approve --> Preflight[Recheck access, SHA and patch]
    Preflight --> Record[Record approval without GitHub writes]
```

## Preview and approval

1. Open an App-backed scan and select a supported finding in **Remediation**.
2. Click **Validate at scanned commit**. The panel displays the changed lines, repository risk before and after, counts and the behavioral warning. A result may require manual review.
3. After reviewing the validated patch, a workspace owner can select **Approve local PR plan**. Approval rechecks that the default branch still matches the stored scan SHA and that the same edit can be regenerated. The server records a local approval and returns a proposed branch name. This action does not send a write to GitHub.

For example, a straightforward job with a runner label and no timeout can produce this zero-context patch:

```diff
--- before
+++ after
@@ -6,0 +7 @@
+    timeout-minutes: 15
```

The validator edits one workflow string in memory. Before and after, the same bounded parser and deterministic scanner run over the complete workflow snapshot. A structural comparison allows only the expected YAML node change. The targeted fingerprint must disappear, no new finding may appear, no unrelated finding may disappear, and repository risk must not rise. The validated diff contains changed lines only. Its approval is evidence of a static check. Review runtime behavior independently.

## Controlled draft PR workflow

A tested adapter contract verifies proposal identity, repository scope, the exact base SHA and the required write grants. It creates a separate deterministic branch, commits one validated workflow against the expected branch head, and opens an explanatory draft. Existing drafts are reused. A branch collision stops before an update. On a failure, cleanup is safe only when the adapter can prove ownership, expected HEAD and absence of a draft. A late or ambiguous result may require inspection.

Phase 8 runs this sequence with controlled fixtures. It does not install a GitHub writer, enqueue live PRs, or add permissions. Hosted previews and owner approvals work with the existing read-only App and PostgreSQL. Standalone and guest scans retain their original guidance. See [remediation security](REMEDIATION_SECURITY.md).
