# Architectural assessment and stop decision

Assessed source: `8737c5aff7aae8ad2b9c46df03f3d1fcb2dc8bd4`.
This is an assessment of analysis capabilities against published advisory
descriptions and the saved observations. It uses static evidence only.

| Mechanism | What the existing architecture establishes | What is missing | Decision |
|---|---|---|---|
| Command-file record integrity | `dataflow.py` propagates symbolic labels across recognized bindings. The opt-in companion in `boundary_evidence.py` identifies a restricted raw write, a known neighboring record and a narrow evaluation sink. | The full advisory requires file provenance through a revision change, typed tracking of record and value integrity, and an interpretation of downstream tool arguments. The parser stores script bodies as text and does not construct a shell control-flow graph. The present writer model cannot establish which guards dominate a write or how a separately interpreted argument is constrained. | **Substantial new analysis.** A narrow syntactic check remains feasible and tested. A reliable end-to-end result needs a grammar-backed representation, command-specific summaries and an explicit unknown state. |
| Cross-workflow artifact provenance | The optional checker can join a unique named producer and a matching run-pinned download, then follow a direct file-to-output transfer to checkout in a job with explicit write permission. | A reliable result needs workflow revision identity, producer trust and run binding, artifact member provenance across intermediate operations, and reasoning about repository, branch, actor and permission guards at the consumer. A repository scan can supply multiple YAML files, while a pasted or selected workflow may contain no producer and the models omit runtime policy and artifact evidence. | **Substantial new analysis and input contract.** A limited offline graph is feasible when a complete, commit-pinned workflow set is available. Runtime trust and actual artifact identity require separate evidence. |

The first-party workflow semantics are described in [workflow commands](https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-commands) and [workflow run events](https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows#workflow_run).
The case labels come from [GHSL-2026-229](https://securitylab.github.com/advisories/GHSL-2026-229_ipdxco_unified-github-workflows/)
and [GHSL-2026-225](https://securitylab.github.com/advisories/GHSL-2026-225_actions_attest/).
The saved comparison records no advisory-specific detections, including the
artifact rerun with both workflows supplied.

The decision is to close the current engineering cycle with both end-to-end
mechanisms deferred. Extending text patterns would leave the central analysis
facts unknown and make an absence of evidence easy to misinterpret. A future
project could set an explicit supported grammar and transfer contract, return
unknown for missing inputs, and require a new unseen holdout after development.
The present optional checks remain research prototypes outside default scoring.

## Claim boundaries

- **Experimentally validated within scope.** Existing direct-interpolation
  behavior held on the first two external pairs, and the scored analyzer
  preserved the frozen benchmark outcome. Two known cross-step misses were
  recovered during development. Those recovered cases are development evidence.
- **Partially implemented and fixture-tested.** Adjacent literal SBOM paths,
  narrow command-file sibling records, and direct artifact-to-checkout
  relationships have authored controls. Those controls establish the modeled
  behavior and do not provide independent accuracy estimates.
- **Unresolved.** Both later advisory mechanisms, broader cross-step
  generalization, cross-workflow runtime trust, dynamic SBOM consistency,
  and independent second-reviewer adjudication remain outside the evidence.
