# Focused command-file and artifact evidence

## Scope

The scored engine at `dfc8cdf5bf2f2a6593c1c2f1f91428adfb196a39` models the
value written under a known command-file key. It does not model the integrity
of neighboring records on the same channel. Its general workflow-run artifact
rule works on one workflow at a time and cannot link the uploaded file and the
privileged consumer's use. The refinement exposes two separate optional checks
in `app.rules.boundary_evidence`. Existing rules, chains, scoring and default
scan output remain the experimental control.

## What the checks establish

**Command files.** The checker follows a recognized untrusted environment
binding and simple copies into a raw single-line append to GITHUB_ENV or
GITHUB_OUTPUT. It tracks replacement of previously observed keys in that
channel, including the same-step scope of step outputs. An observed sibling
key must reach a recognized shell evaluation sink. Quoting alone does not
establish record integrity. A subsequent literal rewrite of that key removes the
earlier evidence. The model excludes reserved environment keys and unsupported
compound writers. It does not interpret shell commands, JSON, multiline
encoding, validation predicates or arbitrary file provenance.
[GitHub workflow commands](https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-commands)

**Artifacts.** The checker requires a unique named PR producer in the supplied
workflow set, a documented single-file artifact upload, and a matching download
pinned to the triggering run in a consumer with explicit contents write.
The consumer must read the corresponding literal downloaded member into a
step output and use that output as the checkout ref. Evidence records upload,
download and checkout locations. The prototype abstains on conditional paths
and clears provenance at unmodeled intervening operations. Abstention does not
prove a guard works. Workflow names and action input relationships provide
static configuration evidence. They do not establish runtime artifact
authenticity, fork eligibility, branch protection, or checkout execution.
[GitHub workflow_run documentation](https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows#workflow_run)

## Verification design

- Positive and negative controls in `tests/test_boundary_evidence.py` cover
  both command files, a literal rebind, a benign sink, literal input, a
  run-pinned artifact link, read-only permission, no matching producer,
  a different artifact name, a trusted trigger, a fixed ref and an unmodeled
  guard. They are authored development fixtures and never execute workflow code.
- The old unseen results in `cross-step-results.json` retain their original
  evaluation classification for the frozen analyzer. Their reuse in this
  cycle is development only. No new holdout is claimed.
- The additional artifact producer files are pinned and hash-locked in
  `boundary-producer-lock.json`. Use the consumer snapshots and manifest from
  `benchmark.research_cross_step --acquire`, verify the saved lock, and fetch
  the two producer URLs as inert files named `commit-dist-before-producer.yml`
  and `commit-dist-after-producer.yml`. Copy the producer lock to that folder
  as `commit-dist-producer.json`. The comparison verifies all hashes.
- Run `python -m benchmark.boundary_refinement --input <folder> --zizmor <exe> --actionlint <exe> --output <report.json>`.
  Use zizmor 1.32.0 and actionlint 1.7.11 from the previous experimental setup.
  The comparator output is a category inventory, not an assertion that a broad
  category identifies the advisory-specific mechanism.

## Development outcomes

The refined checks still miss both previously unseen advisory-specific paths
when reused for development. Neither patched counterpart emits new evidence.
The release workflow requires modeling a repository file input, a complex shell
operation, and downstream interpreter arguments. The artifact case requires
guard-aware tracking of an indirect path and a broader sequence of operations.
Including the producer in both scans does not remove those limitations.

Zizmor emits template-injection for the vulnerable attest consumer and omits
that category for its patch. The category by itself does not establish the
artifact provenance chain. Its release-workflow category inventory is identical
before and after. Actionlint emits no diagnostics on these four consumer
workflow inputs with optional shell linters disabled. These observations
are stored in `boundary-development.json`. They are not comparative
whole-tool rankings.

Both gaps are **partially addressed for the tested patterns**. The documented
advisory mechanisms remain **unresolved**. Generalized control flow, validation
semantics and artifact integrity verification remain future work.

## Regression and measurement

The consolidated run passed 882 Python tests in 115.62 seconds, including
13 new controls and the optional SBOM tests. Its PostgreSQL module skipped
without a disposable connection. Database behavior was unchanged by this cycle.
Ruff passed.

Run `python -m benchmark.boundary_refinement --output docs/research/boundary-performance.json`.
Windows and Python 3.11.9 processed the frozen 90 inputs over 20 alternating
measurements after warmup. The intentionally malformed fixture remained in
parser timing and rejected inputs never entered analysis. Both modes returned
289 scored findings. The optional checks emitted no evidence on this corpus.
Median time was 163.807 ms by default and 165.569 ms with the checks enabled
(1.08% higher). P95 was 169.625 ms and 171.249 ms respectively. This measures
local processing time for these inputs. No frozen labels were changed.
