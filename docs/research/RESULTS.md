# Research verification checkpoint

Local work only. Production candidate c6369e6 and its reviewed OCI digest are
unchanged. Published v1.2.1 remains the immutable baseline. No research publication
or deployment has occurred; expenditure INR 0.

## Measured results

Frozen 90 workflows, unchanged annotations: TP 260, unmatched 29, FN 0; precision
89.97%, recall 100%, F1 94.72%. This does not reach the aspirational 95% precision.
Unmatched alerts are not automatically independently confirmed false positives.

The original advisory evaluation split now gives TP 5, FP 0, FN 0, TN 5 for the
research implementation, versus baseline TP 3, FP 0, FN 2. The two misses were
used to design this implementation: this is a development regression result, NOT
an independent evaluation or a generalizable 100% recall claim. The original
manifest split names remain intact for reproducibility.

Same-input offline comparison on that advisory split: zizmor TP 5, FP 3, FN 0,
TN 2 (precision 62.5%, recall 100%, F1 76.92%); actionlint TP 0, FP 0, FN 5,
TN 5 (precision undefined, recall/F1 zero). These are mapped injection decisions,
not whole-tool capability rankings. Actionlint is principally a workflow linter.
Raw counts and decisions are in advisory-development-results.json. Its Appsmith
development pair is reported separately, never pooled into the evaluation split.

## Performance ablation

Command: `python -m benchmark.research_performance`. Twenty alternating timed
repetitions after warmup, same 90 inputs, parse plus complete analysis. No network
or repository execution. This is a feature ablation in the research checkout,
not an exact-baseline checkout comparison. No concurrent project tests ran during
measurement; unrelated machine background activity was not controlled.

| Mode | Corpus median ms | Corpus P95 ms | Python allocation peak bytes |
|---|---:|---:|---:|
| Provenance disabled | 160.2586 | 162.5406 | 548230 |
| Action source summaries disabled | 161.9317 | 164.3756 | 531021 |
| Full provenance | 162.6038 | 168.4346 | 531021 |

Full-mode median overhead is approximately 1.46%; P95 approximately 3.63%.
Allocation peaks are tracemalloc measurements, not process RSS. All three modes
returned 289 findings on this corpus, so this experiment measures overhead rather
than new-flow detection benefit. Samples are preserved in performance-ablation.json.

## Verification and limits

Consolidated pytest: 860 passed, one PostgreSQL module skipped, 145.90 seconds.
Chromium coverage is included. The 23 focused data-flow tests overlap this count.
Six separate Node extension contract tests passed. Ruff and git diff checks passed.
Separate disposable PostgreSQL 17 verification passed all 30 tests in 37.99s,
including tenant isolation, migrations, monitoring, retention and remediation
boundaries. Total unique Python cases: 890. Initial disposable-role setup errors
were corrected before the successful run; production databases were not used.

Deep fromJSON nesting is capped at 16 symbolic projections to prevent Python-stack
exhaustion; a 1200-level adversarial expression regression preserves direct
detection in the following step. Unknown expressions remain unknown, not proven
safe. No workflows or Actions were executed.

The existing tests cover supported remediation, graph/scoring and interface
contracts. The semantic review documents remaining shell-model uncertainty.
New independent cross-step cases and a second reviewer remain open.

## External holdout

Two previously unused families were selected after fixing the engine source
(`dataflow.py` Git blob `680b32ad980a3613af024067a76b05eae4312492`). The
[Tapo advisory](https://github.com/JurajNyiri/HomeAssistant-Tapo-Control/security/advisories/GHSA-xccg-43hx-c846)
and [cross-platform advisory](https://github.com/cross-platform-actions/action/security/advisories/GHSA-928q-63gf-mc2x)
identify maintainer fixes. Each before snapshot is the first parent of the fix,
and each after snapshot is the fix revision. The lockfile records URLs, file hashes,
and accepted locations. The evaluation ran locally on inert YAML.

| Tool | TP | FP | FN | TN | Precision | Recall | F1 |
|---|---:|---:|---:|---:|---:|---:|---:|
| ZEROVANT v1.2.1 | 2 | 0 | 0 | 2 | 100% | 100% | 100% |
| ZEROVANT research | 2 | 0 | 0 | 2 | 100% | 100% | 100% |
| zizmor 1.32.0 | 2 | 0 | 0 | 2 | 100% | 100% | 100% |
| actionlint 1.7.11 | 1 | 0 | 1 | 2 | 100% | 50% | 66.67% |

The initial mapping excluded the affected YAML run header at line 20 while the
advisory named lines 21–23. We retained the initial output, checked the block
boundary in the source, and then applied the same corrected mapping to both
versions and all tools. This post-run correction changes location matching,
including actionlint's result. It leaves workflow labels, source hashes and the
scanner unchanged. The cross-platform decision uses a whole-workflow window.
These two cases exercise direct interpolation and show no measured incremental
gain. They exclude every original advisory family, including both tuned cases.

Reproduce with `python -m benchmark.research_holdout <folder> --acquire`, compare
the generated manifest with `holdout-manifest.json`, then run
`python -m benchmark.research_holdout <folder> --output <result.json> --zizmor <exe> --actionlint <exe>`.
For the exact baseline, start in the v1.2.1 checkout and invoke the same script via
Python `runpy.run_path` with the same arguments. The evaluator checks SHA-256
before loading each snapshot. See the saved baseline, initial and final JSON.

## Exact-source performance

`python -m benchmark.research_pair_timing <v1.2.1-source> docs/research/exact-source-performance.json`.
Twenty alternating comparisons on Windows and Python 3.11.9. Each worker
warms up once, times parsing plus analysis, and reads lifetime Windows peak
working set. Each mode returned 289 findings.

| Source | Median ms | P95 ms | Median peak working set |
|---|---:|---:|---:|
| v1.2.1 | 159.453 | 163.789 | 43.63 MiB |
| Research | 163.021 | 167.422 | 43.82 MiB |

Median runtime increased 2.24%. Windows peak working set includes Python startup
and warmup. The feature ablation above isolates provenance within the research
source. Neither measurement estimates hosted latency or resource capacity.

## Unseen cross-step advisory audit

The engine was frozen at commit `60d1b59976a451abcfb8e2257dcd64a968fa5330`
before selecting two unused families. Maintainer fixes identify the patched
revisions. Four workflow snapshots were pinned by commit and SHA-256 before
scanning. No workflow code ran. The audited unit is the advisory mechanism,
which requires linking the untrusted producer and affected consumer. A generic
warning on the same workflow remains a separate observation.

| Advisory | Frozen analyzer, vulnerable revision | Frozen analyzer, patched revision |
|---|---|---|
| [GHSL-2026-229](https://securitylab.github.com/advisories/GHSL-2026-229_ipdxco_unified-github-workflows/) | Missed output-record integrity and downstream interpreter use. No mapped cross-step finding. | No matched advisory mechanism |
| [GHSL-2026-225](https://securitylab.github.com/advisories/GHSL-2026-225_actions_attest/) | Missed artifact metadata flowing to the privileged branch operation. Generic workflow artifact warning at line 34. | No matched advisory mechanism. Same generic warning at line 45 |

Strict advisory-specific counts are TP 0, FN 2, FP 0 and TN 2. Observed recall
is 0/2, precision is undefined and F1 is 0. The two families stress different
semantics and yield no population estimate. The patched controls establish the
absence of a matching alert, with no attribution of fix effectiveness to scanner
silence. The frozen analyzer was held fixed after scoring. The subsequent SBOM
check is separate from this analyzer and its metrics.

Reproduce from the stated commit by using the evaluator from this branch as
a script through `runpy.run_path` from the frozen checkout. First run
`python -m benchmark.research_cross_step <folder> --acquire` and compare the
generated manifest against `cross-step-manifest.json`. Then evaluate with
`<folder> --output <result.json>`. The evaluator rechecks every hash and emits
only rule IDs and line numbers. The saved output is `cross-step-results.json`.

## SBOM configuration prototype

The optional `app.sbom_paths.check_sbom_paths(workflow)` check compares explicit
JSON output and input paths for adjacent, unconditional same-job steps using
Anchore generation and GitHub attestation. It returns producer/consumer source
lines only. It neither opens local artifact paths nor modifies scoring or reports
from the default analyzer. Conditional steps, dynamic expressions, globs,
ambiguous paths and non-adjacent steps fall outside the comparison. Different
literal paths are a discrepancy to review, since an attestation can intentionally
consume another file. Existing file contents and signatures are unverified.

Use `pytest -q tests/test_sbom_paths.py` to reproduce the positive discrepancy and
eight negative controls. The action contracts are in
[Anchore's action metadata](https://github.com/anchore/sbom-action/blob/main/action.yml)
and [GitHub's attestation documentation](https://docs.github.com/en/actions/how-tos/secure-your-work/use-artifact-attestations/use-artifact-attestations).

Final refinement regression on Python 3.11.9 passed 869 main-suite tests in
118.23 seconds. The main run skipped the PostgreSQL module, which passed
all 30 tests separately against disposable PostgreSQL 17 in 37.84 seconds.
This is 899 unique Python tests. Six Node extension contract tests and Ruff
passed. The nine SBOM cases are included in the main-suite count.
