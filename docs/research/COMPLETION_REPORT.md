# ZEROVANT research project completion report

17 December 2026. Engineering source
`8737c5aff7aae8ad2b9c46df03f3d1fcb2dc8bd4`. The final review commit
consolidates documentation and verification evidence. The published baseline is
v1.2.1 at `f9a310834bb9774baea0c20375befd312168544a`.

## Findings

| Evaluation | Outcome and scope |
|---|---|
| Frozen 90-workflow corpus | 260 matched, 29 unmatched, zero label misses. Precision 89.97%, labelled recall 100%, F1 94.72%. Original labels and scored outcome preserved. |
| Development advisory pairs | Two previously missed cross-step flows recovered during development. This measures behavior on known cases. |
| First external holdout | Two direct-interpolation positives and two patched controls correctly classified by both v1.2.1 and the research analyzer after a documented location-mapping correction. |
| Second external holdout | Two cross-step positives missed, two patched controls with no matched mechanism. The original results remain archived. The pairs were then reused as development data. |
| Optional prototypes | SBOM path evidence, command-file sibling record evidence, and artifact-to-checkout evidence pass authored controls. The last two still miss the complete advisory-specific mechanisms. |
| Performance | Exact-source corpus medians 159.453 ms and 163.021 ms for baseline and research respectively. Separate default versus opt-in medians 163.807 ms and 165.569 ms. These experiments used different sessions and are reported separately. |

The architectural decision is to defer both end-to-end mechanisms. A reliable
solution requires new analysis infrastructure and, for artifacts, stronger
inputs for workflow identity and provenance. The default analysis, rule set,
chain definitions and scoring continue to be the experimental control.
[Architecture](ARCHITECTURAL_ASSESSMENT.md) · [Experiments](RESULTS.md) ·
[Boundary refinement](BOUNDARY_REFINEMENT.md)

## Verification accounting

| Checkpoint | Main Python | Separate PostgreSQL | Unique Python |
|---|---:|---:|---:|
| `dfc8cdf` | 869 | 30 | 899 |
| `8737c5a` initially reported | 882 | Not run | 882 executed |
| Final review of `8737c5a` | 882 | 30 | **912** |

The later main suite gained 13 boundary evidence controls. Its reported total
omitted the separate PostgreSQL invocation, so 899 and 882 describe different
test coverage. Focused reruns overlap the main suite. Extension checks are
recorded separately.

The final main suite completed in 118.50 seconds (including Chromium web
tests); its PostgreSQL-only module skipped as expected without database
configuration. All 30 cases passed in 37.13 seconds in a separate PostgreSQL
17 loopback container with a synthetic restricted role. Ruff passed. Six
extension contract tests passed via `node --test tests/extension.test.mjs`.
An offline, unpacked Chromium smoke test loaded the popup in a temporary
profile and verified that an unsupported tab hid scanning and results.
No separate branded-browser or hosted extension scan was part of this run.

Reproduce the main verification with `python -m pytest -q -rs` and
`python -m ruff check .`. Run `tests/test_postgres_storage.py` separately
against a fresh disposable PostgreSQL 17 database using operator and restricted
runtime test URLs. For the popup smoke, load `extension/` in an isolated
Chromium profile, open its popup on an unsupported tab and check that the
status updates and scan controls stay hidden.

## Academic and release record

The formal bibliography contains six IEEE journal articles. The literature
survey and originality review record access restrictions, the distinction
between published findings and local measurements, and the limits of manual
review. The final manuscript makes no independent accuracy claim for the
authored controls.

[Manuscript](PAPER.md) · [IEEE bibliography](BIBLIOGRAPHY.md) ·
[Literature survey](LITERATURE.md) · [Traceability matrix](TRACEABILITY.md) ·
[Originality review](ORIGINALITY_REVIEW.md) ·
[Technical report](../reports/ZEROVANT_Technical_Development_Report.pdf)

The research candidate is for local review. Existing releases, the patched
production candidate and the live deployment were preserved. No paid resource,
publication, or deployment was used. Expenditure INR 0.
