# ZEROVANT final project review

Slide-ready copy and speaker notes for a 9–11 minute engineering review.
Use the actual artifacts in the academic submission as the supporting material.

## Slide 1 · What ZEROVANT audits · 35 seconds

- Static security monitoring and remediation guidance for GitHub Actions.
- Final research candidate and a separate reviewed hosted image.

**Speaker note.** Introduce the project and its audience. The demo uses a local
synthetic workflow, so the result can be repeated without access to a repository
or an account.

## Slide 2 · Why workflow configuration matters · 45 seconds

- Workflows move data across jobs, artifacts and privilege boundaries.
- Reviewers need a file and line reference, an explanation and a feasible fix.
- Research question: how far can bounded static provenance improve detection?

**Speaker note.** Cite Pan et al. [1] for pipeline attack surfaces and Kanemoto et
al. [2] for SBOM configuration errors. Discuss the problem at the level of
defensive analysis.

## Slide 3 · System design · 65 seconds

```text
Public repository / local file / pasted YAML
    → validated workflow model
    → deterministic rules and correlation
    → findings, risk score, explanations
    → CLI / dashboard / GitHub Action / browser handoff
```

**Speaker note.** Explain commit pinning, input limits and workspace isolation.
Attack chains are hypothetical relationships among findings. Explain that the
extension uses the public scanner and that research-only evidence checks are
opt-in.

## Slide 4 · Safe local demo · 80 seconds

- Scan the synthetic `tests/fixtures/phase_a/reproduction.yml` input.
- Show risk, findings, a hypothetical chain and remediation evidence.
- Explain the distinction between a report and executing a workflow.

**Speaker note.** Use the installed CLI and a source checkout. Run
`zerovant scan tests/fixtures/phase_a/reproduction.yml --format markdown --chains --explain`.
If the demo terminal is unavailable, show a saved local result and state its source.

## Slide 5 · Evaluation design · 55 seconds

- Frozen 90-workflow corpus with original annotations.
- Public advisory and patch pairs pinned by commit and hash.
- Separate development cases, direct-interpolation holdout and cross-step stress test.

**Speaker note.** Explain true positives, unmatched warnings and false negatives.
Describe the retained correction to the original direct-interpolation
diagnostic location mapping.

## Slide 6 · Results and negative evidence · 75 seconds

- Frozen corpus: 89.97% precision, 100% labelled recall, 94.72% F1.
- Two known cross-step cases recovered during development.
- Both unseen cross-step mechanisms were missed. Their subsequent use became development evidence.

**Speaker note.** Give the frozen counts: 260 matched, 29 unmatched and zero
label misses. Explain that a small curated sample does not estimate accuracy
across GitHub. Mention that matching findings in zizmor and actionlint were
compared only within the documented scope.

## Slide 7 · Contributions and open boundaries · 65 seconds

- Bounded data flow for supported workflow expressions and transfers.
- Opt-in evidence for literal SBOM paths and supported command-file and artifact patterns.
- Full command-file integrity and cross-workflow provenance require new analysis infrastructure.

**Speaker note.** Attribute ideas and evidence to their sources. Explain the
architectural decision and the difference between authored controls and holdout
measurements.

## Slide 8 · Engineering verification and release · 55 seconds

- Accepted research verification: 912 Python cases across main and disposable PostgreSQL suites.
- Six extension contract tests and an offline Chromium popup smoke test.
- Research release and hosted v1.2.1 image are separate decisions. ₹0 spent.

**Speaker note.** Explain that the release branch adds packaging and metadata
checks, while the locally repeated rollback drill concerns the exact separate
OCI image and previous deployed digest.

## Slide 9 · Questions and references · 45 seconds

- What can the scanner conclude from a static workflow?
- Which transfer cases require additional context?
- Where can examiners reproduce the measurements?

**Speaker note.** Open the [six IEEE journal references](BIBLIOGRAPHY.md),
[traceability](TRACEABILITY.md), and [experimental results](RESULTS.md). Refer to
the [originality review](ORIGINALITY_REVIEW.md) for attribution and review limits.
