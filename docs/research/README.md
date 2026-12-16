# ZEROVANT research workspace

The public v1.2.1 source and published assets are immutable. This branch is local,
unpublished research and is not the hosted scanner. Begin with [PROTOCOL.md](PROTOCOL.md),
[TRACEABILITY.md](TRACEABILITY.md) and [LITERATURE.md](LITERATURE.md).

The final review bundle includes the [manuscript](PAPER.md),
[formal IEEE bibliography](BIBLIOGRAPHY.md), [originality review](ORIGINALITY_REVIEW.md),
and [experimental commands and results](RESULTS.md). The cross-step holdout
uses the analyzer at `60d1b59976a451abcfb8e2257dcd64a968fa5330`. The SBOM
check is available as an explicit call to `app.sbom_paths.check_sbom_paths`
on the same parsed workflow model.

The [project completion report](COMPLETION_REPORT.md) records the final
verification accounting and the decision to defer both advisory mechanisms.

The academic review bundle starts at [SUBMISSION_INDEX.md](SUBMISSION_INDEX.md).

The frozen baseline reports 260 TP, 29 unmatched, zero FN (89.97% precision,
100% labelled recall, 94.72% F1). Separate advisory decisions are 3 TP, zero FP,
2 FN (100% precision, 60% recall, 75% F1). These are recorded baseline results,
not a new measurement or a real-world detection guarantee.

No publication, deployment or new release is authorized for this branch.
