# Bounded provenance analysis for GitHub Actions workflow security

Research manuscript for review. See [IEEE bibliography](BIBLIOGRAPHY.md).

## Abstract

GitHub Actions can transfer untrusted data across steps before substituting it
into a script. We extended ZEROVANT v1.2.1 with bounded, static provenance
propagation. The extension recovered two known development misses. An external
holdout of two disclosed vulnerability/patch pairs measured two detections and two
correct negative decisions for both versions after aligning diagnostic locations.
On the frozen 90-workflow corpus, precision was 89.97%, recall 100% and F1 94.72%.
The feature ablation measured 1.46% median overhead. A subsequent evaluation of
the frozen analyzer missed both unseen cross-step advisory mechanisms. We also
implemented a separate advisory check for literal path discrepancies between
adjacent SBOM generation and attestation steps, with nine regression cases.

## Method

Parse YAML as data and traverse steps in declared job dependency order. Seed
symbolic untrusted values from recognized event contexts. Propagate supported
bindings through environment scopes, command files, step outputs and job outputs.
At a supported sink, retain rule R004 and record the source location and symbolic
evidence. The implementation never executes a workflow. See [protocol](PROTOCOL.md)
and [semantic review](SEMANTICS.md).

## Evaluation and validity

Use a frozen general corpus, the original advisory families as development
regressions, and separately selected public disclosures with maintainer patches.
Hash each source before scoring. Map diagnostic locations and compare equivalent
rule categories. Store original and corrected holdout scores, and compute
performance using repeated paired runs. In the cross-step stress test, count
only findings that match each advisory's mechanism. Generic artifact warnings
are reported separately. See [results](RESULTS.md) for raw
artifact references, exact metrics, and limits.

Selection favors public cases with explicit patch history. Two pairs are
insufficient to estimate population recall. Labels are external advisories with
locally mapped locations. No independent second annotator was used. Static
coverage depends on modeled shell and action semantics. The results support
bounded analysis as an engineering contribution. The unseen cross-step cases
show specific misses in command-file record integrity and cross-workflow artifact
provenance. The SBOM prototype establishes literal configuration discrepancies
within its supported pattern. It leaves dynamic paths, artifact existence and
signature validity unresolved. See the [originality and citation review](ORIGINALITY_REVIEW.md).

## Follow-up investigation

We added two optional static evidence checks to study sibling record replacement
and artifact-to-checkout provenance. They retain the production rule inventory
and scoring and operate only on parsed models. Thirteen authored cases exercise
the supported patterns and boundaries. The two prior external stress cases
became development data for this follow-up. Both advisory-specific mechanisms
still elude the bounded checks. This result limits the contribution to evidence
for a small set of observable patterns. It leaves independent validation and
the two end-to-end mechanisms open. See [focused methods](BOUNDARY_REFINEMENT.md).

The final architectural review places both mechanisms in future work. The
command-file case needs a representation of shell control flow, file provenance
and interpreter-specific argument semantics. The artifact case needs a
repository-level provenance model and an explicit contract for missing
workflow, revision and runtime evidence. The final candidate adds no detector
after the focused experiments. [Architectural assessment](ARCHITECTURAL_ASSESSMENT.md)

## Related work

Pipeline trust boundaries and contextual reporting motivate the problem [1, 5].
SBOM configuration errors and insufficient comparative verification motivate
separate posture and evaluation questions [2, 3]. Dynamic analysis of package
behavior studies a different threat surface [4]. Semantic dependencies in C/C++
vulnerability detection motivate the comparison between syntax and provenance [6].
See [literature survey](LITERATURE.md) and [traceability](TRACEABILITY.md).
