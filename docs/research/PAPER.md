# Bounded provenance analysis for GitHub Actions workflow security

Research manuscript for review. See [IEEE bibliography](BIBLIOGRAPHY.md).

## Abstract

GitHub Actions can transfer untrusted data across steps before substituting it
into a script. We extended ZEROVANT v1.2.1 with bounded, static provenance
propagation. The extension recovered two known development misses. An external
holdout of two disclosed vulnerability/patch pairs measured two detections and two
correct negative decisions for both versions after aligning diagnostic locations.
On the frozen 90-workflow corpus, precision was 89.97%, recall 100% and F1 94.72%.
The feature ablation measured 1.46% median overhead. The external sample is too
small and covers direct interpolation, so independent cross-step recall remains
unestablished.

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
performance using repeated paired runs. See [results](RESULTS.md) for raw
artifact references, exact metrics, and limits.

Selection favors public cases with explicit patch history. Two pairs are
insufficient to estimate population recall. Labels are external advisories with
locally mapped locations. No independent second annotator was used. Static
coverage depends on modeled shell and action semantics. The results support
bounded analysis as an engineering contribution. They leave cross-workflow
provenance, SBOM path consistency and independent cross-step validation open.

## Related work

Pipeline trust boundaries and contextual reporting motivate the problem [1, 5].
SBOM configuration errors and insufficient comparative verification motivate
separate posture and evaluation questions [2, 3]. Dynamic analysis of package
behavior studies a different threat surface [4]. Semantic dependencies in C/C++
vulnerability detection motivate the comparison between syntax and provenance [6].
See [literature survey](LITERATURE.md) and [traceability](TRACEABILITY.md).
