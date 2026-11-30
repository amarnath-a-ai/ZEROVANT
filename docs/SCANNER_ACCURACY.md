# Scanner accuracy and scoring

Reproduce from the repository root with `python -m benchmark.phase10_accuracy --output .pytest_cache/phase10/accuracy-after`. [Measured summary](../benchmark/results/phase10/detection-summary.csv) · [Per-rule and structural results](../benchmark/results/phase10/detection-details.json)

| Reference cohort | Files | TP | FP | FN | Precision | Recall | F1 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Synthetic, author-labelled | 80 | 86 | 31 | 0 | 73.50% | 100.00% | 84.73% |
| Public upstream, author-labelled | 10 | 174 | 1 | 0 | 99.43% | 100.00% | 99.71% |
| Combined | 90 | 260 | 32 | 0 | 89.04% | 100.00% | 94.20% |

Both the Phase 9 revision and Phase 10 reruns produced the same counts as the tracked reference used in the roadmap Phase 1 refresh. Each match is one prediction to one annotation with a canonical rule, compatible job and the benchmark line tolerance. Unmatched predictions count as FP for this corpus and can include correct unlabelled findings. TP, FP and FN are finding-level counts. The annotation scheme does not enumerate absent rule/job/step combinations, so finding-level TN and accuracy would be misleading. Precision divides TP by predictions. Recall divides TP by labels. F1 is their harmonic mean.

The ten publicly sourced workflows come from upstream projects. The project author still supplied their labels, partly using ZEROVANT output. None constitute independent validation. The historical report separately carries Zizmor results. Neither Zizmor nor Poutine was available in this session, and the historical comparison was kept intact. [Reference benchmark and annotation provenance](../benchmark/results/benchmark_report.md)

The additional author-labelled structural panel contains six accepted cases, including hardened, matrix, reusable and expression cases, plus four required parse rejections. On the coarse unit “workflow contains any expected finding,” TP=2, TN=4, FP=0, FN=0, accuracy=6/6. On the presence-of-rule unit there were three expected rule occurrences across those files and two observed matches, yielding 100% precision, 66.67% recall and 80% F1. The ambiguity case expects persistence as a policy stance, while the current rule requires a subsequent risky action. The missing report illustrates a policy coverage gap. Invalid inputs are assessed separately, with four rejections out of four.

The real-world unmatched prediction was `oidc-write-untrusted` in a tag-only release job. A workflow-level trigger inherited by a job can overstate reachability because the scanner does not evaluate the job expression. On the synthetic cohort, R001, R002 and R010 account for 23 of 31 unmatched results across the reference labels. The fixture source and expression limits should be reviewed before treating them as tool errors. Severity weights, rule coverage and labels stayed fixed. The Phase 10 parser rejects incomplete data and ambiguous YAML rather than persisting a clean result. The identifier-collision fix preserves source fingerprints while ensuring unique per-scan finding identities.

## Risk validation

A finding score is `min(10, severity weight × highest applicable trigger multiplier)`. Severity weights are 0.5, 2, 4, 7 and 9 from Info through Critical. A chain with two members multiplies its highest member by 1.3. With three or more it uses 1.5. Both add a quarter of the other members' total and cap at 10. Sort the chain and standalone scores from highest to lowest as `s[i]`, starting at rank zero. The repository score is `100 × (1 − product(1 − 0.9 × (s[i]/10) × 0.8^i))`. Higher ranks contribute less, and findings in chains are omitted from the standalone portion. Overlapping chains can still contribute separately.

For isolated low, medium, high and critical findings the scorer produced 18, 36, 63 and 81. Repeated scoring, trigger weighting, bounds, stable fingerprints, duplicate handling and the two validated before/after fixes are covered by the scoring and remediation suites. A completed zero score means the scanner emitted no risk contributions under its supported checks. An invalid scan is a failure with no new score. [Full scoring specification](scoring.md)
