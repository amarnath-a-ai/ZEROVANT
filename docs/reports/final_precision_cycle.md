# Final focused precision cycle — 2026-12-16

This bounded follow-up preserves the frozen 90-workflow reference corpus, all 32 rules and ten chain definitions. It builds on the individual review of all 34 originally unmatched findings in `benchmark/results/phase12_precision_review.md`. Five confirmed errors were already fixed; the remaining 29 comprise 23 additional configuration/policy warnings and six context-dependent cases. No new evidence justifies suppressing them.

## Independent evidence and contextual review

GitHub's [secure-use guidance](https://docs.github.com/en/actions/reference/security/secure-use) recommends auditing third-party code as well as immutable pinning. Thus a SHA removes ref mutability, but does not establish publisher trust. The additional R001/R010 findings remain distinct warnings, including in negative attack-chain fixtures; an absent chain does not imply an absent component weakness.

GitHub's [workflow permission specification](https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-syntax) describes grants, not the permission needs of opaque scripts or actions. Actor guards constrain who may trigger a job but do not prove least privilege. The six contextual cases therefore remain review items: one opaque publishing action, four permission/guard cases, and a temporary-keychain secret assignment whose credential impact cannot be established statically. No real credentials were used or validated.

The additional secret warning cannot be declared benign merely because its value appears temporary. Injection, mutable dependencies, deprecated command mode and credential persistence remain separate concerns even when another rule is the fixture's intended target. Original labels were not extended to count these additional findings as true positives.

## Improvement made

Two permission-rule evidence messages previously asserted unnecessary grants or read-only execution without knowing opaque code behavior. They now state the observed grants, limitations and review requirement. Detection conditions, finding identity, severity, score and chain membership remain unchanged. Two new holdout cases assert that both opaque scripts and pinned third-party actions retain warnings without claiming known read-only behavior.

The external documentation is independent evidence for the semantics. The holdouts and adjudication are author-written, not independent expert validation. No such validation is claimed.

## Measured results

| Measurement | Before this cycle | After this cycle |
|---|---:|---:|
| Matched findings (TP) | 260 | 260 |
| Unmatched predictions (benchmark FP) | 29 | 29 |
| Missed labels (FN) | 0 | 0 |
| Precision | 89.97% | 89.97% |
| Labelled-corpus recall | 100% | 100% |
| F1 | 94.72% | 94.72% |

Fresh measurements are in `benchmark/results/final_precision_cycle.json`. Parsing and analysis across 90 workflows took 1349.03 ms total with 13.79 ms median per workflow in this Windows run. This includes parsing and cannot be treated as a controlled comparison to earlier timing. Twenty focused contextual/holdout tests passed; final regression results are recorded in the project checkpoint.

95% was not achieved. Even resolving all six contextual warnings would leave 23 legitimate unmatched warnings, yielding 91.87% under this matching method. Claiming 95% requires new, independently exhaustive evaluation evidence or additional proven defects; suppressing legitimate warnings to hit the target is unacceptable.

## Release preparation

Prepare the existing five-fix contextual patch plus these evidence corrections as a separate v1.2.1 candidate. Keep the published v1.2.0 tag, assets and hosted image immutable. No deployment, permission change, new service, or expenditure was needed. Exact patch artifacts and image require verification and approval before external publication. Total expenditure remains INR 0.
