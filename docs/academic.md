# Academic context

CI/CD workflow files combine event triggers, credentials, dependencies and execution steps. A finding can be low-impact on its own and more important when combined with other conditions in the same job. ZEROVANT studies how explicit rules, correlation and remediation can help review these configurations.

## Existing systems

Zizmor audits GitHub Actions and exposes individual diagnostics, including checks outside the ZEROVANT catalogue. Poutine covers CI supply-chain auditing across its own scope. The local Phase 9 experiment measured Zizmor offline. Poutine was not executed. Rule mappings are conceptual and differ in granularity or prerequisites.

## Method

The parser composes a safe, line-aware YAML node tree under bounded resource limits. Rules operate on workflow, job and step objects. Findings carry stable fingerprints. Chain definitions combine matching findings only within their configured scope and produce directed graphs for review. Risk scoring weighs severity and trigger context, adds a bounded chain contribution, and aggregates results with rank decay.

Template remediation produces What, Why, How and optional patch suggestions. Optional Anthropic enrichment receives bounded, redacted data and can rewrite explanation text. The rules, chains and scores remain deterministic.

## Evaluation

On the 90-workflow corpus, ZEROVANT measured 89.04% precision, 100.00% recall and 94.20% F1. Offline Zizmor measured 76.24% precision, 59.23% recall and 66.67% F1 against all labels. With the denominator restricted to labels for shared offline rules, Zizmor recall was 75.49% and ZEROVANT recall was 100.00%. These results describe agreement with the author-labelled corpus. The [Phase 9 report](../benchmark/results/benchmark_report.md) gives the cohort breakdown, the 190 added labels and the native chain capability comparison.

Re-labelling after reviewing tool output makes this a retrospective evaluation. The planned explanation study has a protocol and template only, so no effect on participants has been measured.

Future work includes a larger independent corpus, more advisory sources, and external validation of both remediation correctness and developer outcomes.
