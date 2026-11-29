# Limitations

## Static analysis

- ZEROVANT reads workflow definitions. It does not execute jobs, resolve arbitrary shell behavior, inspect runner state, or prove an exploit is reachable.
- Expression analysis uses syntax and context heuristics. Matrix expansion, dynamically constructed expressions, workflow conditions, and job-specific reachability can change the assessment. Review findings against the actual workflow policy.
- Reusable and composite action references are inspected at the call site. Their transitive code and called repositories are outside the default scan.
- Organization defaults, actual token grants, branch protections, environment reviewers, fork settings, and cloud trust policies are usually invisible in YAML.
- Reference type is inferred from syntax. A full SHA signals an immutable reference, but provenance and upstream source integrity require separate verification. Dynamic references can remain unknown.
- The curated advisory file is a snapshot with limited coverage. A clean scan does not establish that dependencies or actions are free of known vulnerabilities.
- Bounded sizes, node count, depth, aliases, and workflow count intentionally reject unusually large inputs.
- Remediation diffs are suggestions. Test proposed changes against workflow intent and review permission requirements before merging.

## Benchmark

The ground truth is author-labelled and partly tool-assisted. All 190 added annotations started as candidates from ZEROVANT output and were checked against the fixture text. The relabelled scores measure agreement with that reviewed corpus. An independent evaluation needs labels collected without using either tool's detections as candidates.

The author-written ground truth and small corpus (80 synthetic and 10 public workflow files) limit generalization. Corrections were retrospective and independently reading each label is still advised. Offline Zizmor runs disable network-dependent checks, approximate rule mappings affect comparability, and unmatched diagnostics may reflect scope beyond the labels. The shared-rule recall view and the all-rule view answer different questions. Chain results compare output capability. Poutine was not run. See [the measured results and annotation list](../benchmark/results/benchmark_report.md).

## Deployment

The dashboard is intended for a trusted operator. It has no multi-tenant authorization layer and can display private repository metadata when configured with a PAT. Webhook processing is synchronous and rejects replays once a body has been claimed, including redelivery after a failed scan. Configure a reverse proxy or egress policy if deploying beyond loopback. See [the security review](security_review.md).

