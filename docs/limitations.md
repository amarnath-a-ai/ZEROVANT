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

## Public workflow study and advisory coverage

The public study samples popular repositories. The published run used the anonymous GitHub budget and attempted 60 of 120 selected listings. It excluded files with credential-like signals. The 40-finding source review was AI-assisted and non-independent, and most rule samples are small. Its false-positive share describes the classified sample only. The study does not estimate recall.

OSV results depend on the provider's indexed packages and version or commit mappings. An empty successful lookup gives no assurance about unknown advisories, dynamic references, or unindexed releases. [Study methods and results](study.md)

## Deployment

Local mode is intended for a trusted operator and can display private repository metadata when configured with a PAT. Its webhook is synchronous and rejects replays once a body has been claimed, including redelivery after a failed scan. Opt-in hosted mode isolates scan storage by account and disables legacy webhook and PAT access. See [hosted mode](hosted_mode.md), [release progress](../PROJECT_PROGRESS.md) and [the security review](security_review.md).

