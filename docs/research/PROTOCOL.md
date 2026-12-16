# Context-aware workflow security: experimental protocol

Recorded 2026-12-16, before research implementation. Status: local research;
no research deployment or publication authorized. Personal expenditure: INR 0.

## Immutable comparator and scope

Baseline: published v1.2.1, source `f9a310834bb9774baea0c20375befd312168544a`.
Preserve its tag, assets, 32 rules, ten hypothetical chain definitions and scoring.
Research branch: `research/context-aware-security`. Changes extend evidence for
existing rules; optional posture recommendations must not contribute risk points.
Neither static paths nor chain correlation demonstrate actual exploitation.

Recorded baseline evidence from `docs/reports/advisory_accuracy_release.md`:

| Dataset / decision unit | TP | Unmatched / FP | FN | Precision | Recall | F1 |
|---|---:|---:|---:|---:|---:|---:|
| Frozen 90 workflows, finding matching | 260 | 29 unmatched | 0 | 89.97% | 100% | 94.72% |
| Advisory evaluation, mapped workflow decision | 3 | 0 FP | 2 | 100% | 60% | 75% |

These units are different and must never be pooled. Unmatched findings are not
automatically proven false positives. Preserve all original labels and results.

## Research questions and falsifiable hypotheses

| Question | Hypothesis / primary endpoint | Falsification or limit |
|---|---|---|
| RQ1: cross-step recall | Provenance propagation recovers the two known misses | No matched sink finding, or a patched pair becomes falsely matched |
| RQ2: contextual precision | No loss of frozen labelled recall; report all additional alerts | Any FN or unexplained new warning blocks acceptance |
| RQ3: supply-chain configuration | Literal producer/consumer path analysis identifies inconsistencies | Dynamic paths are unknown; absent optional controls are recommendations only |
| RQ4: regression reporting | Existing comparison classifies introduced/resolved/persistent/recurring changes | Test stable identity, incomplete scans and tenant denial; reuse existing functions |
| RQ5: tool comparison | Measure mapped overlapping categories against fixed zizmor/actionlint versions | Syntax linting is not comprehensive security detection; no universal ranking |
| RQ6: overhead | Bounded propagation adds acceptable median/P95 latency and peak memory | Report slowdown; no target-driven suppression of detections |

Precision = TP/(TP+FP), recall = TP/(TP+FN), F1 = 2TP/(2TP+FP+FN).
Undefined denominators remain undefined. A 95% target is aspirational, not an
acceptance license to relabel data or suppress warnings.

## Dataset partition and leakage control

1. Frozen reference: unchanged `benchmark/dataset` and ground truth used by the
   existing contextual evaluator; record Git tree and file hashes in baseline.json.
2. Advisory diagnostics: existing hash-locked 12 snapshots. Appsmith remains
   development. Stirling and kpt are now **development regression cases** because
   their misses guide this work; retain original manifest splits for reproduction,
   but never call subsequent scores independent evaluation. Emissary is previously
   inspected and is a regression comparator, not a new holdout.
3. Synthetic development: paired event/env/output/needs flows, safe shell data,
   overrides, disabled producers, cycles, numeric fields, spoofed action names,
   unsupported shells and missing source provenance. Only inert YAML strings.
4. Final holdout: new provenance-documented vulnerable/patched families selected
   after freezing the implementation. Hash-lock before running the candidate;
   record selection and exclusions. Do not tune on this split. Until acquired and
   reviewed, state that independent holdout validity is pending.
5. SBOM and historical revisions: separate configuration and comparison units;
   do not combine optional posture recommendations with vulnerability accuracy.

No independent human annotation is claimed. An independent reviewer should
adjudicate disputed cases without scanner outputs; log disagreement and consensus.
Publication must disclose author-labelled tests and selection bias.

## Procedure and safeguards

Freeze baseline metadata and this protocol before implementation. Use existing
safe YAML parser, model, stable finding fingerprints and the existing R004 sink.
Add step IDs and job outputs as additive fields. Track sources across ordered
steps and declared job dependencies; never evaluate expressions or execute code.
Unknown actions, dynamic filenames, arbitrary JavaScript, remote scripts, shell
aliases and unknown sanitizers remain explicit limits. Only proven literal false
conditions prune paths; uncertain conditions remain possible, not guaranteed.
Evidence reports symbolic provenance and source locations, never concrete secrets.

Run focused tests while developing. At consolidation run main regression,
PostgreSQL/RLS, browser and extension tests where available; retain distinct counts.
Re-run unchanged reference and advisory comparator with the existing evaluators.
Comparator versions: zizmor 1.32.0, actionlint 1.7.11, offline and without optional
shellcheck/pyflakes as in baseline. Preserve raw diagnostics; map scopes explicitly.

Measure warm parsing+analysis separately from cold startup and I/O. Use one warmup
and at least 20 alternating baseline/candidate runs on identical inputs, record
machine/Python versions and background load, median and nearest-rank P95. Measure
Python allocation peak with tracemalloc separately from process peak RSS; do not
mislabel the two. Run ablations with provenance disabled and with action source
summaries disabled using the same inputs. Use no GitHub/Render load traffic.

## Acceptance and reporting

Require 32 registered rules, ten chain definitions, deterministic findings and
scores, preserved frozen recall, redaction, no cross-tenant changes, bounded
processing and all relevant regressions. Check actual remediation diffs and
rescans; do not auto-fix cross-step flows. Record unsuccessful approaches and
unresolved paths. API/CLI/Action/extension parity uses the same Python engine.

Final evidence pack: source SHA, dataset hashes, commands, environment, raw JSON,
metrics per split, ablation, performance, limitations and traceability matrix.
Until these gates pass, no v1.3.0 readiness or scientific superiority is claimed.
