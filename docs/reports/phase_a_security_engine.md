# Integrated Phase A — security engine enhancement review

Date: 2026-12-03. Base checkpoint: `fbc2070`; branch `codex/zerovant-platform`. **Local implementation complete with explicitly deferred checks; awaiting owner review before committing. Not a deployment or Phase 12 completion.** Total expenditure: INR 0.

## Recovery and preservation

The interrupted commands had completed; the final progress note had not. All 38 changed Python files parsed successfully on recovery verification. `benchmark/mapping.py` originally matched HEAD, so there was no half-written mapping to repair. It was subsequently extended deliberately for the two new checks; its regression tests pass. Existing enrollment SQL/tests and three deployment/privacy/configuration edits were preserved. No reset, deletion, commit, push, image operation, credential access or external configuration change occurred. The only database was a disposable, loopback-only synthetic PostgreSQL container, stopped after verification. The working tree intentionally remains uncommitted.

## Implemented and reused

The initial audit found existing permission, trigger, injection, supply-chain, runner, cache/artifact, OIDC, timeout, scoring and correlation checks. They were reused, not recreated. The registry now contains 32 rules and the existing 10 chain definitions.

- Expanded R005: workflow/job/step environments, action inputs and recognizable literal assignments in bounded source text, provider-shaped credentials, private keys, authentication literals, connection passwords and webhook URLs. Generic sensitive assignments are Medium with medium confidence; credential-shaped literals are High with high confidence. Confidence is a pattern judgment, never evidence that a credential works.
- Added `insecure-tls`: curl/wget verification bypasses in simple POSIX commands and recognized environment settings. Leading command assignments override inherited environment settings; quoted example text is not a command assignment. CWE-295; Medium because interception/reachability are not established.
- Added `world-writable-permissions`: explicit numeric other-write bits or symbolic other/all-write chmod with a target. CWE-732; Medium because host isolation, ownership and attacker access are unknown.
- Fixed effective OIDC job overrides (including empty mappings), checkout identity matching, version-neutral credential wording, contextual persisted-credential exposure and quoted/commented downloader false positives. Computed environment/keychain values are not assumed hardcoded simply from their variable name.
- Secret inspection and redaction share a request-local ContextVar scope. It covers nested report keys/values, copied discovered literals, common URL/base64 variants, finding metadata, graph labels, CLI, web/SQLite and reduced-disclosure Action reports. Context resets on exceptions and is isolated across threads. Terminal control characters are escaped. Mechanical diffs containing secret material are withheld; validated previews inspect their original source context too.
- A rule exception now fails analysis with a sanitized error rather than returning an incomplete apparent success. Secret observation count is bounded. Existing safe YAML, SSRF, rate limits, CSRF, tenant isolation and non-execution boundaries remain.
- Distinct workflows receive unique chain/graph IDs even with duplicate basenames. Edge references remain valid. Exact repeated scoring objects are counted once; conflicting identifiers are rejected. No weights, thresholds or rank-decay constants were tuned.
- Added internal `app/reporting.py` and JSON Schema v1.0, scanner version 1.1.0. It describes provenance, findings, chains, scores, remediation and limitations. Legacy CLI/API/Action shapes remain projections; this is not a new public endpoint. Action reports retain minimal disclosure. Source navigation URLs remain Phase B work.

## Shared architecture and trust boundaries

```mermaid
flowchart LR
  I[Untrusted workflow text] --> P[Bounded safe parser]
  P --> S[Scoped secret inspection]
  S --> R[32 deterministic checks]
  R --> C[10 hypothetical chain patterns]
  C --> K[Unchanged bounded scorer]
  K --> E[Redacted shared result contract]
  E --> W[Web and guest projections]
  E --> L[CLI reports]
  E --> A[Read-only Action reports]
  E -. future .-> X[Browser extension]
```

No input command is run, imported or evaluated. Shell token inspection is not shell execution. Provider/network authentication is not used to validate possible secrets. Secret references are distinct from literal values. There is no new suppression policy or automatic repository editing.

## Reproduction before and after

The owner fixture is inert data in `tests/fixtures/phase_a/reproduction.yml`. Before: 8 findings, risk 98.667648, injection-to-exfil and oidc-abuse chains. After: 13 findings, risk 99.528227, plus credential-persistence. The documented AWS example is intentionally excluded from literal-secret detection. The two generic assignments add Medium findings; no active credential is claimed. Added TLS and chmod findings are Medium; contextual checkout persistence is High. The increased score follows the existing formula rather than a target count or score.

| Rule | Severity | Line |
| --- | --- | ---: |
| R002 | HIGH | 8 |
| oidc-write-untrusted | HIGH | 8 |
| R005 | MEDIUM | 13 |
| R005 | MEDIUM | 14 |
| missing-timeout | LOW | 17 |
| persist-credentials | HIGH | 21 |
| R001 | HIGH | 22 |
| R001 | HIGH | 27 |
| R006 | MEDIUM | 35 |
| R004 | CRITICAL | 38 |
| curl-pipe-shell | HIGH | 41 |
| insecure-tls | MEDIUM | 41 |
| world-writable-permissions | MEDIUM | 44 |

## Risk, graph and remediation validation

Finding score is `min(10, severity_weight * trigger_multiplier)`; severity weights are Critical 9, High 7, Medium 4 and Low 2. A chain uses its maximum member score times 1.3 for two members or 1.5 otherwise, plus 0.25 times remaining member scores, capped at 10. Repository aggregation ranks chain and standalone scores and computes `100 * (1 - product(1 - score_i/10 * 0.9 * 0.8**i))`, rounded to six decimals. Chain members are not simultaneously standalone contributions. Exact duplicate inputs no longer inflate the score. Different overlapping chain types can still contribute separately; this is heuristic prioritization, not calibrated probability.

Graph edges describe evidence-supported possible relationships within the existing job/workflow scopes, not proof of reachability or an incident. TLS/chmod did not receive invented chain types or score bonuses. Existing negative split-job fixtures, repeated-input score checks, graph identifier checks and 21 validated-remediation tests pass. Only timeout and checkout-persistence fixes have narrow structural/rescan validation. Other guidance, including TLS/permissions changes, requires human review; static validation cannot prove runtime semantics.

## Accuracy: unchanged reference labels

Evaluation unit: rule/line finding matched by the existing benchmark matcher, with one diagnostic matched to at most one label. Ground truth was not edited. The corpus is author-labelled and partly tool-assisted, with 80 synthetic workflows and 10 public-source snapshots, not independently reviewed real-world prevalence data.

| Cohort | Before TP/FP/FN | After TP/FP/FN | Before P/R/F1 | After P/R/F1 |
| --- | --- | --- | --- | --- |
| Synthetic 80 | 86/31/0 | 86/32/0 | 73.50/100/84.73% | 72.88/100/84.31% |
| Public snapshots 10 | 174/1/0 | 174/2/0 | 99.43/100/99.71% | 98.86/100/99.43% |
| Combined 90 | 260/32/0 | 260/34/0 | 89.04/100/94.20% | 88.44/100/93.86% |

Precision declined; this is not hidden. The extra synthetic mismatch is contextual checkout persistence in the existing pwn-request fixture. One additional R005 result remains unmatched at public snapshot `cli_cli_deployment.yml:82`; it is not promoted into ground truth and remains a possible false positive requiring independent review. Three environment/computed-value false positives identified during development were addressed, but the final unmatched count is the measured value above. Existing unmatched findings and label incompleteness remain. A structural case still expects persistence for checkout alone while the contextual rule does not flag it; this discrepancy is reported rather than silently relabelled. Four malformed/empty/partial/duplicate-key cases are rejected and excluded from finding metrics.

Zizmor and Poutine were unavailable, so no fresh competitor metrics are claimed. The new rule mappings explicitly mark their equivalence unassessed. Shared-rule recall on the reference labels remains 1.0 for ZEROVANT; all-rule recall does not establish competitor inferiority. Chains remain capability comparisons, not a recall win.

### Per-rule reference results

| Rule | TP | FP | FN | Precision | Recall | F1 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| R001 | 79 | 7 | 0 | 0.9186 | 1.0000 | 0.9576 |
| R002 | 35 | 8 | 0 | 0.8140 | 1.0000 | 0.8974 |
| R003 | 2 | 1 | 0 | 0.6667 | 1.0000 | 0.8000 |
| R004 | 5 | 1 | 0 | 0.8333 | 1.0000 | 0.9091 |
| R005 | 2 | 1 | 0 | 0.6667 | 1.0000 | 0.8000 |
| R006 | 1 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 |
| R007 | 2 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 |
| R008 | 2 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 |
| R009 | 2 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 |
| R010 | 28 | 8 | 0 | 0.7778 | 1.0000 | 0.8750 |
| artifact-leak | 1 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 |
| bot-actor-spoofing | 1 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 |
| cache-poisoning-risk | 2 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 |
| comment-trigger-no-auth | 2 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 |
| continue-on-error-security-step | 1 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 |
| curl-pipe-shell | 1 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 |
| dispatch-input-injection | 1 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 |
| github-env-injection | 1 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 |
| insecure-commands-enabled | 1 | 1 | 0 | 0.5000 | 1.0000 | 0.6667 |
| known-vulnerable-action | 1 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 |
| missing-timeout | 49 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 |
| oidc-write-untrusted | 3 | 1 | 0 | 0.7500 | 1.0000 | 0.8571 |
| overprovisioned-secrets | 1 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 |
| permissions-overbroad-job | 4 | 4 | 0 | 0.5000 | 1.0000 | 0.6667 |
| persist-credentials | 24 | 1 | 0 | 0.9600 | 1.0000 | 0.9796 |
| secret-to-unpinned-action | 4 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 |
| secrets-inherit | 1 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 |
| unpinned-docker-image | 1 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 |
| unpinned-reusable-workflow | 1 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 |
| workflow-run-untrusted-artifact | 2 | 1 | 0 | 0.6667 | 1.0000 | 0.8000 |

### New gap-focused panel

64 author-labelled binary rule-presence cases: 26 expected positives and 38 negatives. Before: 0 TP, 0 FP, 26 FN, 38 TN; precision undefined, recall/F1 0. After: 26 TP, 0 FP, 0 FN, 38 TN, precision/recall/F1 1.0. R005: 8 TP/16 TN; TLS: 9 TP/11 TN; filesystem: 9 TP/11 TN. Expected cases were specified before implementation, but their marked reserved subset was visible during development and is **not a blind holdout**. This panel deliberately targets known gaps and must not be presented as general 100% detection accuracy. Reference and panel metrics have different units and are not pooled.

The existing 80-fixture cross-interface corpus plus these 64 cases compares the same engine semantics across CLI, stored web, stateless guest web and Action. Browser extension consistency is not claimed because that interface is not implemented yet.

## Measured performance and resource cost

Windows, CPython 3.11.9; 30 samples after warmup per workload, nearest-rank P95. Small is one baseline workflow; medium/large use 100/2000 simple command lines; snapshot uses 20 workflows; many-findings uses 100 mutable action references; adversarial uses a 30,000-character scalar. Timed stages are parser, detector, correlator and serialization. Scoring, explainability, network and storage are not included. Final isolated timing was run after concurrent tests finished. These are local measurements, not hosting capacity estimates.

| Workload | Before median / P95 ms | After median / P95 ms | Before / after peak Python bytes |
| --- | ---: | ---: | ---: |
| small | 0.396 / 0.499 | 0.474 / 0.58 | 13998 / 13998 |
| medium | 1.314 / 1.563 | 1.702 / 2.18 | 30960 / 30960 |
| large | 18.928 / 20.684 | 25.476 / 27.235 | 368560 / 368560 |
| snapshot | 7.939 / 9.088 | 9.101 / 9.889 | 46894 / 47502 |
| many-findings | 11.543 / 12.755 | 27.277 / 31.67 | 841558 / 837241 |
| bounded-adversarial | 7.138 / 7.612 | 8.818 / 9.375 | 103620 / 103620 |

Whole final evaluator process peak working set: 58,200,064 bytes (Windows process counter). No baseline process RSS was collected; only the paired Python allocation measurements can be compared. The largest disclosed regression is the many-findings workload (approximately 2.36x median), predominantly repeated privacy checks during serialization. Token caching/early exits removed a larger intermediate shell-parsing regression. Remaining overhead is retained for privacy and explicitly disclosed; no performance improvement is claimed. Before reference corpus median was 0.1825 s; after 0.2161 s over three runs. Timing variability and different phases prevent capacity guarantees.

## Actual verification

```text
Full available suite with installed Chromium dependency:
737 passed, 14 skipped in 117.87s
Disposable PostgreSQL suite: 30 passed in 32.43s
Disposable enrollment suite: 13 passed in 0.19s
Final mapping regression: 10 passed in 0.61s
Ruff: All checks passed!
Repository workflow self-audit: 1 workflow, 0 findings, risk 0.0
```

780 unique test cases passed across the main run and the separately configured database suites. The mapping rerun overlaps the main run and is not added. Main-run skips were the PostgreSQL module and 13 enrollment cases; their separate runs passed. Chromium's 18 cases are already included in 737, not additional. The enrollment setup initially issued CREATE DATABASE inside a transaction and failed before tests; setup was corrected without changing application code and all 13 passed. Earlier catalog assertions were updated to the actual 32 rules/7 extension-tier entries, not weakened to suppress a failure. One mapping category was corrected to the existing benchmark taxonomy.

Coverage was not remeasured: pytest-cov is unavailable in the project environment. No historical percentage is presented as current. Bandit/pip-audit were unavailable in this environment; no new runtime dependencies or image were introduced. Modified-source review checked safe YAML usage, absence of new execution/network facilities in the added engine modules, bounded processing, redaction and output contracts. This is not a complete vulnerability audit. Browser tests include local self-signed TLS fixtures only; no browser security setting was changed and no live OAuth success is inferred.

## Deferred checks and residual limitations

| Area | Preserved capability / explicit deferral |
| --- | --- |
| Secrets | Recognizable literal patterns, not exhaustive DLP; entropy-only classification deferred to avoid ordinary-hash false positives. Arbitrary encodings, split/multiline literals, language escapes and generated secrets remain incomplete. Known references/examples/hashes are excluded conservatively; real secrets matching those exclusions can be missed. No historical database rewrite. |
| Shell and TLS | Bounded simple POSIX inspection; functions, substitutions, heredocs, complex wrappers, PowerShell/cmd/Python TLS APIs and network reachability need language-specific semantics. Environment settings indicate configuration, not actual traffic. |
| Permissions and triggers | Effective explicit job overrides improved. Org defaults, fork settings, branch protection and complete expression reachability remain unknown. No universal safety claim for pinned checkout versions. |
| Injection | Existing direct expressions and GITHUB_ENV checks retained. Complete environment/output/path taint propagation and multi-language parsing deferred. |
| Supply chain | Existing pinning/container/offline advisory checks retained. Transitive dependencies and arbitrary downloaded content are not inspected. |
| Runner/container | Existing self-hosted and image checks retained; socket mounts, capabilities, host isolation and privilege propagation require additional contextual modelling. |
| Cache/artifact | Existing same-scope patterns retained; provenance across workflow boundaries is not generally proven. |
| OIDC | Token grant and untrusted trigger context only; audience, external IAM subject conditions and cloud role policy not verified. |
| Deploy/reusable | Existing reusable caller skips and environment checks retained; called-workflow expansion and protection approvals remain external. |
| Resource integrity | Existing timeout/continue-on-error checks retained; runtime job costs, concurrency/cancellation policy and branch protections cannot be inferred reliably. |
| Scoring/graphs | Heuristic severity/trigger model; overlapping chain types can share evidence; no exploit probability or runtime proof. |
| Reports/clients | Internal versioned envelope, legacy external shapes; new UI filters/catalog expectations must tolerate two added rules. No extension, endpoint redesign or public source-link feature added. |
| Production | OAuth reliability and tester enrollment remain separate outstanding work. Current public image is unchanged and does not automatically gain this engine. |

## Reproduce and review

```powershell
.\.venv\Scripts\python.exe -m pytest -q -rs
.\.venv\Scripts\python.exe -m ruff check .
.\.venv\Scripts\python.exe -m benchmark.phase10_accuracy --output .pytest_cache/phase_a/reference
.\.venv\Scripts\python.exe -m benchmark.phase_a_evaluation --output .pytest_cache/phase_a/panel
```

Chromium requires the existing dev-only Playwright environment; PostgreSQL/enrollment tests require separate disposable test connection variables documented in their modules. Never point them at development or hosted user data. JSON evidence is saved under `benchmark/results/phase_a/`. No generated file contains raw submitted YAML or credential values.

Files changed span parser metadata, rules/redaction/context, shared analysis/reporting, scoring/correlation, CLI/pipeline/Action adapters, explanation safety, benchmark cases/evaluator/mapping and regression tests. The final file manifest is recorded alongside evidence. README, rules documentation, audit/progress/changelog and this technical report describe the change. Existing enrollment/deployment edits are excluded from the Phase A implementation scope.

Local rollback requires owner review of individual Phase A hunks/files. Do not use reset/clean or restore whole shared files because earlier work coexists. Preserve enrollment SQL/tests, deployment/privacy/configuration edits, credentials and production. Suggested future commit after approval: `phase-a: strengthen deterministic detection and redacted reports`. No commit was created.

## References and classification

- GitHub workflow syntax: https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-syntax
- curl certificate verification: https://curl.se/docs/sslcerts.html
- actions/checkout version-specific credential handling: https://github.com/actions/checkout
- CWE-295 and CWE-732 identify transport verification and critical-resource permission weakness classes; they are not compliance certifications.

No claim of complete OWASP, ASVS, SLSA or OpenSSF compliance is made. GNU manual retrieval was unavailable during this session; simple chmod semantics are exercised by explicit positive/negative fixtures. No new claim about competitors is based on that unavailable source.

## Bounded acceptance review

The added R005 result at `cli_cli_deployment.yml:82` assigns a hardcoded, simple value to a local keychain password. In the same step, that variable is passed to commands creating and unlocking the temporary keychain. This is a contextual hardcoded credential for the runner-created keychain, with lower impact than an external account credential. Medium remains appropriate. The existing annotation omits it. The reference benchmark therefore still counts it as unmatched. A fresh 90-fixture run measured 260 TP, 34 FP and 0 FN against the unchanged labels (88.44% precision, 100% label recall, 93.86% F1). The original benchmark artifacts are preserved.

The acceptance profile used twelve instrumented runs of the 100-action input, producing 200 findings per run. Finding serialization took 0.574 s cumulative, of which structured redaction accounted for 0.413 s. Finding construction took 0.287 s cumulative and repeatedly read the configured secret list. These times overlap within the call tree. The change takes one configured-secret snapshot per finding, lowercases candidate text once, and skips the control-character regex for printable text. Sensitive value, PEM, token and structured redaction checks still run wherever applicable. Finding IDs and scoring are unchanged.

| Local workload | Before median / P95 ms | After median / P95 ms |
| --- | ---: | ---: |
| 100-action input, parser through JSON | 27.438 / 31.734 | 16.946 / 22.258 |
| CLI file read through JSON, chains and explanations | 13.504 / 14.285 | 11.054 / 11.976 |
| 20-workflow parse through full report JSON | 14.080 / 15.064 | 14.004 / 14.521 |

The CLI workload uses the existing reproduction fixture. The 20-workflow workload uses ordinary synthetic workflows and includes scoring and full report serialization. Measurements are local, with 30 timed runs per workload after three warmups. The dense case is about 38% faster than immediately before the optimization. Its median remains about 1.47× the historical 11.543 ms baseline from a separate run. The remaining cost is an accepted local limitation for Phase A. JSON results are in `benchmark/results/phase_a/acceptance-performance.json`.

Targeted verification after the change passed 202 tests in 3.36 s. Ruff and `git diff --check` passed. The prior 780 unique passing tests remain historical integration evidence. Both `coverage` and `pytest_cov` are missing from the active virtual environment even though pytest-cov is declared in requirements.txt. Fresh coverage is deferred to the clean release environment. No new packages were installed for this review.
