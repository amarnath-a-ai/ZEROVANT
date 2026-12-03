# Integrated Phase A: audit and working checkpoint

Date: 2026-12-03. Base: `fbc2070`; local OAuth retry fix `a087218` preserved. This is an intermediate record, not a Phase A completion report. The owner's integrated request supersedes the former priority order and requires review before the final enhancement commit. No commit or external operation was performed for this block.

## Coverage matrix

| Area | Existing implementation / evidence | Gap or uncertainty | Status |
| --- | --- | --- | --- |
| Shared engine | `app/analysis.py`; existing CLI, pipeline and Action imports; 80-fixture parity suite | Common versioned report envelope still absent | Reuse; schema pending |
| YAML | Safe bounded loader, duplicate-key rejection, structure validation, source lines | No complete GitHub expression or shell interpreter | Preserve; further adversarial panel pending |
| Secrets | R005 provider/name regexes in step env and action inputs; R007 static cloud-action inputs | R005 misses workflow/job env; generic/embedded contexts incomplete; no entropy or explicit suppression policy found in inspected rule modules | High-priority detection/redaction work pending |
| Redaction | Shared known-pattern/configured-secret masking; storage read/write masking; secret-bearing fix suppression | Generic literals, encoded forms and metadata need cross-output tests before coverage expansion | Review pending; no policy/storage changes |
| Permissions | R002 handles explicit write-all, unknown defaults and mapping overrides | OIDC incorrectly retained workflow grants when every job removed them | Reproduced and fixed locally |
| OIDC | Existing untrusted-trigger rule and chain | External IAM and job-condition reachability remain unknown; mixed overrides previously contaminated scope | Mixed grants now job-scoped; severity/formula unchanged |
| Checkout | Existing risky-subsequent-operation persistence rule | Substring match accepted unrelated/local/subdirectory actions; universal storage claim wrong across versions | Exact parsed identity and version-neutral explanation fixed |
| Trigger trust | R003 PR head-ref checks; workflow_run/comment/dispatch rules | General expression reachability, newer checkout restrictions, unrelated action identification and cross-workflow provenance need investigation | Existing; incomplete |
| Script/environment injection | R004, dispatch and GITHUB_ENV rules | Broad event regex and shell-specific interpretation need positive/negative cases; GITHUB_OUTPUT/PATH coverage incomplete | Existing; incomplete |
| Supply chain | SHA action/reusable checks, container pinning, curl-pipe-shell, offline advisory data | Quoted/comment command false positives; no comprehensive dependency inventory | Existing; investigate |
| TLS bypass | No dedicated registered rule | curl/wget/env bypass needs bounded command-context analysis | New work pending |
| Filesystem permissions | No dedicated registered rule | Broad chmod detection needs executed-command versus documentation distinction | New work pending |
| Runner/container | Self-hosted rule and image pinning | Host/socket mounts, capabilities and privilege context incomplete; host configuration unavailable | Candidate expansion/defer with reasons |
| Cache/artifacts | Existing workflow_run artifact, cache and artifact-leak checks | Cross-workflow producer/consumer relationships not generally resolved | Existing; conditional |
| Scoring/chains | Existing rank-decay formula, trigger multipliers and 10 chain types | Overlapping chain contributions and relationship completeness need review | Formula unchanged |
| Remediation | Validated timeout and checkout-persistence edits; manual templates for other rules | Broader fixes must not be represented as validated | Existing verifier reused |
| Interfaces | CLI JSON/list/SARIF; Action reduced-disclosure JSON/Markdown/SARIF; web stored and ephemeral guest result | Shared schema must preserve existing shapes and the Action disclosure boundary | Contract work pending |

## Reproduction and measured reference benchmark

`tests/fixtures/phase_a/reproduction.yml` is the owner's synthetic workflow, stored as inert data and never executed. Local baseline exactly reproduces 8 findings, risk 98.667648, and hypothetical injection-to-exfil/oidc-abuse chains. The first context fixes leave this result unchanged. The AWS example literal is not evidence of a live credential. No credential or exploit was validated externally.

The unchanged 90-file reference labels were run before and after this block with `python -m benchmark.phase10_accuracy --output <directory>`. Evidence is under `.pytest_cache/phase_a/accuracy-before` and `accuracy-context-fix`; reproduction summaries are in the same parent directory.

| Cohort | Files | TP | FP | FN | Precision | Recall | F1 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Synthetic | 80 | 86 | 31 | 0 | 73.50% | 100% | 84.73% |
| Public source | 10 | 174 | 1 | 0 | 99.43% | 100% | 99.71% |
| Combined | 90 | 260 | 32 | 0 | 89.04% | 100% | 94.20% |

Counts are identical before/after; do not claim an accuracy gain on this corpus. Labels are author-labelled and partly tool-assisted, not independent validation. Unmatched predictions can include unannotated correct findings. The new 17 context cases were labelled from explicit semantics and documented expectations before the fix; they are author-labelled regression cases, not independent research. No 50-case independently reviewed enhancement cohort exists yet. Zizmor and Poutine were unavailable; no comparison was fabricated.

Three benchmark repetitions measured median whole-corpus time 0.1825 s before and 0.1792 s after. This small difference is not a demonstrated speed improvement. Phase A still requires paired workload sizes, P95, serialization and peak-memory measurements. The older hosted first-request delay is separate and not attributed to scanner cost.

## First verified fixes

- `app/rules/context.py`: reuse parsed action identity and explicit job-over-workflow permissions; empty permission mappings are not mistaken for omitted permissions.
- `r_oidc_write_untrusted.py`: remove invalid inherited grants, scope mixed overrides to affected jobs, sort trigger selection deterministically, state external policy dependencies. Existing all-inheriting workflow finding remains structurally compatible.
- `r_persist_credentials.py`: only the root `actions/checkout` action is treated as checkout. Existing risky-operation conditions and false opt-out remain; no unconditional finding was added.
- `r_excessive_permissions.py`: omitted permissions described as unknown external defaults, not guaranteed write access.
- `app/explain/templates.py`: persistence explanation no longer universally asserts `.git/config` storage.
- `tests/test_phase_a_context.py`: 17 synthetic positive/negative cases, including empty/read-only overrides, mixed jobs, lookalike actions, versions and opt-out.

Before fixes: 12 failures and 5 passes. After fixes: 151 focused context/rule/fixture/correlation/scoring/validated-remediation tests passed in 0.96 s. Ruff passed. Historical complete baseline remains 546 passed / 15 skipped; it is not described as a new full run. No test expectation or benchmark ground-truth annotation was altered to improve a score.

## Remaining work and boundaries

Continue A2 with secret detection and redaction together, then context-aware TLS/filesystem checks and a labelled enhancement panel. Finish A3–A6, shared schema, cross-output privacy, final available regression, and the technical report/PDF at the completion milestone. Do not create the final enhancement commit before owner review. Phase B and production activation remain out of scope.

Existing workflow persistence records metadata, line count and a content digest, not the raw YAML in the inspected SQLite workflow insert. Findings/explanations can still contain source-derived strings; historical generic-secret exposure needs review. No database schema, record or retention policy was changed. Automated repository writes remain disabled. Existing auth/deployment/enrollment changes and credentials were not touched.

Local rollback: review the diff and revert only these tracked rule/template edits; remove only the new Phase A files if explicitly desired. Do not use a repository-wide reset or clean, because unrelated enrollment/deployment work is present. Expenditure: INR 0.

## Official references checked

- [GitHub workflow permissions](https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-syntax#permissions): job overrides, omitted scopes and external event/default settings.
- [actions/checkout](https://github.com/actions/checkout): credential persistence differs by version; v6 documents runner-temporary-file storage. A pinned SHA alone does not establish a version without independent metadata.


## Completion update (2026-12-03)

The initial matrix above is historical. Implementation and final/deferred dispositions are now recorded in [Phase A completion review](reports/phase_a_security_engine.md). A2 secret/TLS/filesystem work, A4 graph/scoring validation and A5 internal schema are implemented; bounded A3 improvements and explicitly deferred semantic gaps are listed there. A6 evidence: 780 unique passing tests including Chromium and disposable PostgreSQL/enrollment; unchanged-label reference P/R/F1 88.44/100/93.86%; 64-case gap panel 26 TP/38 TN. No benchmark labels changed. Performance cost and unavailable coverage/security tools are disclosed. Final commit awaits owner review.
