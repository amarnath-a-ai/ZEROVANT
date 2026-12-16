# Contextual detection accuracy

This follow-up starts at local commit `42a773a`. It changes detection decisions in existing rules. The scope is static inspection of each submitted workflow, with no additional dependencies, network calls or workflow execution.

| Observable context | Detection decision |
| --- | --- |
| Event guards | Prove an event unreachable from bounded conditions over event-name comparisons, a documented tag-ref predicate, parentheses and Boolean conjunction/disjunction. Unknown predicates stay reachable unless another clause independently excludes the event. OIDC uses the reachable event set per job. |
| Effective permissions | A job override replaces the workflow grant, including an empty override. The workflow-level `write-all` alert requires an inheriting job. The trigger-based contents-write check considers job reachability and retains broad-grant warnings. |
| Credential flow | Follow explicit GitHub credential references through workflow, job and step environment precedence into a simple POSIX print command or an action on a mutable ref. An explicit binding can be shadowed at a narrower scope. Evidence contains binding names only. |
| Shell options and typed inputs | Account for curl option order and transfer boundaries. Refuse to infer safety from a negation if arguments are ambiguous. A short set of exact numeric and Boolean webhook fields no longer counts as free-text shell interpolation. Neighboring string values still trigger the rule. |
| Action identity and execution | Recognize the upload action by its exact owner, repository and root path. A conditional checkout and a later consumer must share a possible event. Reusable workflows keep conservative caller-event handling. |

ARGUS provides the research basis for separating source, propagation and sink. Actionlint informed the explicit shell boundary. Zizmor informed the distinction between template interpolation and runtime variable access, as well as keeping the inference conservative where input or action behavior is unknown.

- [ARGUS, USENIX Security 2023](https://www.usenix.org/conference/usenixsecurity23/presentation/muralee)
- [Actionlint checks and shell integration](https://github.com/rhysd/actionlint/blob/main/docs/checks.md)
- [Zizmor template injection audit](https://docs.zizmor.sh/audits/#template-injection)
- [GitHub workflow syntax and permissions](https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-syntax)
- [GitHub expression operators](https://docs.github.com/en/actions/reference/workflows-and-actions/expressions)
- [GitHub webhook payload fields](https://docs.github.com/en/webhooks/webhook-events-and-payloads)
- [Curl option semantics](https://curl.se/docs/manpage.html#-k)

| Corpus | Revision | TP | FP or unmatched | FN | Precision | Recall | F1 |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Frozen reference, 90 workflows | Baseline | 260 | 29 | 0 | 89.97% | 100% | 94.72% |
| Frozen reference, 90 workflows | Updated | 260 | 29 | 0 | 89.97% | 100% | 94.72% |
| Separate semantic holdout, 23 decisions | Baseline | 9 | 8 | 2 | 52.94% | 81.82% | 64.29% |
| Separate semantic holdout, 23 decisions | Updated | 11 | 0 | 0 | 100% | 100% | 100% |

The frozen reference uses its existing one-to-one finding matcher. The holdout has 11 positive and 12 negative expected rule decisions, with one target rule per workflow. The same holdout was evaluated on an archive of the baseline and the updated code. The cases were authored for this change and quantify specific regressions. They are neither a blind corpus nor an estimate of real-world accuracy. The 95% target on the original benchmark remains unmet.

The timing harness preloads workflow text, discards one warm-up pass, and measures five parsing-plus-analysis passes on Windows with Python 3.11.9. Median scan time for the full corpus was 161.49 ms before and 158.02 ms after. Median per-workflow time was 0.918 ms before and 0.903 ms after. The ranges overlap, so this run shows no material slowdown and does not establish a speedup. Timing excludes reading fixture files and label comparison. The JSON results record each pass.

```powershell
python -m benchmark.contextual_accuracy --output benchmark/results/contextual_after.json
python -m pytest tests/test_semantic_accuracy_holdout.py -q
```

The analysis does not model arbitrary shell assignments, cross-step environment files, called workflow bodies or transitive Action behavior. It also cannot determine whether an opaque script needs a permission or a publisher should be trusted. These limits constrain what can be inferred from the remaining reference predictions. All 32 rule IDs and ten chain definitions are retained. Expenditure was ₹0. Release finalization remains on hold.

The baseline passed 805 pytest tests. The updated scanner passed 828, including the 23 new holdout checks and browser coverage. Both runs skipped the PostgreSQL suite because disposable admin and runtime connections were unavailable. The extension's six Node tests and Ruff passed. The original synthetic workflow returned 13 findings, three chains and 99.528227 risk.
