# Precision review of the frozen 90-workflow reference corpus

Review date: 2026-12-16. The original `benchmark/ground_truth.json` and its saved Phase A results were not changed. A matched finding is one-to-one by the existing `finding_pairs` method. Its 34 unmatched detections are **not** automatically 34 confirmed false positives: most fixtures label the rule under test rather than every co-occurring weakness. This is a manual, author-conducted review, not independent real-world validation. “Valid” below means the implemented rule's stated configuration pattern is present; it does not assert exploitation.

| # | Fixture (under `tests/fixtures/`) | Rule | Review | Basis |
|---:|---|---|---|---|
| 1 | vulnerable/chain_pwn_request | persist-credentials | Valid additional | Checkout retains credentials in a privileged PR flow. |
| 2 | vulnerable/chain_supply_chain_takeover | permissions-overbroad-job | Context-dependent | Opaque third-party action behavior prevents proving its write grant unnecessary. |
| 3 | real_world/pydantic_pydantic_ci | oidc-write-untrusted | Confirmed false positive | Release job's tag-only condition excludes PR refs despite a workflow-level PR trigger. |
| 4 | real_world/cli_cli_deployment | R005 | Context-dependent | Medium-confidence static assignment protects a temporary keychain; credential impact requires review. Value was not printed. |
| 5 | extension/vulnerable/ext_r12_secret_to_unpinned_action | R001 | Valid additional | Action uses a mutable ref. |
| 6 | extension/vulnerable/ext_r12_secret_to_unpinned_action | R010 | Valid additional | External action provenance remains relevant. |
| 7 | extension/safe/ext_r12_safe | R010 | Valid policy warning | SHA pinning resolves mutability but does not establish publisher trust. |
| 8 | extension/vulnerable/ext_r16_github_env_injection | R004 | Valid additional | Untrusted expression reaches a shell context. |
| 9 | extension/vulnerable/ext_r17_workflow_run_artifact | R002 | Context-dependent | Multiple write scopes are present, but the consumer's exact permission needs are unknown. |
| 10 | extension/vulnerable/ext_r18_comment_no_auth | R002 | Valid additional | Untrusted comment trigger has broad write access without author guard. |
| 11 | extension/safe/ext_r18_safe | R002 | Context-dependent | Author guard removes the target rule's issue; opaque handler may still require write scopes. |
| 12 | extension/vulnerable/ext_r20_bot_actor_spoofing | R002 | Valid additional | Spoofable actor check combines with broad write access. |
| 13 | extension/safe/ext_r20_safe | R002 | Context-dependent | Identifier-based actor check is sound, but merge operation may need both write scopes. |
| 14 | extension/vulnerable/ext_r21_unpinned_reusable_workflow | R001 | Valid additional | Reusable workflow has a mutable ref. |
| 15 | extension/vulnerable/ext_r21_unpinned_reusable_workflow | R010 | Valid additional | External reusable workflow provenance. |
| 16 | extension/safe/ext_r21_safe | R010 | Valid policy warning | Immutable pin does not establish publisher trust. |
| 17 | extension/vulnerable/ext_r24_insecure_commands | insecure-commands-enabled | Valid additional | Deprecated insecure command mode is present. |
| 18 | extension/vulnerable/ext_r26_oidc_untrusted | R001 | Valid additional | Cloud action uses a mutable ref. |
| 19 | extension/safe/ext_r26_safe | permissions-overbroad-job | Confirmed false positive | `id-token: write` mints OIDC tokens; it does not grant repository mutation. |
| 20 | extension/vulnerable/ext_r27_permissions_overbroad_job | R002 | Valid additional | Multiple write scopes on a read-only test job. |
| 21 | extension/vulnerable/ext_r30_known_vulnerable_action | R001 | Valid additional | Third-party action uses a mutable ref. |
| 22 | extension/vulnerable/ext_r30_known_vulnerable_action | R010 | Valid additional | External publisher provenance is independently relevant. |
| 23 | extension/chains/neg_core_pwn_request_no_privilege | R003 | Valid potential weakness | PR head executes under `pull_request_target`; read-only token does not itself prove secrets unavailable. The *chain* remains absent. |
| 24 | extension/chains/neg_core_supply_chain_readonly | R001 | Valid additional | External action uses a mutable ref even with read-only token. |
| 25 | extension/chains/neg_core_supply_chain_readonly | R010 | Valid policy warning | External provenance remains; the privileged *chain* remains absent. |
| 26 | extension/chains/neg_core_deploy_protected | permissions-overbroad-job | Confirmed false positive | OIDC-only write is required for a protected deploy. |
| 27 | extension/chains/chain_comment_trigger_takeover | R002 | Valid additional | Comment-triggered job grants write permissions. |
| 28 | extension/chains/chain_credential_persistence | R010 | Valid additional | External action is present alongside persisted credentials. |
| 29 | extension/chains/chain_oidc_abuse | R001 | Valid additional | Cloud action uses a mutable ref. |
| 30 | extension/chains/neg_artifact_poisoning_split | workflow-run-untrusted-artifact | Confirmed false positive | The artifact is only listed; it is neither processed nor executed. The separate credentialed job does not consume it. |
| 31 | extension/chains/neg_comment_with_auth | R002 | Context-dependent | Author guard removes the target chain; bot script's write needs remain unknown. |
| 32 | extension/chains/neg_credential_persistence_split | R001 | Valid additional | Separate job still invokes an unpinned action; no credential-persistence chain. |
| 33 | extension/chains/neg_credential_persistence_split | R010 | Valid policy warning | External action is present in the separate job. |
| 34 | extension/chains/neg_oidc_trusted | permissions-overbroad-job | Confirmed false positive | OIDC-only write on a trusted push is not repository write access. |

Adjudication: **5 confirmed rule-context false positives, 23 additional rule hits or policy warnings, 6 context-dependent cases**. Confirmed defects were fixed with a conservative tag/push-only OIDC job guard, exclusion of `id-token` from repository-write analysis, and a requirement that a downloaded workflow-run artifact could be processed by a later step. Unknown consumers remain flagged. No rule or attack-chain definition was removed, and no benchmark label was changed.

Frozen reference before: TP 260, unmatched 34, FN 0, precision 88.44%, recall 100%, F1 93.86%. After these code fixes, using the *same unchanged labels and matching method*: TP 260, unmatched 29, FN 0, precision **89.97%**, recall **100%**, F1 **94.72%**. The 95% precision target on the frozen labels was **not** reached. Re-labelling valid extra warnings to raise that number would compromise comparability. The six-case, separately stored, author-labelled contextual holdout passed (three positive and three negative rule expectations); it is too small to estimate real-world accuracy. The 90-workflow local scan measured 1.59 ms median per file and 299.38 ms total in one Windows Python 3.11.9 run; these absolute figures are not a controlled before/after performance comparison.

Known limitations: condition recognition accepts only clear AND-conjoined push or tag guards and intentionally retains findings for complex OR expressions. The artifact check conservatively treats nontrivial later steps as potential consumers. Third-party provenance and permission warnings require human review; a static scanner cannot know external action behavior or cloud trust policies. A zero risk score means no findings under supported checks, not proof of security.

The 95% target cannot be justified on the frozen labels with the current adjudication. At most six remaining cases were classified as context-dependent; even removing all six would leave 23 legitimate unmatched detections and yield only 260 / (260 + 23) = 91.87% on this matching method. Reaching 95% would require at most 13 unmatched detections, so it would require suppressing at least ten reviewed legitimate warnings after resolving every ambiguous case. The appropriate next accuracy study is independently reviewed, exhaustively labelled workflows, reported separately from this unchanged reference panel.
