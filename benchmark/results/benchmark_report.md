# ZEROVANT benchmark

## Detection metrics

Precision, recall and F1 use all 30 ZEROVANT rules and the annotated corpus.
Shared-rule recall restricts the denominator to labels for 24 mapped rules
with offline checks. Some mappings are approximate overlaps.
Each Zizmor diagnostic contributes one primary location and can satisfy at most one label.
Unmatched diagnostics count against measured precision even when the benchmark has no label for
their audit. Review them before interpreting them as incorrect detections.
Zizmor ran offline with configuration loading disabled. Poutine was skipped in this run.

| Tool | Cohort | Workflows | TP | FP | FN | Precision | All-rule recall | F1 | Shared labels | Shared-rule recall |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| ZEROVANT | synthetic | 80 | 86 | 31 | 0 | 0.735 | 1.0 | 0.8473 | 62 | 1.0 |
| Zizmor | synthetic | 80 | 40 | 32 | 46 | 0.5556 | 0.4651 | 0.5063 | 62 | 0.6452 |
| Poutine | synthetic | 80 | N/A | N/A | N/A | N/A | N/A | N/A | 62 | N/A |
| ZEROVANT | real_world | 10 | 174 | 1 | 0 | 0.9943 | 1.0 | 0.9971 | 142 | 1.0 |
| Zizmor | real_world | 10 | 114 | 16 | 60 | 0.8769 | 0.6552 | 0.75 | 142 | 0.8028 |
| Poutine | real_world | 10 | N/A | N/A | N/A | N/A | N/A | N/A | 142 | N/A |
| ZEROVANT | overall | 90 | 260 | 32 | 0 | 0.8904 | 1.0 | 0.942 | 204 | 1.0 |
| Zizmor | overall | 90 | 154 | 48 | 106 | 0.7624 | 0.5923 | 0.6667 | 204 | 0.7549 |
| Poutine | overall | 90 | N/A | N/A | N/A | N/A | N/A | N/A | 204 | N/A |

## Timing and chain capability

Across 3 sequential runs, full-corpus median elapsed time was 0.1706 s for ZEROVANT and 0.1811 s for Zizmor.
See timing.csv for the individual repetitions. The Phase 9 reference run was roughly 0.3 s per tool.
ZEROVANT emitted 10/10 annotated chain types. Zizmor emitted 0/10 native chains.
This measures a difference in output capability. Detection recall is reported separately above.
Poutine was not run and has no measured results.

## Manual label audit

The ground truth is author-labelled and partly tool-assisted. ZEROVANT's own output supplied the candidates for all 190 additions. The author checked those candidates against the fixture YAML before adding them. These labels therefore cannot serve as an independent validation set.

### Before and after relabelling

Both runs used the same current scanner, scoring code, offline Zizmor and 90 workflow files. The before run used the ground truth from commit `1fb5338`. The after run includes the 190 additions and retirement of four stale R001 labels. Each cell is precision / recall / F1.

| Cohort | Tool | Before | After |
|---|---|---|---|
| Synthetic | ZEROVANT | 54.70% / 100.00% / 70.72% | 73.50% / 100.00% / 84.73% |
| Synthetic | Zizmor | 54.17% / 60.94% / 57.35% | 55.56% / 46.51% / 50.63% |
| Real-world | ZEROVANT | 3.43% / 60.00% / 6.49% | 99.43% / 100.00% / 99.71% |
| Real-world | Zizmor | 4.62% / 60.00% / 8.57% | 87.69% / 65.52% / 75.00% |
| Combined | ZEROVANT | 23.97% / 94.59% / 38.25% | 89.04% / 100.00% / 94.20% |
| Combined | Zizmor | 22.28% / 60.81% / 32.61% | 76.24% / 59.23% / 66.67% |

The corpus is small and author-labelled. The additions were reviewed against the YAML
after running the extension rules, so this is a retrospective evaluation.
The four original real-world R001 misses were stale labels:

- `pallets_flask_tests.yaml` (R001): Checkout and setup-python use full commit SHAs at lines 35–36 and 47–48.
- `urllib3_urllib3_ci.yml` (R001): Checkout uses full commit SHAs at lines 18, 106 and 144.
- `psf_black_test.yml` (R001): Checkout uses full commit SHAs at lines 48, 90 and 111.
- `pallets_click_tests.yaml` (R001): Checkout uses full commit SHAs at lines 30 and 45.

The Pydantic release job's OIDC diagnostic was not labelled because its
tag-only job condition excludes pull requests. The synthetic third-party
uploader's need for write scopes cannot be verified from its workflow alone.

Unmatched labels on the current real-world cohort:

- None.

### Every added annotation

| Fixture | Rule | Job | Line |
|---|---|---|---:|
| `vuln_r001_unpinned.yml` | missing-timeout | build | 5 |
| `vuln_r002_excessive_perms.yml` | missing-timeout | test | 7 |
| `vuln_r002_excessive_perms.yml` | permissions-overbroad-job | test | 9 |
| `vuln_r002_excessive_perms.yml` | oidc-write-untrusted | test | 9 |
| `vuln_r003_pr_target_checkout.yml` | missing-timeout | pwn_me | 7 |
| `vuln_r004_script_injection.yml` | missing-timeout | echo_title | 7 |
| `vuln_r005_plaintext_secret.yml` | missing-timeout | notify | 5 |
| `vuln_r006_secret_in_log.yml` | missing-timeout | debug_job | 5 |
| `vuln_r007_long_lived_credentials.yml` | missing-timeout | deploy_aws | 7 |
| `vuln_r008_deploy_environment.yml` | missing-timeout | deploy_prod | 7 |
| `vuln_r009_self_hosted_runner.yml` | missing-timeout | run_on_prem | 7 |
| `vuln_r010_third_party_action.yml` | missing-timeout | third_party_step | 5 |
| `chain_pwn_request.yml` | missing-timeout | pwn_target_job | 7 |
| `chain_injection_to_exfil.yml` | missing-timeout | triage | 7 |
| `chain_injection_to_exfil.yml` | permissions-overbroad-job | triage | 10 |
| `chain_supply_chain_takeover.yml` | missing-timeout | publish_job | 7 |
| `chain_supply_chain_takeover.yml` | persist-credentials | publish_job | 13 |
| `chain_supply_chain_takeover.yml` | secret-to-unpinned-action | publish_job | 15 |
| `chain_deploy_blast_radius.yml` | missing-timeout | production_deploy | 7 |
| `chain_runner_persistence.yml` | missing-timeout | host_execution | 7 |
| `safe_edge_triggers.yaml` | missing-timeout | override_job | 8 |
| `safe_edge_triggers.yaml` | permissions-overbroad-job | override_job | 11 |
| `actions_checkout_check_dist.yml` | missing-timeout | check-dist | 21 |
| `actions_checkout_check_dist.yml` | persist-credentials | check-dist | 25 |
| `actions_checkout_check_dist.yml` | R002 | check-dist | 21 |
| `actions_checkout_check_dist.yml` | R001 | check-dist | 28 |
| `actions_checkout_check_dist.yml` | R001 | check-dist | 47 |
| `pallets_flask_tests.yaml` | missing-timeout | tests | 17 |
| `pallets_flask_tests.yaml` | missing-timeout | typing | 44 |
| `pallets_flask_tests.yaml` | R002 | tests | 17 |
| `pallets_flask_tests.yaml` | R002 | typing | 44 |
| `pydantic_pydantic_ci.yml` | missing-timeout | lint | 17 |
| `pydantic_pydantic_ci.yml` | missing-timeout | docs-build | 44 |
| `pydantic_pydantic_ci.yml` | missing-timeout | test-memray | 76 |
| `pydantic_pydantic_ci.yml` | missing-timeout | test | 96 |
| `pydantic_pydantic_ci.yml` | missing-timeout | test-fastapi | 173 |
| `pydantic_pydantic_ci.yml` | missing-timeout | test-plugin | 189 |
| `pydantic_pydantic_ci.yml` | missing-timeout | test-mypy | 217 |
| `pydantic_pydantic_ci.yml` | missing-timeout | coverage-combine | 288 |
| `pydantic_pydantic_ci.yml` | missing-timeout | test-typing-extensions | 319 |
| `pydantic_pydantic_ci.yml` | missing-timeout | check | 355 |
| `pydantic_pydantic_ci.yml` | missing-timeout | release | 380 |
| `pydantic_pydantic_ci.yml` | missing-timeout | send-tweet | 415 |
| `pydantic_pydantic_ci.yml` | persist-credentials | lint | 25 |
| `pydantic_pydantic_ci.yml` | persist-credentials | docs-build | 47 |
| `pydantic_pydantic_ci.yml` | persist-credentials | test-memray | 80 |
| `pydantic_pydantic_ci.yml` | persist-credentials | test | 131 |
| `pydantic_pydantic_ci.yml` | persist-credentials | test-plugin | 193 |
| `pydantic_pydantic_ci.yml` | persist-credentials | test-mypy | 239 |
| `pydantic_pydantic_ci.yml` | persist-credentials | coverage-combine | 293 |
| `pydantic_pydantic_ci.yml` | persist-credentials | test-typing-extensions | 330 |
| `pydantic_pydantic_ci.yml` | persist-credentials | release | 393 |
| `pydantic_pydantic_ci.yml` | R002 | lint | 17 |
| `pydantic_pydantic_ci.yml` | R002 | docs-build | 44 |
| `pydantic_pydantic_ci.yml` | R002 | test-memray | 76 |
| `pydantic_pydantic_ci.yml` | R002 | test | 96 |
| `pydantic_pydantic_ci.yml` | R002 | test-fastapi | 173 |
| `pydantic_pydantic_ci.yml` | R002 | test-plugin | 189 |
| `pydantic_pydantic_ci.yml` | R002 | test-mypy | 217 |
| `pydantic_pydantic_ci.yml` | R002 | coverage-combine | 288 |
| `pydantic_pydantic_ci.yml` | R002 | test-typing-extensions | 319 |
| `pydantic_pydantic_ci.yml` | R002 | check | 355 |
| `pydantic_pydantic_ci.yml` | R002 | send-tweet | 415 |
| `pydantic_pydantic_ci.yml` | R001 | lint | 27 |
| `pydantic_pydantic_ci.yml` | R001 | lint | 38 |
| `pydantic_pydantic_ci.yml` | R001 | docs-build | 47 |
| `pydantic_pydantic_ci.yml` | R001 | docs-build | 49 |
| `pydantic_pydantic_ci.yml` | R001 | test-memray | 80 |
| `pydantic_pydantic_ci.yml` | R001 | test-memray | 82 |
| `pydantic_pydantic_ci.yml` | R001 | test | 131 |
| `pydantic_pydantic_ci.yml` | R001 | test | 133 |
| `pydantic_pydantic_ci.yml` | R001 | test | 168 |
| `pydantic_pydantic_ci.yml` | R001 | test-fastapi | 179 |
| `pydantic_pydantic_ci.yml` | R001 | test-fastapi | 182 |
| `pydantic_pydantic_ci.yml` | R001 | test-plugin | 193 |
| `pydantic_pydantic_ci.yml` | R001 | test-plugin | 195 |
| `pydantic_pydantic_ci.yml` | R001 | test-mypy | 239 |
| `pydantic_pydantic_ci.yml` | R001 | test-mypy | 241 |
| `pydantic_pydantic_ci.yml` | R001 | test-mypy | 269 |
| `pydantic_pydantic_ci.yml` | R001 | test-mypy | 283 |
| `pydantic_pydantic_ci.yml` | R001 | coverage-combine | 293 |
| `pydantic_pydantic_ci.yml` | R001 | coverage-combine | 295 |
| `pydantic_pydantic_ci.yml` | R001 | coverage-combine | 300 |
| `pydantic_pydantic_ci.yml` | R001 | coverage-combine | 314 |
| `pydantic_pydantic_ci.yml` | R001 | test-typing-extensions | 330 |
| `pydantic_pydantic_ci.yml` | R001 | test-typing-extensions | 332 |
| `pydantic_pydantic_ci.yml` | R001 | check | 375 |
| `pydantic_pydantic_ci.yml` | R001 | release | 393 |
| `pydantic_pydantic_ci.yml` | R001 | release | 396 |
| `pydantic_pydantic_ci.yml` | R001 | release | 405 |
| `pydantic_pydantic_ci.yml` | R001 | release | 413 |
| `pydantic_pydantic_ci.yml` | R001 | send-tweet | 422 |
| `pydantic_pydantic_ci.yml` | R010 | lint | 27 |
| `pydantic_pydantic_ci.yml` | R010 | lint | 38 |
| `pydantic_pydantic_ci.yml` | R010 | docs-build | 49 |
| `pydantic_pydantic_ci.yml` | R010 | test-memray | 82 |
| `pydantic_pydantic_ci.yml` | R010 | test | 133 |
| `pydantic_pydantic_ci.yml` | R010 | test-plugin | 195 |
| `pydantic_pydantic_ci.yml` | R010 | test-mypy | 241 |
| `pydantic_pydantic_ci.yml` | R010 | test-typing-extensions | 332 |
| `pydantic_pydantic_ci.yml` | R010 | check | 375 |
| `pydantic_pydantic_ci.yml` | R010 | release | 405 |
| `pydantic_pydantic_ci.yml` | R010 | release | 413 |
| `fastapi_fastapi_test.yml` | missing-timeout | lint | 16 |
| `fastapi_fastapi_test.yml` | missing-timeout | test | 44 |
| `fastapi_fastapi_test.yml` | missing-timeout | coverage-combine | 95 |
| `fastapi_fastapi_test.yml` | missing-timeout | check | 127 |
| `fastapi_fastapi_test.yml` | persist-credentials | test | 61 |
| `fastapi_fastapi_test.yml` | persist-credentials | coverage-combine | 103 |
| `fastapi_fastapi_test.yml` | R002 | lint | 16 |
| `fastapi_fastapi_test.yml` | R002 | test | 44 |
| `fastapi_fastapi_test.yml` | R002 | coverage-combine | 95 |
| `fastapi_fastapi_test.yml` | R002 | check | 127 |
| `fastapi_fastapi_test.yml` | R001 | lint | 25 |
| `fastapi_fastapi_test.yml` | R001 | lint | 31 |
| `fastapi_fastapi_test.yml` | R001 | test | 61 |
| `fastapi_fastapi_test.yml` | R001 | test | 63 |
| `fastapi_fastapi_test.yml` | R001 | test | 69 |
| `fastapi_fastapi_test.yml` | R001 | test | 90 |
| `fastapi_fastapi_test.yml` | R001 | coverage-combine | 103 |
| `fastapi_fastapi_test.yml` | R001 | coverage-combine | 104 |
| `fastapi_fastapi_test.yml` | R001 | coverage-combine | 111 |
| `fastapi_fastapi_test.yml` | R001 | coverage-combine | 121 |
| `fastapi_fastapi_test.yml` | R001 | check | 138 |
| `fastapi_fastapi_test.yml` | R010 | check | 138 |
| `pytest_dev_pytest_test.yml` | missing-timeout | package | 30 |
| `pytest_dev_pytest_test.yml` | R001 | package | 38 |
| `pytest_dev_pytest_test.yml` | R001 | build | 170 |
| `pytest_dev_pytest_test.yml` | R001 | build | 176 |
| `pytest_dev_pytest_test.yml` | R001 | build | 182 |
| `pytest_dev_pytest_test.yml` | R001 | build | 208 |
| `pytest_dev_pytest_test.yml` | R010 | package | 38 |
| `pytest_dev_pytest_test.yml` | R010 | build | 208 |
| `urllib3_urllib3_ci.yml` | missing-timeout | coverage | 138 |
| `urllib3_urllib3_ci.yml` | persist-credentials | test | 105 |
| `urllib3_urllib3_ci.yml` | persist-credentials | coverage | 143 |
| `urllib3_urllib3_ci.yml` | R010 | test | 118 |
| `urllib3_urllib3_ci.yml` | R010 | test | 121 |
| `cli_cli_deployment.yml` | missing-timeout | linux | 29 |
| `cli_cli_deployment.yml` | missing-timeout | macos | 63 |
| `cli_cli_deployment.yml` | missing-timeout | windows | 120 |
| `cli_cli_deployment.yml` | missing-timeout | release | 224 |
| `cli_cli_deployment.yml` | persist-credentials | linux | 34 |
| `cli_cli_deployment.yml` | persist-credentials | macos | 68 |
| `cli_cli_deployment.yml` | persist-credentials | windows | 125 |
| `cli_cli_deployment.yml` | persist-credentials | release | 230 |
| `cli_cli_deployment.yml` | persist-credentials | release | 234 |
| `cli_cli_deployment.yml` | secret-to-unpinned-action | release | 357 |
| `cli_cli_deployment.yml` | R001 | linux | 37 |
| `cli_cli_deployment.yml` | R001 | linux | 41 |
| `cli_cli_deployment.yml` | R001 | linux | 53 |
| `cli_cli_deployment.yml` | R001 | macos | 69 |
| `cli_cli_deployment.yml` | R001 | macos | 71 |
| `cli_cli_deployment.yml` | R001 | macos | 93 |
| `cli_cli_deployment.yml` | R001 | macos | 111 |
| `cli_cli_deployment.yml` | R001 | windows | 126 |
| `cli_cli_deployment.yml` | R001 | windows | 128 |
| `cli_cli_deployment.yml` | R001 | windows | 132 |
| `cli_cli_deployment.yml` | R001 | windows | 171 |
| `cli_cli_deployment.yml` | R001 | windows | 215 |
| `cli_cli_deployment.yml` | R001 | release | 231 |
| `cli_cli_deployment.yml` | R001 | release | 233 |
| `cli_cli_deployment.yml` | R001 | release | 235 |
| `cli_cli_deployment.yml` | R001 | release | 358 |
| `cli_cli_deployment.yml` | R010 | linux | 41 |
| `cli_cli_deployment.yml` | R010 | macos | 93 |
| `cli_cli_deployment.yml` | R010 | windows | 132 |
| `cli_cli_deployment.yml` | R010 | windows | 171 |
| `cli_cli_deployment.yml` | R010 | release | 358 |
| `expressjs_express_ci.yml` | missing-timeout | test | 8 |
| `expressjs_express_ci.yml` | missing-timeout | coverage | 195 |
| `expressjs_express_ci.yml` | persist-credentials | test | 124 |
| `expressjs_express_ci.yml` | persist-credentials | coverage | 199 |
| `expressjs_express_ci.yml` | secret-to-unpinned-action | coverage | 215 |
| `expressjs_express_ci.yml` | R002 | test | 8 |
| `expressjs_express_ci.yml` | R002 | coverage | 195 |
| `expressjs_express_ci.yml` | R001 | test | 189 |
| `expressjs_express_ci.yml` | R001 | coverage | 199 |
| `expressjs_express_ci.yml` | R001 | coverage | 206 |
| `expressjs_express_ci.yml` | R001 | coverage | 216 |
| `expressjs_express_ci.yml` | R010 | coverage | 216 |
| `psf_black_test.yml` | missing-timeout | test | 32 |
| `psf_black_test.yml` | missing-timeout | coveralls-finish | 84 |
| `psf_black_test.yml` | missing-timeout | uvloop | 100 |
| `psf_black_test.yml` | R010 | test | 77 |
| `psf_black_test.yml` | R010 | coveralls-finish | 95 |
| `pallets_click_tests.yaml` | missing-timeout | tests | 13 |
| `pallets_click_tests.yaml` | missing-timeout | typing | 42 |
| `pallets_click_tests.yaml` | R010 | tests | 33 |
| `pallets_click_tests.yaml` | R010 | typing | 48 |

### Real-world Zizmor diagnostics without a nearby mapped ZEROVANT finding

Candidate matches use a mapped rule, compatible job and a three-line window.
Unmapped audits and location differences are listed for review.

| Fixture | Zizmor audit | Job | Line |
|---|---|---|---:|
| `pallets_flask_tests.yaml` | artipacked | tests | 35 |
| `pallets_flask_tests.yaml` | artipacked | typing | 47 |
| `pallets_flask_tests.yaml` | excessive-permissions |  | 1 |
| `pydantic_pydantic_ci.yml` | artipacked | test-fastapi | 179 |
| `pydantic_pydantic_ci.yml` | excessive-permissions |  | 1 |
| `pydantic_pydantic_ci.yml` | cache-poisoning | test-mypy | 269 |
| `pydantic_pydantic_ci.yml` | adhoc-packages | test-mypy | 274 |
| `fastapi_fastapi_test.yml` | artipacked | lint | 23 |
| `fastapi_fastapi_test.yml` | excessive-permissions |  | 1 |
| `urllib3_urllib3_ci.yml` | artipacked | package | 17 |
| `urllib3_urllib3_ci.yml` | excessive-permissions |  | 5 |
| `cli_cli_deployment.yml` | excessive-permissions |  | 9 |
| `cli_cli_deployment.yml` | cache-poisoning | linux | 37 |
| `cli_cli_deployment.yml` | cache-poisoning | macos | 71 |
| `cli_cli_deployment.yml` | cache-poisoning | windows | 128 |
| `expressjs_express_ci.yml` | excessive-permissions |  | 1 |
