# Advisory-driven accuracy evaluation for v1.2.1

The baseline is local commit `362ac75`. This cycle used 12 complete GitHub Actions workflow snapshots pinned by source commit and content SHA-256. The manifest in `benchmark/advisory_corpus.json` records repositories, paths, published evidence and scored locations. Retrieved source files are kept outside Git. No workflow or repository code was executed.

The Appsmith pair was used for development. The evaluation split contains one Stirling PDF pair, one kpt pair and three Emissary pairs. Whole repositories were kept on one side of the split. Three Emissary files share one advisory, so the ten evaluation snapshots represent three advisory families. The split was selected by the project and is small. It is not a blind or independent estimate of overall field accuracy.

| Split | Public evidence | Scored mechanism |
| --- | --- | --- |
| Development | [Appsmith GHSL-2024-277](https://securitylab.github.com/advisories/GHSL-2024-277_Appsmith/) and [fix](https://github.com/appsmithorg/appsmith/commit/e0fb8f91cfd5218ae37a69577ae376ed415b130e) | Dynamic event text moves through a declared environment mapping and back into script source. |
| Evaluation | [Stirling PDF GHSL-2024-205/206](https://securitylab.github.com/advisories/GHSL-2024-205_GHSL-2024-206_Stirling_PDF/) and [fix](https://github.com/Stirling-Tools/Stirling-PDF/commit/a6ae373) | A changed-file list crosses steps and is then interpolated. |
| Evaluation | [kpt GHSL-2026-207](https://securitylab.github.com/advisories/GHSL-2026-207_kptdev_kpt_repository/) and [fix](https://github.com/kptdev/kpt/pull/4780) | Pull request metadata reaches a later script through a step output. |
| Evaluation | [Emissary CVE-2026-35580](https://github.com/advisories/GHSA-3g6g-gq4r-xjm9) and [input-handling patch](https://github.com/NationalSecurityAgency/emissary/pull/1286) | Direct dispatch-input interpolation in version, release and cherry-pick workflows. |

One advisory decision counts per workflow snapshot. A matched decision requires the mapped rule, within the advisory location where one is specified. For Emissary the whole workflow is the unit because multiple reported input sites can share a scanner finding. Other diagnostics are kept as rule counts for review. They are neither implied false positives nor evidence of a clean workflow. The existing 90-workflow results retain their original finding-level scoring.

| Dataset and scanner | TP | FP | FN | Precision | Recall | F1 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Frozen reference, ZEROVANT before and after | 260 | 29 unmatched | 0 | 89.97% | 100% | 94.72% |
| Advisory development, ZEROVANT before | 0 | 0 | 1 | Undefined | 0% | 0% |
| Advisory development, ZEROVANT after | 1 | 0 | 0 | 100% | 100% | 100% |
| Advisory evaluation, ZEROVANT before and after | 3 | 0 | 2 | 100% | 60% | 75% |
| Advisory evaluation, zizmor 1.32.0 | 5 | 3 | 0 | 62.50% | 100% | 76.92% |
| Advisory evaluation, actionlint 1.7.11 | 0 | 0 | 5 | Undefined | 0% | 0% |

Zizmor ran offline with default persona and no config. Its `template-injection` audit covered the two cross-step flows ZEROVANT missed. Its three apparent patched-case false positives are broad advisory-matching results. They include warnings involving actor, branch, environment and prior-job data. Those results require individual provenance review. They do not show that the original fixed interpolation remains, and the advisory does not establish that every flagged path is safe. Actionlint ran with its built-in static checks and optional shellcheck and pyflakes integrations disabled. The matched subset counted only diagnostics explicitly describing untrusted input. General syntax and type diagnostics were retained separately.

The verified Appsmith miss led to bounded provenance analysis for a declared environment binding, including the documented JSON serializer form. Native shell variable use and numeric or Boolean webhook fields retain their previous treatment. The PyTorch advisory also documents a branch-string source the direct interpolation rule previously missed. The checkout rule now recognizes PR merge refs and accounts for guards that exclude the privileged trigger. This latter case comes from the DataDog/trivy advisory and GitHub's checkout guidance. DataDog removed the workflow, so it contributes targeted regression examples rather than a fabricated patched workflow or metric. [PyTorch advisory](https://securitylab.github.com/advisories/GHSL-2023-181_Pytorch/) · [DataDog/trivy advisory](https://securitylab.github.com/advisories/GHSL-2026-199_DataDog_trivy_repository/) · [GitHub checkout guidance](https://docs.github.com/en/actions/reference/security/securely-using-pull_request_target)

Stirling PDF and kpt remain explicit misses for this bounded release. A workflow-run artifact warning on kpt appears before and after its patch. It identifies a different trust boundary and cannot substitute for the missed interpolation finding. The original benchmark still has 29 unmatched findings. The score did not reach 95% there, and the new sample's 100% precision covers just three matched detections while missing two advisory cases.

```powershell
python -m benchmark.advisory_accuracy --inputs <snapshot-folder> --output advisory-results.json
python -m benchmark.contextual_accuracy --output frozen-results.json
python -m pytest tests/test_advisory_context.py tests/test_semantic_accuracy_holdout.py -q
```

Use manifest repo, revision and path to retrieve files from GitHub's raw content host, saving each as `<id>-before.yml` or `<id>-after.yml`. The evaluator checks the SHA-256 for every file. Optional `--zizmor` and `--actionlint` paths add comparison metrics. All 32 rules and ten attack-chain definitions were preserved. The existing deployment was preserved and this cycle cost ₹0.

The consolidated candidate run passed 837 pytest tests and skipped the PostgreSQL module because that invocation had no test database. The separate disposable PostgreSQL 17 run completed all 30 integration tests, including migrations and row-level security. All six extension tests and Ruff passed. The original synthetic reproduction returned 13 findings, three hypothetical chains and a score of 99.528227.

In five warm runs, the median parsing and analysis time for the frozen corpus was 1,015 ms before and 1,166 ms after. Individual run ranges overlapped. These Windows measurements include parsing, exclude fixture reads, and were collected while other verification was active. They do not isolate the cost of the detector changes.
