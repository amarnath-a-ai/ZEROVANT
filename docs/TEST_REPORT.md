# Existing project test report

## Audit scope

The committed baseline was tested in a separate checkout at `dc879a2`. The uncommitted operations work stayed in the development checkout and was tested separately. This kept the two sets of results attributable to their respective code.

| Check | Result |
| --- | --- |
| Committed baseline | 345 passed in 54.75s, including 14 Chromium tests. Ruff passed. |
| Pre-existing operations changes | 25 targeted hosted, monitoring, and signed-automation tests passed in 18.07s. Ruff passed. |
| Restart regression | Valid pasted YAML persists to a real temporary SQLite database. A restarted Flask app returns the same scan and history. Invalid YAML returns 422 without creating a scan. |
| Full suite with restart regression | 346 passed in 53.26s. Ruff reported `All checks passed!`. |
| Workflow self-audit | `Repository Risk Score: 0.0/100 [LOW]`. |
| Bundled demo | Baseline 33 findings with risk 99.90. Fixed 0 findings with risk 0.00. History contained both scans. |

## Reproduce

Run these commands from the repository checkout after installing the development requirements and Chromium.

```powershell
python -m pytest -q --tb=short
python -m ruff check
python cli.py scan .github/workflows --exit-code
powershell -NoProfile -ExecutionPolicy Bypass -File .\demo\run_demo.ps1
```

## Current-branch audit refresh

- Baseline `d1b15ab` reported `352 passed, 1 skipped in 56.14s`. The optional PostgreSQL integration module requires separate local database connections. Chromium is included in the Windows suite.
- Reproduced two HTTP 201 responses and two stored scans from an empty directory and invalid GitHub YAML. Regression coverage now exercises empty, malformed and mixed inputs, checking HTTP 422 and zero records. A signed webhook regression verifies the same rejection with replay protection intact. A separate test traces the authenticated GitHub scan path with an upstream fixture.
- The first post-fix suite found a happy-path directory test that included `edge_empty.yml` and `edge_malformed.yml`. Its setup now copies a valid bundled chain fixture into a temporary directory. The history, finding, chain and explanation assertions remain, with separate regression cases for rejected inputs.
- A live anonymous scan stored the public ZEROVANT commit `45bdabb0e748c784898fbeb50b0c4f2a0d6aae90` with zero findings and risk 0.0. The demo reproduced 33 findings at 99.90 and a fixed scan with zero findings at 0.00. Both demo scans were in SQLite history.
- The benchmark rerun reproduced the published summary CSV byte for byte. Across three repetitions the median was 0.1904 seconds for ZEROVANT and 0.1815 seconds for Zizmor. The combined Zizmor row had 154 matched findings, 48 unmatched findings and 106 unmatched labels. Poutine was unavailable.
- The separate PostgreSQL 17.12 regression run reported `7 passed in 1.28s`.
- Final Windows run reported `360 passed, 1 skipped in 56.60s`, including all 14 Chromium tests. Ruff reported `All checks passed!`. The workflow self-audit returned `Repository Risk Score: 0.0/100 [LOW]`.

## Accuracy boundaries

The offline rerun used Zizmor 1.32.0 and the author-labelled, partly tool-assisted 90-workflow corpus. ZEROVANT's combined row had 260 matched findings, 32 unmatched findings, and no unmatched labels. It measured 89.04% precision, 100.00% recall and 94.20% F1. The full-corpus median was 0.1832 seconds for ZEROVANT and 0.1882 seconds for Zizmor across three runs. Poutine was unavailable. Results estimate behaviour on that corpus. They do not establish an absence of real false negatives. [Benchmark summary](../benchmark/results/summary.csv) · [Benchmark methods](../benchmark/results/benchmark_report.md) · [Study validation](../study/results/report.md)

Private GitHub, OAuth, and cloud database behaviour cannot be inferred from an anonymous public scan or mocked tests. See [release evidence and gaps](PRODUCTION_READINESS.md).
