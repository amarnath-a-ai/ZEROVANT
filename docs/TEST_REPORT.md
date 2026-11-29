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

## Accuracy boundaries

The offline rerun used Zizmor 1.32.0 and the author-labelled, partly tool-assisted 90-workflow corpus. ZEROVANT's combined row had 260 matched findings, 32 unmatched findings, and no unmatched labels. It measured 89.04% precision, 100.00% recall and 94.20% F1. The full-corpus median was 0.1832 seconds for ZEROVANT and 0.1882 seconds for Zizmor across three runs. Poutine was unavailable. Results estimate behaviour on that corpus. They do not establish an absence of real false negatives. [Benchmark summary](../benchmark/results/summary.csv) · [Benchmark methods](../benchmark/results/benchmark_report.md) · [Study validation](../study/results/report.md)

Private GitHub, OAuth, and cloud database behaviour cannot be inferred from an anonymous public scan or mocked tests. See [release evidence and gaps](PRODUCTION_READINESS.md).
