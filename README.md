# ZEROVANT CI/CD Pipeline Security Auditor

ZEROVANT statically audits GitHub Actions workflows from a GitHub repository, a local file or directory, or pasted YAML. It reports 32 deterministic rules, correlates 10 chain types, scores risk on a 0–100 scale, and stores scan history in SQLite or hosted PostgreSQL. The dashboard shows evidence, remediation, graphs, and scan comparisons. Workflow code is never executed by the scanner.

## Install and verify from a fresh clone

Use Git and CPython 3.11. Run the commands from a terminal. Use PowerShell on Windows.

```powershell
git clone https://github.com/amarnath-a-ai/ZEROVANT.git
cd ZEROVANT
python -m venv .venv
$env:PATH = "$(Get-Location)\.venv\Scripts;$env:PATH"
python -m pip install -r requirements.txt
python -m pytest --cov=app --cov=benchmark --cov=cli --cov-report=term
python -m ruff check
powershell -NoProfile -ExecutionPolicy Bypass -File .\demo\run_demo.ps1
```

On Linux or macOS, use the following sequence.

```sh
git clone https://github.com/amarnath-a-ai/ZEROVANT.git
cd ZEROVANT
python3.11 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements.txt
python -m pytest --cov=app --cov=benchmark --cov=cli --cov-report=term
python -m ruff check
sh demo/run_demo.sh
```

The demo builds a disposable local layout using the project's existing synthetic chain fixtures, writes scan history to a fresh temporary database, then applies a hardened configuration and rescans. Both scripts print the database path. Zizmor and Poutine are optional benchmark tools and are unnecessary for the core tests and demo.

## Install the standalone CLI

For the local research review build, install the supplied
`zerovant-1.3.0rc1-py3-none-any.whl` with `python -m pip install ./zerovant-1.3.0rc1-py3-none-any.whl`.
Use a Python 3.11 virtual environment. Verify the archive against the accompanying
`SHA256SUMS.txt` before installing. The current public browser extension and
Developer Tools downloads remain the verified
[v1.2.1 prerelease](https://github.com/amarnath-a-ai/ZEROVANT/releases/tag/v1.2.1).
See the [release scope and benchmark limits](docs/research/RELEASE_SCOPE.md).

From a checkout containing Phase C, use Python 3.11:

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install .
.\.venv\Scripts\zerovant.exe --help
.\.venv\Scripts\zerovant.exe --version
```

On Linux or macOS, use `.venv/bin/python` and `.venv/bin/zerovant`. Clean installation was verified on Windows. With the virtual environment active:

```text
zerovant scan .github/workflows/ci.yml --format markdown --explain
zerovant scan .github/workflows --format json --chains --max-risk 65
zerovant scan --repo amarnath-a-ai/ZEROVANT --format sarif --fail-on-severity high
zerovant rules
zerovant explain missing-timeout
```

Local scans work offline after installation. Public repository scans use GitHub's API and its anonymous limits. The scanner needs no hosted ZEROVANT service, account or PostgreSQL. Exit 1 means a completed scan exceeded `--max-risk` or met or exceeded `--fail-on-severity`. Exit 0 means a successful scan with no enforced threshold match. Invalid or incomplete scans return 2. `--exit-code` retains the High-or-Critical policy. JSON without `--chains` keeps the legacy findings list.

For CI, use the [read-only Action example](deploy/zerovant-action.yml.example) and [Action guide](docs/GITHUB_ACTION_INTEGRATION.md). The Action scans the caller's exact committed workflows using the job token.

## Scan and inspect

For the unified Windows platform, run `.\deploy\local-platform.ps1 start` and open [https://localhost:5086/](https://localhost:5086/). It serves the landing, guest scanner, sign-in and workspace on one loopback origin. [Prerequisites, local accounts and shutdown](docs/LOCAL_PLATFORM.md) · [Dashboard walkthrough](docs/DASHBOARD.md)

```sh
python cli.py scan .github/workflows --exit-code
python cli.py scan .github/workflows --format json
python run.py
```

Open [the local dashboard](http://127.0.0.1:5000). Select Scanner to paste a workflow or audit a GitHub repository. Choose Findings to see evidence and remediation, Attack Graph to explore correlated findings, and Comparison to compare two scans of the same target.

By default the dashboard is a local, single-operator application. Keep local mode on loopback or behind trusted access control. A read-scoped `GITHUB_TOKEN` in the server environment enables authenticated GitHub requests in local mode. The Settings page can test this credential. See the usage guide for configuration and webhook details.

The opt-in hosted mode adds account sign-in and isolated workspaces for public GitHub scans and pasted YAML. See [hosted configuration](docs/hosted_mode.md) and [release progress](PROJECT_PROGRESS.md) before exposing it.
Hosted workspaces can track public repositories on a schedule and review remediation across scans. PostgreSQL workspaces can also monitor explicitly connected GitHub App repositories. See [continuous monitoring](docs/CONTINUOUS_MONITORING.md) and [signed automation](docs/monitoring_automation.md).

### Guest reports

The hosted guest screen accepts pasted workflow YAML. In hosted configurations that permit public repository scans, you can also submit a public GitHub repository URL. ZEROVANT resolves the requested ref and scans that exact commit. The results link to the commit and affected workflow lines. The restricted production previews continue to accept pasted YAML only.

Guest scans stay out of saved history. The page shows a rounded risk score, and the downloadable JSON keeps full precision. Expand a finding to read its explanation and copy its suggested diff for manual review. The scanner never applies these edits. Only submit public or synthetic workflows with sensitive values removed.

## Browser extension

The Manifest V3 extension identifies public GitHub targets and opens the public or local guest scanner at the selected revision when repository scans are available. Follow the [Chrome and Edge installation guide](docs/BROWSER_EXTENSION.md) to install the unpacked extension or build its ZIP.

## Documentation

- [Installation and usage](docs/usage.md)
- [Architecture](docs/architecture.md)
- [Current architecture audit](docs/CURRENT_ARCHITECTURE.md), [production readiness](docs/PRODUCTION_READINESS.md), and [test evidence](docs/TEST_REPORT.md)
- [Zero-cost architecture and local Gunicorn, container, and recovery guide](docs/ZERO_COST_ARCHITECTURE.md)
- [Database architecture](docs/DATABASE_ARCHITECTURE.md), [tenant isolation](docs/TENANT_ISOLATION.md), and [SQLite-to-PostgreSQL migration](docs/DATABASE_MIGRATION.md)
- [Authentication architecture](docs/AUTHENTICATION_ARCHITECTURE.md), [Supabase setup](docs/OAUTH_SETUP.md), and [identity security](docs/IDENTITY_SECURITY.md)
- [GitHub App architecture](docs/GITHUB_APP_ARCHITECTURE.md), [registration](docs/GITHUB_APP_SETUP.md), and [security boundaries](docs/GITHUB_APP_SECURITY.md)
- [Reusable GitHub Action](docs/GITHUB_ACTION_INTEGRATION.md) and [distributed scanning trust boundaries](docs/DISTRIBUTED_SCANNING.md)
- [All 30 rules](docs/rules.md) and [all 10 chains](docs/attack_chains.md)
- [Scoring](docs/scoring.md) and [API](docs/api.md)
- [Testing](docs/testing.md) and [security review](docs/security_review.md)
- [Benchmark](benchmark/results/benchmark_report.md), [public workflow study and advisory enrichment](docs/study.md), and [limitations](docs/limitations.md)
- [Academic context](docs/academic.md), [viva preparation](docs/viva_prep.md), and [demo walkthrough](demo/README.md)

See the [changelog](CHANGELOG.md) for release history.

See the [public roadmap](docs/PUBLIC_ROADMAP.md), [security policy](SECURITY.md), and [contribution guide](CONTRIBUTING.md).

## License

The original ZEROVANT code is available under the [MIT License](LICENSE). Bundled third-party components and upstream samples retain their applicable terms and attribution. See [third-party notices](THIRD_PARTY_NOTICES.md).

