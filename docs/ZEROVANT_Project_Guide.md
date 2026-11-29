# ZEROVANT Project Guide

**Audit, understand and harden GitHub Actions workflows**

For developers, reviewers and students who want to reproduce a scan and understand its results. The companion [PDF](ZEROVANT_Project_Guide.pdf) contains the captured screen walkthrough.

## Contents

1. [Why audit workflows?](#part-1)
2. [Existing tools and approaches](#part-2)
3. [How ZEROVANT works](#part-3)
4. [A tour of the app](#part-4)
5. [Use it on Windows and in CI](#part-5)
6. [GitHub integration status](#part-6)
7. [Scores, chains and explanations](#part-7)
8. [Security and measured results](#part-8)
9. [Start here and troubleshoot](#part-9)
10. [FAQ and viva preparation](#part-10)
11. [Sources](#sources)

<a id="part-1"></a>

## 1. Why audit workflows?

Continuous integration automatically runs tasks such as tests when code changes. Continuous delivery or deployment prepares or publishes releases. Workflow jobs can install dependencies, read credentials, write to repositories and publish artifacts. A change in what triggers a job, whose code it checks out or what permissions it receives can turn a routine build into a privileged operation on untrusted input. [GitHub secure use guidance, source 6](https://docs.github.com/en/actions/reference/security/secure-use)

ZEROVANT reads GitHub Actions workflow definitions, identifies suspicious configurations and points to the corresponding source lines. It connects related findings into possible attack paths, ranks them and explains suggested changes. A developer can review a change, an auditor can trace the evidence, and a student can reproduce the score. The scanner can run on local files without contacting GitHub.

<a id="part-2"></a>

## 2. Existing tools and approaches

The tool descriptions below come from their official documentation. Only Zizmor participated in the published head-to-head benchmark in section 8.

| Tool or approach | What it does and how it runs | Strengths and practical boundaries |
| --- | --- | --- |
| Zizmor [1] | Runs static security audits for GitHub Actions and other supported automation files, locally or in CI. | Focused checks and documented fix options. Results depend on the audits and online features enabled for that invocation. |
| Poutine [2] | Scans CI/CD configurations with local, repository and organisation commands. Supports custom Rego rules and GitHub and GitLab targets. | Useful for custom policies and broader scans. Remote and organisation commands have credential requirements. |
| actionlint [3] | Checks GitHub Actions workflow syntax, expressions and references. Integrates with ShellCheck and Pyflakes. | Useful while authoring workflows. Check actual permissions and credentials separately. |
| OpenSSF Scorecard [4] | Checks repository security practices and aggregates results into a score. Runs as a CLI or GitHub Action. | Provides repository-wide posture signals. Use alongside line-level workflow review. |
| GitHub code scanning with CodeQL for Actions [5] | Runs documented workflow security queries and surfaces alerts in GitHub. | Useful for teams triaging alerts in GitHub. Setup and repository eligibility govern availability. |
| Runtime hardening [6] | Configures permissions, environment protections, pinned dependencies and job isolation in GitHub and the runner. | Directly constrains running jobs. Requires appropriate repository or environment controls. |
| Manual review [6] | A reviewer traces event origin, permissions, input handling and trust boundaries. | Can inspect runtime and organisation context. Results depend on the reviewer's access and time. |

ZEROVANT focuses on documented attack-chain correlation, deterministic ranking, explanations and suggested edits, and local scan history. The benchmark covers a labelled set of workflow checks. The official references in [Sources](#sources) describe capabilities beyond that measured scope.

<a id="part-3"></a>

## 3. How ZEROVANT works

```mermaid
flowchart LR
    I["GitHub, pasted YAML, or local files"] --> P["Bounded YAML parser"]
    P --> R["Workflow model and rule engine"]
    R --> C["Findings and chain correlation"]
    C --> S["Deterministic risk scoring"]
    S --> E["Explanations and suggested edits"]
    E --> D["SQLite history"]
    D --> A["Flask REST API"]
    A --> W["Browser dashboard"]
    E --> CLI["CLI reports"]
```

- **Read and parse.** A loader reads YAML as text. The parser enforces limits, preserves source lines and produces workflow, job and step records.
- **Detect and correlate.** The registry contains 30 rules. Matching findings are checked against 10 chain definitions, within each definition's job or workflow scope.
- **Score and explain.** The scorer calculates risk without running scanned code. Explanations describe the evidence and suggest changes. Optional enrichment only affects explanatory output.
- **Store and present.** Web scans persist the records transactionally. The dashboard retrieves them through the REST API. CLI scans can print a report or explicitly save it.

Project references include [architecture](architecture.md), [rules](rules.md), [chain definitions](attack_chains.md) and the [API](api.md).

<a id="part-4"></a>

## 4. A tour of the app

The PDF screenshots come from a fresh run of the bundled demo in Chromium. The baseline uses synthetic test fixtures and the comparison uses a hand-hardened replacement. Charts, tables and graph nodes use the actual stored scans. Section 9 shows how to reproduce them.

### Landing

Choose **Launch App** to open Overview or **Scan Repository** to open the scanner. The theme choice carries over into the app.

<!-- FIGURE:landing -->

### Command Overview

Use the risk gauge and labelled severity tiles to orient yourself. **Lower is safer** on the risk scale. The trend and recent scans link the display back to saved results.

<!-- FIGURE:overview -->

### Scan Repository

Choose **GitHub URL**, **Pasted YAML** or **Local directory**. The local-directory source requires explicit server configuration and a restricted root.

<!-- FIGURE:scanner -->

### Repositories

See audited sources and their latest stored state. **History** opens earlier scans. **Audit Now** prepares another GitHub scan from the source URL.

<!-- FIGURE:repositories -->

### Findings

Filter by severity, category, tier or text. Sort the table and expand a row to read its evidence, **What**, **Why**, **How** and any suggested patch.

<!-- FIGURE:findings -->

### Attack Graph

Pick a path, select a node to read its evidence, or choose **List** to see the same path. Finding nodes link back to the relevant finding. The statistics come from the stored graph.

<!-- FIGURE:attack-graph -->

### Risk Analytics

Inspect historical scores and severity and category breakdowns. Hover on a chart to see the value for a saved scan. Use the same target for a meaningful before-and-after comparison.

<!-- FIGURE:analytics -->

### Remediation

Choose a finding and review **Fix** and **Why**. **Copy fix** copies the suggested text and **Copy diff** copies a patch for review in your editor.

<!-- FIGURE:remediation -->

### Rules

Search the read-only rule registry by name or identifier. Read each rule's category, tier and default severity.

<!-- FIGURE:policies -->

### History and Compare

Select a source and two distinct scans. Compare new and resolved findings and chains, then open a scan directly from its history row.

<!-- FIGURE:comparison -->

### Settings

Select system, light or dark mode and choose emerald, lime or amber. **Test Connection** verifies the server-configured GitHub token when available. The browser never receives that token.

<!-- FIGURE:settings -->

<a id="part-5"></a>

## 5. Use it on Windows and in CI

### Install and run the dashboard

Use Git, CPython 3.11 or later and PowerShell. The API examples with UTF-8 file creation use PowerShell 7.

```powershell
git clone https://github.com/amarnath-a-ai/ZEROVANT.git
cd ZEROVANT
python -m venv .venv
$env:PATH = "$(Get-Location)\.venv\Scripts;$env:PATH"
python -m pip install -r requirements-dev.txt
python -m playwright install chromium
python run.py
```

Open [the dashboard on loopback](http://127.0.0.1:5000/). The development requirements include browser tests. For dashboard and CLI use alone, `requirements.txt` suffices. To authenticate GitHub calls, set `GITHUB_TOKEN` in the server environment before launch. Give it read access only to the intended repositories. The server binds to `127.0.0.1` with debug off.

### Use the command line

Pass a YAML file, directory or GitHub repository URL to `scan`. Pick the terminal table, structured JSON or the SARIF static analysis format.

```powershell
python cli.py scan .github/workflows --exit-code
python cli.py scan tests/fixtures/vulnerable/chain_pwn_request.yml --format json --chains --explain
python cli.py scan tests/fixtures/vulnerable/chain_pwn_request.yml --format sarif
python cli.py scan tests/fixtures/vulnerable/chain_pwn_request.yml --exit-code
$LASTEXITCODE
```

With `--exit-code`, a valid scan returns `0` when no High or Critical findings appear and `1` when either severity appears. Invalid input such as a nonexistent target returns `2`. A successful scan without the gate flag returns `0` even with findings. Use `--save` to keep a scan and `--db` to select the SQLite destination. Keep `--llm` off unless you explicitly want external explanation.

### Call the REST API

Keep `python run.py` open in another terminal. Submit the fixture as JSON, then fetch the result and compare two scans of the same source.

```powershell
$base = 'http://127.0.0.1:5000'
curl.exe -fsS "$base/api/health"
curl.exe -fsS "$base/api/rules"
curl.exe -fsS "$base/api/chains"
curl.exe -fsS "$base/api/stats"
curl.exe -fsS "$base/api/repos"
$body = @{yaml = Get-Content -Raw '.\tests\fixtures\vulnerable\chain_pwn_request.yml'} |
  ConvertTo-Json -Compress
$scanFile = Join-Path $env:TEMP 'zerovant-scan.json'
Set-Content -LiteralPath $scanFile -Value $body -Encoding utf8NoBOM
$scan = curl.exe -fsS -H 'Content-Type: application/json' --data-binary "@$scanFile" "$base/api/scan" |
  ConvertFrom-Json
$detail = curl.exe -fsS "$base/api/scans/$($scan.scan_id)" | ConvertFrom-Json
$repoId = $detail.repo_id
curl.exe -fsS "$base/api/repos/$repoId/history"
$again = curl.exe -fsS -H 'Content-Type: application/json' --data-binary "@$scanFile" "$base/api/scan" |
  ConvertFrom-Json
curl.exe -fsS "$base/api/repos/$repoId/compare?a=$($scan.scan_id)&b=$($again.scan_id)"
```

Choose one source field per scan from `yaml`, `repo_url` and `local_path`. Under `/api/integrations/github`, `GET /status` reports configuration, `POST /connect` verifies the server credential, `GET /repos` and `GET /repos/<owner>/<repo>/branches` list data, and `POST /webhook` receives signed events. Keep credentials in the server environment. [API reference](api.md)

### Run as a GitHub Actions job

Save this as `.github/workflows/zerovant-audit.yml` in the target repository. It installs the public scanner at a pinned commit and reads that checkout's workflow definitions. It uses read access to contents and requires no separate PAT. The [repository's own workflow](../.github/workflows/zerovant-audit.yml) runs the equivalent gate on GitHub. The example passed the scan command in a separate checkout layout.

```yaml
name: ZEROVANT workflow audit
on: [push, pull_request, workflow_dispatch]
permissions:
  contents: read
jobs:
  audit:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - uses: actions/checkout@b4ffde65f46336ab88eb53be808477a3936bae11
        with:
          persist-credentials: false
      - uses: actions/checkout@b4ffde65f46336ab88eb53be808477a3936bae11
        with:
          repository: amarnath-a-ai/ZEROVANT
          ref: 357cb57905b025ec36e98f643e61a9daf965f665
          path: .zerovant
          persist-credentials: false
      - uses: actions/setup-python@a26af69be951a213d495a4c3e4e4022e16d87065
        with:
          python-version: '3.11'
      - run: python -m pip install -r .zerovant/requirements.txt
      - run: python .zerovant/cli.py scan .github/workflows --exit-code
```

That gate fails on High or Critical. For a custom minimum, replace the last step with this PowerShell gate. The example uses Critical. Set `$minimum` to `'MEDIUM'` for Medium and above.

```yaml
      - name: Gate on chosen severity
        shell: pwsh
        run: |
          $json = python .zerovant/cli.py scan .github/workflows --format json --chains | Out-String
          if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
          $levels = @('INFO','LOW','MEDIUM','HIGH','CRITICAL')
          $minimum = 'CRITICAL'
          $gate = [array]::IndexOf($levels, $minimum)
          $findings = ($json | ConvertFrom-Json).findings
          $hits = @($findings | Where-Object {
            [array]::IndexOf($levels, [string]$_.severity) -ge $gate
          })
          if ($hits.Count -gt 0) { exit 1 }
```

### Receive GitHub events

1. Configure a high-entropy shared secret in `GITHUB_WEBHOOK_SECRET` and comma-separated `owner/name` entries in `ZEROVANT_ALLOWED_REPOS`. Restart the server. Matching ignores case. The default with an unset or empty list is deny.
2. In the repository, open **Settings → Webhooks → Add webhook**. Use an HTTPS payload URL ending in `/api/integrations/github/webhook`. Select `application/json`, enter the same secret, enable certificate verification and choose push and/or pull request events. The `ping` delivery checks setup. [GitHub webhook setup, source 7](https://docs.github.com/en/webhooks/using-webhooks/creating-webhooks)
3. GitHub must reach the webhook over HTTPS. Keep ZEROVANT on loopback. Have a trusted proxy forward only `POST /api/integrations/github/webhook`, with the original body bytes, both GitHub headers and an upstream Host of `127.0.0.1`. The app validates `X-Hub-Signature-256`, rejects disallowed repositories, checks the commit SHA and deduplicates identical bodies. [GitHub signature validation, source 8](https://docs.github.com/en/webhooks/using-webhooks/validating-webhook-deliveries)
4. For a short local test, point an installed tunnel at that **webhook-only proxy**. If the proxy listens on port 8787, for example, use `cloudflared tunnel --url http://127.0.0.1:8787`. Use the printed HTTPS URL with the webhook path in GitHub. Trigger a test push, inspect **Recent Deliveries** and look for a new scan. Redeliver to check duplicate handling, then stop the tunnel. Use a test repository whose deliveries can pass through the provider. This guide tested loopback. The public tunnel procedure was documented only. [GitHub webhook testing, source 9](https://docs.github.com/en/webhooks/testing-and-troubleshooting-webhooks/testing-webhooks) · [Cloudflare Quick Tunnels, source 10](https://developers.cloudflare.com/tunnel/get-started/quick-tunnels/)

In a separate terminal with the same test secret in its environment, send a signed ping to the local server. The command signs and sends the same UTF-8 bytes.

```powershell
$base = 'http://127.0.0.1:5000'
$signedFile = Join-Path $env:TEMP 'zerovant-webhook.json'
$raw = [Text.Encoding]::UTF8.GetBytes('{}')
[IO.File]::WriteAllBytes($signedFile, $raw)
$key = [Text.Encoding]::UTF8.GetBytes($env:GITHUB_WEBHOOK_SECRET)
$hmac = [Security.Cryptography.HMACSHA256]::new($key)
try {
  $signature = [Convert]::ToHexString($hmac.ComputeHash($raw)).ToLowerInvariant()
}
finally { $hmac.Dispose() }
$headers = @('-H','Content-Type: application/json','-H','X-GitHub-Event: ping',
  '-H',"X-Hub-Signature-256: sha256=$signature")
curl.exe -fsS @headers --data-binary "@$signedFile" "$base/api/integrations/github/webhook"
```

The loopback tests produced `pong` for a signed ping, `completed` for a signed push against this repository, `duplicate` for a replay, HTTP `401` without a signature, and `REPOSITORY_NOT_ALLOWED` for a disallowed repository. Keep the unauthenticated dashboard private.

### Repeat the project checks and research

```powershell
python -m pytest -q --cov=app --cov=benchmark --cov=study --cov=cli --cov-report=term
python -m ruff check
python cli.py scan .github/workflows --exit-code
powershell -NoProfile -ExecutionPolicy Bypass -File .\demo\run_demo.ps1
```

For the benchmark, use a separate clone and install the recorded Zizmor version in that clone's environment. The study's original cache is private and gitignored. A new collection needs a separate output and a new source review. Read the study's credential handling and publication rules before collecting.

```powershell
python -m pip install zizmor==1.32.0
python -m benchmark.run_benchmark
python -m study.collect_repos --help
python -m study.analyse --help
```

With the original local cache, run `python -m study.analyse --replay` for offline replay. For new inputs, use `python -m study.collect_repos --cache <NEW_CACHE_DIRECTORY>` then `python -m study.analyse --replay --cache <NEW_CACHE_DIRECTORY> --database <NEW_DATABASE_FILE> --output <NEW_RESULTS_DIRECTORY>`, replacing the named placeholders with paths. The offline replay in this session reproduced the published totals. A fresh network collection was outside the guide verification. [Benchmark details](../benchmark/results/benchmark_report.md) · [Study method and replay](study.md)

<a id="part-6"></a>

## 6. GitHub integration status

| Feature | Status | Evidence or next step |
| --- | --- | --- |
| Private repository access with a token | Implemented | GitHub requests use `GITHUB_TOKEN` from the server environment. The token must be authorised for the target. The live webhook check used a public repository. |
| Webhook scans | Implemented | Signed push and supported pull request deliveries can scan an allowed repository at a commit. SQLite suppresses replays of the same body. |
| Running as an Actions job | Implemented | The repository's CI runs pytest, Ruff and a CLI self-audit. The workflow in section 5 uses the same gate. |
| SARIF upload to GitHub code scanning | Partial | The CLI emits SARIF. Automatic upload requires an eligible repository and a separate step with appropriate permissions. No upload was performed here. [GitHub upload instructions, source 11](https://docs.github.com/en/code-security/how-tos/find-and-fix-code-vulnerabilities/integrate-with-existing-tools/upload-sarif-file) |
| PR comments or dedicated status checks | Not implemented | The Actions job can succeed or fail normally. A dedicated integration would need scoped permissions and explicit write behavior. |
| Installable GitHub App | Not implemented | A future App would require registration, installation credentials and permission scoping. |
| Organisation-wide scanning | Not implemented | The anonymous public research collector is separate. An organisation feature would need repository selection, permission boundaries and retention controls. |

<a id="part-7"></a>

## 7. Scores, chains and explanations

**Finding score.** Multiply the finding severity weight by the workflow's largest applicable trigger weight and cap at 10. Critical, High, Medium, Low and Info have weights 9, 7, 4, 2 and 0.5. For example, `pull_request_target` has a multiplier of 1.3 and ordinary `push` has a multiplier of 1.0.

**Chain score.** Match findings against a chain definition in its declared job or workflow scope. Multiply the strongest member score by 1.3 for two members or by 1.5 for a larger chain. Add a quarter of the remaining member scores, then cap at 10. The graph describes an inferred path through static findings.

**Repository score.** Sort the chain and standalone finding scores from highest to lowest. Chain members are excluded from standalone contributions. At zero-based rank `i`, divide the item score by 10 and multiply by `0.9 × 0.8^i`. Multiply the complements of these weighted values, subtract the product from 1 and multiply by 100. The score helps prioritise work and has no calibration to incident probability.

**Worked example.** The CLI reported 5.2 for R002, 2.6 for `missing-timeout` and 10.0 each for R003 and R004 in the bundled `chain_pwn_request.yml`. All four belonged to a single `pwn-request` chain. Its raw score was `10 × 1.5 + 0.25 × (10 + 5.2 + 2.6) = 19.45`, capped at 10. Its standalone chain contribution produced `100 × (1 − (1 − 10/10 × 0.9)) = 90.0`. Inspect `scoring.breakdown` in the JSON from section 5 to reproduce the calculation.

**Explainability.** Templates describe What, Why and How and may provide a suggested edit. CLI LLM enrichment requires explicit opt-in and a provider key from the environment. Its inputs are bounded and redacted, the response is validated and a template is available on failure. Optional advisory lookups annotate action references. Neither enrichment changes the findings or score. [Scoring reference](scoring.md) · [Advisory enrichment](study.md#optional-advisory-enrichment)

<a id="part-8"></a>

## 8. Security and measured results

### Security and limits

- Workflow input is size-limited and parsed safely. The scanner never executes workflow commands, imports scanned actions or evaluates their expressions. GitHub requests validate destinations and bound responses.
- The PAT stays in server configuration. The webhook checks raw-body HMAC, restricts repositories and deduplicates signed payloads. The dashboard has a self-only CSP and locally served assets.
- SQLite uses parameterised queries. Web local-path scanning is off by default and restricted to an approved root when enabled. Logs omit raw source bodies and credentials.
- Static analysis cannot see live runner state, organisation defaults, secret values or all dynamic expressions and indirectly referenced scripts and reusable workflows. Review the source and context to assess a finding.
- The app has no built-in dashboard authentication. Keep the dashboard on loopback or behind trusted access control. Protect its local database, which holds audit metadata and evidence.

See the [security review](security_review.md) and [limitations](limitations.md).

### Verification in this guide session

A fresh clone installed the development requirements and Chromium, ran the test suite and Ruff, and reproduced the demo from PowerShell. The Windows test suite reported **320 passes** and **86% Python statement coverage** for the application, CLI, benchmark and study. The report counted 5,078 statements and 722 misses. Ruff passed. Chromium loaded 22 dark and light screens with no console/page errors, failed requests or CSP violations. The bundled demo moved from 33 findings and 10 distinct chain types at 99.90 to zero findings at 0.00 using the hand-hardened replacement.

### Phase 9 benchmark with the audited labels

Precision is the share of emitted diagnostics matched to a label. Recall is the share of labels found. F1 is their harmonic mean. Shared-rule recall counts only labels for mapped checks in both tools. All values below are percentages from the generated summary CSV. The benchmark rerun in a separate clone reproduced that CSV byte for byte.

| Corpus | Tool | Precision | Recall | F1 | Shared recall |
| --- | --- | ---: | ---: | ---: | ---: |
| Synthetic, 80 files | ZEROVANT | 73.50 | 100.00 | 84.73 | 100.00 |
| Synthetic, 80 files | Zizmor | 55.56 | 46.51 | 50.63 | 64.52 |
| Public examples, 10 files | ZEROVANT | 99.43 | 100.00 | 99.71 | 100.00 |
| Public examples, 10 files | Zizmor | 87.69 | 65.52 | 75.00 | 80.28 |
| Combined, 90 files | ZEROVANT | 89.04 | 100.00 | 94.20 | 100.00 |
| Combined, 90 files | Zizmor | 76.24 | 59.23 | 66.67 | 75.49 |

The corpus is small. Ground truth is author-labelled and partly tool-assisted. All 190 added labels began as scanner findings and were then checked against the YAML. Four stale labels were retired. Zizmor ran offline and mappings are approximate. Some unmatched diagnostics may be valid findings outside the labelled space. Poutine was not run. Native chain reporting is a separate capability. [Benchmark report](../benchmark/results/benchmark_report.md) · [Generated summary](../benchmark/results/summary.csv)

### Public workflow study

The study scored **54 repositories and 843 workflows**, with **6,858 findings** and zero parse failures. Credential screening withheld 15 workflow files. Missing job timeouts were the most frequent rule by repository, appearing in 52 repositories (96.30%). Sampling favoured popular public repositories. Rate limits and screening affected which files entered the analysis.

The non-independent review inspected 40 findings. It classified 31 as supported, 6 as false positives and 3 as uncertain. The false-positive share was **16.22% of the 37 classified examples** in this stratified sample. The study did not estimate population recall. [Generated study report](../study/results/report.md) · [Anonymous source review](../study/results/validation_sample.csv)

<a id="part-9"></a>

## 9. Start here and troubleshoot

1. Clone and install using section 5. Run the test suite and the CI self-audit once.
2. Open the dashboard, choose **Scan Repository → Pasted YAML**, paste a workflow you can share and start the scan. Inspect a finding and its suggested change.
3. To practise with stored data, run the demo, set the returned database path and start a separate dashboard on a spare port.
4. Inspect the baseline in Findings, Attack Graph and Remediation. In Comparison select the demo source, the baseline as A and the fixed scan as B. Inspect the score change and resolved findings.

```powershell
$demo = powershell -NoProfile -ExecutionPolicy Bypass -File .\demo\run_demo.ps1
$demo
$line = $demo | Where-Object { $_ -like 'Demo database: *' } | Select-Object -Last 1
$env:DATABASE_PATH = $line.Substring('Demo database: '.Length)
$env:PORT = '5006'
python run.py
```

Open [the demo on port 5006](http://127.0.0.1:5006/). Press Ctrl+C to stop that server.

| Symptom | What to check |
| --- | --- |
| Blank page at `file://` | Use `python run.py` and the printed HTTP address. |
| Port in use | Set `$env:PORT = '5006'` before starting and use that port, or stop the previous server you own. |
| Outdated styling after updating | Restart the server from the intended checkout and reload through its HTTP URL. |
| Private repository or connection denied | Set `GITHUB_TOKEN` in the server environment. Restart and test it on the Settings page. Verify the token's scope and the repository access. |
| No network | Use pasted YAML or local inputs. GitHub fetches and online advisories need connectivity. |
| Local path rejected in the app | Use the CLI or follow the [restricted web scope configuration](usage.md). |
| Clipboard unavailable | Use the local HTTP origin. Browser policy may require you to copy the displayed text manually. |
| Webhook returns 401 or 403 | For 401, check raw body preservation and matching secrets. For 403, check the repository allowlist and restart the server. |

<a id="part-10"></a>

## 10. FAQ and viva preparation

1. **What does a rule inspect?** A workflow, job or step record from YAML, including line, event, permission, action and command fields.
2. **Why retain source lines?** They give a reviewer a location to verify, explain and repair.
3. **Why exclude lines and step indices from fingerprints?** Comments and moved steps should leave identical findings comparable where the stable rule, file, job and step identifier survive.
4. **How are action references classified?** The engine distinguishes likely commits, tags and branches. Ambiguous names still require judgement.
5. **How do omitted permissions differ from write-all?** Defaults depend on GitHub settings. An explicit broad grant gives stronger static evidence and can have higher severity.
6. **Why skip evaluating expressions and executing workflows?** Workflow code is untrusted. Static inspection keeps execution, credentials and side effects outside the scanner.
7. **What does a chain prove?** It demonstrates that related static conditions match a defined pattern. Access, controls and reachability require separate review.
8. **Why use rank decay?** Later items get progressively smaller weights. That limits the influence of many low-priority findings on the overall score.
9. **What does a score of zero establish?** The input produced no positive risk contribution under the current rules.
10. **Can an LLM change severity or scoring?** The deterministic engine completes detection and scoring before enrichment adds explanation.
11. **Do advisories affect scores?** Advisory metadata is optional and added after scoring. Its coverage depends on the reference and provider index.
12. **Why show shared-rule recall?** It offers a closer comparison when each tool covers a different set of checks. Some mapped checks are approximate overlaps.
13. **How independent is the benchmark?** Its labels are author-written and partly prompted by scanner output. This can favour patterns the scanner already detects.
14. **Can the study estimate recall?** It assessed selected emitted findings and lacked a complete reference list of all issues.
15. **Which public endpoint can a webhook deployment expose?** Use a strict proxy to expose only the signed webhook path. Keep the dashboard and all other routes inside a private boundary.

### What the tool does not do

It does not run workflows, monitor runner activity, prove exploitability, validate a suspected secret, infer invisible organisation policy, patch a repository, provide dashboard authentication, install as a GitHub App or post native PR comments and code scanning alerts.

<a id="sources"></a>

## Sources

Official references for the comparison and integration instructions.

1. [Zizmor documentation and usage](https://docs.zizmor.sh/usage/)
2. [Poutine official project documentation](https://github.com/boostsecurityio/poutine)
3. [actionlint official project documentation](https://github.com/rhysd/actionlint)
4. [OpenSSF Scorecard official project documentation](https://github.com/ossf/scorecard)
5. [CodeQL GitHub Actions query reference](https://codeql.github.com/codeql-query-help/actions/) · [GitHub code scanning setup](https://docs.github.com/en/code-security/how-tos/find-and-fix-code-vulnerabilities/configure-code-scanning/configuring-advanced-setup-for-code-scanning)
6. [GitHub Actions secure use guidance](https://docs.github.com/en/actions/reference/security/secure-use)
7. [GitHub webhook creation instructions](https://docs.github.com/en/webhooks/using-webhooks/creating-webhooks)
8. [GitHub webhook signature validation guidance](https://docs.github.com/en/webhooks/using-webhooks/validating-webhook-deliveries)
9. [GitHub webhook testing instructions](https://docs.github.com/en/webhooks/testing-and-troubleshooting-webhooks/testing-webhooks)
10. [Cloudflare Quick Tunnels documentation](https://developers.cloudflare.com/tunnel/get-started/quick-tunnels/)
11. [GitHub SARIF upload instructions](https://docs.github.com/en/code-security/how-tos/find-and-fix-code-vulnerabilities/integrate-with-existing-tools/upload-sarif-file)

Project references include the [README](../README.md), [architecture](architecture.md), [security review](security_review.md), [demo walkthrough](../demo/README.md), [benchmark report](../benchmark/results/benchmark_report.md), [study report](../study/results/report.md) and [changelog](../CHANGELOG.md).
