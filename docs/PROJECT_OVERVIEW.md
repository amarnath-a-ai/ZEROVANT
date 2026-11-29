# ZEROVANT project overview

## 1. Purpose

ZEROVANT is a static security auditor for GitHub Actions. It helps repository maintainers, DevSecOps teams, and students review workflow changes for risky triggers, permissions, credential handling, and dependency references. It reads workflow YAML from GitHub, a permitted local source, or a paste. It reports evidence with source locations, groups related findings into plausible attack paths, prioritizes them with a deterministic risk score, and gives proposed fixes for human review. The CLI suits repeatable checks, while the local dashboard makes it easier to inspect findings and compare stored scans.

## 2. Architecture and data flow

```mermaid
flowchart LR
    I["GitHub API / local path / pasted YAML"] --> P["Bounded parser and workflow model"]
    P --> R["Static rule registry"]
    R --> C["Same-job chain correlation"]
    C --> S["Deterministic scoring"]
    S --> E["Templates / optional LLM"]
    E --> D["SQLite scan history"]
    D --> A["Flask API"]
    A --> W["Browser dashboard"]
    S --> CLI["CLI reports"]
```

1. **Ingest** reads the workflow as data. GitHub reads use a bounded HTTPS client. The CLI can read a local file or discover workflows in a repository directory.
2. **Parse** turns bounded YAML into workflows, jobs, steps, and action references. The parser preserves source lines, normalizes event shapes and YAML's `on` spelling, and separates an action reference's owner, path, ref, and inferred ref type.
3. **Detect and correlate** evaluates the registered rules against the parsed model. The correlator groups findings by workflow and job, checks required rule IDs and context predicates, and builds directed graphs with source findings and narrative descriptions.
4. **Score and explain** assigns deterministic finding, chain, and repository scores. A separate explanation layer converts findings into What, Why, How, and a suggested unified patch when available.
5. **Store and serve** persists scan records, findings, explanations, and chains in SQLite. Finding fingerprints support comparison across scans. Flask reads this data for retrieval and comparison. The browser renders it with local CSS, JavaScript, Chart.js, and Cytoscape. CLI reports can be emitted directly, with persistence available through `--save`.

## 3. Rule registry

The IDs, categories, tier labels, and default severities below come from `default_registry.list_rules()`. The descriptions summarize each registered detector. The runtime metadata has **25 core** and **5 extension** entries. Phase history groups the original `R001`–`R010` and the later extension batches by when they were added. Findings can override the registered default severity based on context, such as omitted versus explicit write permissions.

| ID | Category | Tier | Default severity | Detection |
| --- | --- | --- | --- | --- |
| `R001` | Supply Chain | core | High | Flags mutable remote action and reusable workflow references. |
| `R002` | Permissions | core | High | Flags omitted permission declarations or scopes that grant excessive writes. |
| `R003` | Privilege Escalation | core | Critical | Flags an untrusted PR-head checkout in a pull_request_target workflow. |
| `R004` | Code Injection | core | Critical | Flags untrusted event expressions interpolated directly into shell steps. |
| `R005` | Secrets Management | core | High | Flags recognized hard-coded credential or private-key patterns. |
| `R006` | Information Disclosure | core | Medium | Flags steps that print secret values to workflow logs. |
| `R007` | Credential Management | core | Medium | Flags environment entries that indicate static cloud credentials. |
| `R008` | Environment Protection | core | Medium | Flags deployment-like jobs without an environment declaration. |
| `R009` | Infrastructure Security | core | High | Flags self-hosted runners paired with untrusted workflow triggers. |
| `R010` | Supply Chain | core | Medium | Flags actions from publishers outside the built-in official set. |
| `persist-credentials` | credentials | extension | High | Flags persisted checkout credentials followed by a use that could expose them. |
| `secret-to-unpinned-action` | credentials | extension | High | Flags a secret given to a third-party action using a mutable ref. |
| `overprovisioned-secrets` | credentials | extension | Medium | Flags bulk secret access or dynamic secret indexing. |
| `artifact-leak` | credentials | extension | High | Flags artifact uploads that may include workspace-wide or sensitive paths. |
| `secrets-inherit` | credentials | extension | Medium | Flags reusable workflow calls that inherit secrets wholesale. |
| `github-env-injection` | Injection | core | High | Flags direct untrusted value interpolation into GitHub runner control files. |
| `workflow-run-untrusted-artifact` | Privilege Escalation | core | High | Flags an artifact download from a triggering workflow_run. |
| `comment-trigger-no-auth` | Access Control | core | High | Flags external comment triggers without a recognized author-association guard. |
| `dispatch-input-injection` | Injection | core | Low | Flags direct interpolation of workflow inputs into shell commands. |
| `bot-actor-spoofing` | Authentication Bypass | core | Medium | Flags authorization checks based on a bot username string. |
| `unpinned-reusable-workflow` | Supply Chain | core | High | Flags reusable workflow calls with mutable remote references. |
| `unpinned-docker-image` | Supply Chain | core | High | Flags container images referenced without an immutable digest. |
| `curl-pipe-shell` | Supply Chain | core | High | Flags shell steps that pipe a download directly to an interpreter. |
| `insecure-commands-enabled` | Injection | core | Critical | Flags enabled or used deprecated insecure runner commands. |
| `cache-poisoning-risk` | Supply Chain | core | High | Flags actions/cache use in a privileged or release context. |
| `oidc-write-untrusted` | Access Control | core | High | Flags OIDC token write permission on an untrusted trigger. |
| `permissions-overbroad-job` | Access Control | core | Medium | Flags write scopes requested by jobs recognized as read-only. |
| `continue-on-error-security-step` | Reliability Hygiene | core | High | Flags ignored errors on recognizable security or verification steps. |
| `missing-timeout` | Reliability Hygiene | core | Low | Flags executable jobs without a timeout-minutes setting. |
| `known-vulnerable-action` | Supply Chain | core | Critical | Flags an action reference matched by the curated vulnerability snapshot. |

## 4. Attack chains

Required findings come from `CHAIN_DEFINITIONS`. Each definition also has a same-job predicate, and matching secondary findings can join the chain. The narratives below summarize the corresponding builders and predicates. A chain expresses a plausible relationship inferred from configuration.

| Chain ID | Required findings | Narrative |
| --- | --- | --- |
| `pwn-request` | `R003` | A privileged target workflow checks out an untrusted PR head. |
| `injection-to-exfil` | `R004` | Untrusted script input reaches a job where secrets are accessible. |
| `supply-chain-takeover` | `R001`, `R010` | A third-party action with a mutable ref runs with write permissions or credentials. |
| `deploy-blast-radius` | `R008` | A deployment without an environment declaration has static or reachable credentials. |
| `runner-persistence` | `R009` | An untrusted trigger runs on a persistent self-hosted machine. |
| `artifact-poisoning` | `workflow-run-untrusted-artifact` | A privileged workflow consumes artifacts from its triggering workflow. |
| `comment-trigger-takeover` | `comment-trigger-no-auth` | A comment trigger lacks authorization and reaches privileged or injectable work. |
| `credential-persistence` | `persist-credentials` | Checkout credentials remain available to risky actions or artifact handling. |
| `cache-poisoning-escalation` | `cache-poisoning-risk` | A potentially untrusted cache enters a privileged build or deployment. |
| `oidc-abuse` | `oidc-write-untrusted` | An untrusted action or trigger context can request federated credentials. |

## 5. Deterministic scoring

1. **Finding.** Multiply the severity weight by the highest multiplier across the workflow's triggers, then cap at 10. The weights are Critical 9, High 7, Medium 4, Low 2, Info 0.5. The trigger table uses 1.3 for events such as `pull_request_target` and `issue_comment`, 1.0 for `push` and unknown triggers, and 0.8 for `workflow_dispatch` and `workflow_call`.
2. **Chain.** Take the highest member score, multiply it by 1.3 for exactly two members or 1.5 for any other non-empty membership, and add one quarter of the sum of the remaining member scores. Cap at 10. An empty chain scores 0. A finding can participate in more than one chain.
3. **Repository.** Keep one item per chain and one per standalone finding. Sort them from highest to lowest and compute `100 × (1 − product(1 − (item / 10) × 0.9 × 0.8^rank))`, with rank starting at 0. Findings inside chains are excluded from the standalone list. Lower is safer. Rank decay gives the highest-ranked items the most weight and limits the cumulative impact of many low scores. The score is a prioritization index.

**Worked example.** I ran `load_workflows`, the rule registry, `ChainCorrelator.correlate`, and `compute_scores` on the bundled synthetic `tests/fixtures/vulnerable/chain_pwn_request.yml`. The trigger was `pull_request_target`.

| Rule on this fixture | Finding severity | Weight | Calculated score |
| --- | --- | --- | --- |
| `R002` | Medium | 4 | min(10, 4 × 1.3) = 5.2 |
| `missing-timeout` | Low | 2 | min(10, 2 × 1.3) = 2.6 |
| `R003` | Critical | 9 | min(10, 9 × 1.3) = 10 |
| `R004` | Critical | 9 | min(10, 9 × 1.3) = 10 |

The correlator grouped all 4 findings into the `pwn-request` chain. Its uncapped score is 10 × 1.5 + 0.25 × 17.8 = 19.45, which produces a chain score of 10. The chain is the only repository score item. The resulting score is 100 × (1 − (1 − (10 / 10) × 0.9 × 0.8^0)) = **90 / 100**.

## 6. Explainability and advisory metadata

The template path provides deterministic What, Why, and How text for findings and narratives for chains. A fix generator offers a unified diff when it can propose a mechanical change. Review the patch in context, apply changes through your normal review process, and rescan. The demo uses a hand-hardened replacement assembled separately from those diffs.

Optional Anthropic explanations require `ANTHROPIC_API_KEY` and an explicit CLI `--explain --llm` request. Normal web and webhook scans use templates. The provider receives a bounded, redacted selection of fields as untrusted data. The implementation uses a fixed destination, a request timeout, no SDK retries, output validation and redaction, and deterministic fallback for absent or invalid responses. The provider has no role in assigning findings, chain membership, or scores.

Phase 11 also added optional OSV enrichment for CLI JSON. Online mode sends only the external action reference and its version or commit to OSV. Offline mode makes no query. The metadata is added after scoring. A successful empty result only describes the lookup, and branches, local references, and dynamic expressions can be unchecked. The repository also ships a separate curated snapshot used by the static known-vulnerable-action rule.

## 7. API and dashboard

The Flask route map supplies the paths below. API responses are JSON. The root serves one HTML shell, and browser hash routes select its screens.

| Method and path | Purpose |
| --- | --- |
| `GET /api/health` | Return API health. |
| `GET /api/rules` | List rules with optional category and tier filters. |
| `GET /api/chains` | List chain definitions and their required rule IDs. |
| `GET /api/stats` | Return totals, risk, severity, categories, and recent stored scans. |
| `POST /api/scan` | Validate and start a scan, then return its saved identifier. |
| `GET /api/scans/<scan_id>` | Retrieve a stored scan, findings, chains, and explanations. |
| `GET /api/repos` | List audited sources with pagination. |
| `GET /api/repos/<repo_id>/history` | Return stored history in chronological order. |
| `GET /api/repos/<repo_id>/compare` | Compare scans selected by the `a` and `b` query parameters. |
| `GET /api/integrations/github/status` | Check whether a server GitHub token is configured. |
| `POST /api/integrations/github/connect` | Verify the configured credential using an empty request body. |
| `GET /api/integrations/github/repos` | List repositories visible to the configured credential. |
| `GET /api/integrations/github/repos/<owner>/<repo>/branches` | List a selected GitHub repository’s branches. |
| `POST /api/integrations/github/webhook` | Validate signed events and accept eligible immutable-ref scans. |
| `GET /` | Return the dashboard HTML shell. |
| `GET /health` | Return service health. |

**Dashboard pages**

| Page | Use |
|---|---|
| Landing | Understand the workflow and launch the scanner or dashboard. |
| Command Overview | Read average stored risk, severity counts, recent trend, and recent audits. |
| Scan Repository | Submit a GitHub URL, pasted YAML, or a directory under an enabled server scan root. |
| Repositories | List scanned repositories and other sources, with a new scan link for valid GitHub URLs. |
| Findings | Filter by severity or search text, inspect evidence, and open the selected remediation. |
| Attack Graph | Switch between graph and list for a stored chain. See selected-path node and edge counts, paths containing Critical findings, and intermediate nodes ranked by degree. |
| Risk Analytics | Review recent stored risk history, aggregate severity counts, and finding totals per scan. |
| Remediation Centre | Review before/after text and copy a suggested fix for manual review. |
| Rules | Browse and search the read-only rule catalogue. |
| Scan Comparison | Compare new, fixed, and persisting findings across two scans of one source. |
| Settings | Select system/light/dark and an accent, or verify a server-configured GitHub credential. |

## 8. Windows PowerShell runbook

Use Git, PowerShell, and Python 3.11. Run commands from the checkout root. The dashboard is for a trusted local operator. Keep it bound to loopback or behind a trusted access-control boundary.

**Install, test, and scan the tool's CI workflows**

```powershell
git clone https://github.com/amarnath-a-ai/ZEROVANT.git
Set-Location ZEROVANT
python --version
python -m venv .venv
$env:PATH = "$(Get-Location)\.venv\Scripts;$env:PATH"
python -m pip install -r requirements.txt
python -m pytest -q --cov=app --cov=benchmark --cov=study --cov=cli --cov-report=term
python -m ruff check .
python cli.py scan .github/workflows --chains --explain --exit-code
```

**Run the demo and open its stored scans**

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\demo\run_demo.ps1
$env:DATABASE_PATH = Read-Host "Enter the database path printed by the demo"
python run.py
```

Open [the dashboard at 127.0.0.1:5000](http://127.0.0.1:5000/). The demo scans synthetic fixtures, replaces them with a hand-hardened workflow, rescans, and records both scans in a new temporary SQLite database. Remove the environment override with `Remove-Item Env:DATABASE_PATH` after stopping the server if you want to open the normal instance database.

**Run the benchmark**

```powershell
# Optional comparator for reproducing the published two-tool run
python -m pip install zizmor==1.32.0
zizmor --version
python -m benchmark.run_benchmark
Get-Content .\benchmark\results\summary.csv
```

Use Zizmor v1.32.0 for the published two-tool comparison. Without that optional comparator, run the benchmark command on its own for ZEROVANT results. The benchmark uses matching rules and annotated workflow files, runs Zizmor offline with configuration disabled, and writes reports under `benchmark/results/`. Poutine has no measured results in the published run. [Zizmor v1.32.0 Windows wheels](https://pypi.org/project/zizmor/1.32.0/)

**Collect and analyze a new study snapshot**

```powershell
$studyRun = Join-Path $env:TEMP ("zerovant-study-" + [guid]::NewGuid())
$studyCache = Join-Path $studyRun "cache"
$studyDb = Join-Path $studyRun "study.db"
$studyOutput = Join-Path $studyRun "results"
python -m study.collect_repos --cache $studyCache
python -m study.analyse --cache $studyCache --database $studyDb --output $studyOutput --replay
python -m study.analyse --database $studyDb --output $studyOutput --sample-only
```

Collection makes GitHub requests and can read `GITHUB_TOKEN` from the process environment. Replay reads the snapshot offline. Review the new sample against local sources before reporting validation percentages. The original study cache and database were kept outside Git. With that cache available, pass its path to `--cache` and use a fresh output directory. The published anonymous aggregates remain readable from a fresh clone.

## 9. Measured results

### Tests and coverage

This Phase 12 Windows run collected **304 tests**, all passing, with **86% Python statement coverage** across `app`, `benchmark`, `study`, and `cli.py`. Coverage counted 5,075 statements and 727 missed. Ruff reported `All checks passed!` on the same checkout. Chromium was exercised separately and is outside those Python coverage figures.

### Labelled workflow benchmark

Precision is TP/(TP+FP), recall is TP/(TP+FN), and F1 is their harmonic mean. The table reports the committed results in `benchmark/results/summary.csv`. Shared-rule recall uses labels for 24 overlapping mapped rules and is shown alongside all-rule recall.

| Cohort | Files | Tool | Precision | All-rule recall | F1 | Shared-rule recall |
| --- | --- | --- | --- | --- | --- | --- |
| Synthetic | 80 | ZEROVANT | 73.50% | 100.00% | 84.73% | 100.00% |
| Synthetic | 80 | Zizmor | 55.56% | 46.51% | 50.63% | 64.52% |
| Public workflow files | 10 | ZEROVANT | 99.43% | 100.00% | 99.71% | 100.00% |
| Public workflow files | 10 | Zizmor | 87.69% | 65.52% | 75.00% | 80.28% |
| Combined | 90 | ZEROVANT | 89.04% | 100.00% | 94.20% | 100.00% |
| Combined | 90 | Zizmor | 76.24% | 59.23% | 66.67% | 75.49% |

The corpus is small and combines synthetic fixtures with public workflow files. The ground truth is **author-labelled and partly tool-assisted**. ZEROVANT output supplied candidates for all 190 added labels, which were then checked against source. This is retrospective agreement with that corpus. Offline Zizmor checks and approximate rule mappings affect the comparison. Unmatched diagnostics can indicate coverage outside the labels. Native chain output compares capability separately from finding recall. Poutine was skipped. [Benchmark methods, timing, and comparison](../benchmark/results/benchmark_report.md)

### Public repository study

The published run scored **54 repositories** and **843 workflows**, with **6,858 findings** and 0 parser failures. It selected 120 repositories and attempted 60 listings using the anonymous API budget. 6 listings had no workflow directory, and 15 files were withheld during credential screening. The denominator includes successfully parsed workflows and repositories with at least one such workflow.

| Rule | Repositories | Repository percent | Workflows | Workflow percent |
|---|---:|---:|---:|---:|
| missing-timeout | 52 | 96.3 | 632 | 74.97 |
| R002 | 49 | 90.74 | 361 | 42.82 |
| R010 | 49 | 90.74 | 522 | 61.92 |
| persist-credentials | 44 | 81.48 | 300 | 35.59 |
| permissions-overbroad-job | 40 | 74.07 | 236 | 28.0 |

The most prevalent chain was `credential-persistence`, present in 44 repositories. The generated score distribution puts 53 repositories in the [75,100] interval. The severity totals include 41 Critical and 3,144 High findings.

The AI agent inspected 40 stratified findings against cached workflow text (seed `20261129`). **The review was not independent.** It found 31 true positives, 6 false positives, and 3 uncertain cases. Among the 37 classified cases, the true-positive share was 83.78% and false-positive share was 16.22%.

Popular repositories are overrepresented. Some sources were withheld, and partially available repositories contribute only their available workflows. The review sample describes classification among sampled findings and does not establish study-wide recall or precision. [Study method](study.md) · [Generated results and CSV index](../study/results/report.md)

## 10. Security review and limitations

- **Input and egress.** The review added bounded YAML bytes, depth, aliases, and expanded nodes. Fixed HTTPS GitHub hosts, no redirects, explicit URL validation, bounded reads, and metadata-only logging reduce SSRF and secret exposure. The scanner treats workflows as text and does not execute their contents. DNS results are not pinned, so the trust store, network, and DNS still matter.
- **Credentials and webhooks.** Credentials come from the server environment. Signed webhooks check raw-body HMAC using constant-time comparison, require an exact configured repository allowlist and an immutable commit SHA for scans, and claim exact bodies durably before processing. A failed scan can still consume a receipt. Webhook and request controls operate within configured process and database limits.
- **Browser and database.** Strict CSP uses `default-src 'self'`, local assets, and no inline scripts, styles, or event handlers in owned templates. Untrusted output is rendered as text or escaped and repository links are validated. SQLite uses bound parameters and restrictive new POSIX file modes. Windows relies on a private NTFS directory ACL.
- **Deployment and maintenance.** The HTTP server starts on loopback with debugging off. The dashboard has no application user authentication or tenant isolation. Avoid public exposure. Pins and earlier dependency-audit results help reproducibility, while transitive dependency state and advisory feeds can change. Redaction is pattern-based.
- **Static evidence.** The detector uses workflow syntax and local context. Dynamic expressions, conditions, transitive reusable workflows or composite actions, organization policies, runner state, cloud trust, branch protection, and effective runtime permissions can change real reachability. Ref type is inferred from syntax, and advisory coverage depends on the snapshot or provider.

[Security review and residual risks](security_review.md) · [Scope and limitations](limitations.md)

## 11. Phase history

Commits are short IDs from the repository history. This document is introduced by `docs: project overview`.

| Phase | Commits | Delivery |
| --- | --- | --- |
| 0 | `20ebc07`, `7969ecd` | Project skeleton, synthetic and public workflow corpus, and extension ground truth. |
| 1 | `741fda1`, `b6359a0` | GitHub/local ingestion, workflow parsing, and parser hardening. |
| 2 | `d08447f`, `8f0b898`, `cf26994`, `4f9627c`, `775a08e`, `d295414` | Rule engine and extension batches for credentials, triggers, supply chain, and hygiene. |
| 3 | `e4697d1` | Declarative, same-job chain correlation and graph data. |
| 4 | `d163341`, `b50c979` | Deterministic finding, chain, and rank-decayed repository scoring. |
| 5 | `5dd752d`, `1a5edfe` | Templates, proposed fixes, optional model explanations, and review fixes. |
| 6 | `a6e0551`, `e54e715` | SQLite storage, scan history, comparison, and engineering report. |
| 7 | `a8baba6`, `2de6649` | Flask REST API and review fixes. |
| 8 | `db57a45` | Interactive dashboard for scans, findings, remediation, and graphs. |
| 9 | `1fb5338`, `aaf4bd8` | Benchmark, evaluation, precision/recall corrections, and source-reviewed relabelling. |
| 10 | `65592e7`, `82e1faa`, `cc95aa1`, `e450218`, `7358406` | GitHub review, hardening, CSP styling, documentation, demo, and webhook allowlist. |
| 11 | `a0a16a4`, `1f23b9b`, `e30af2d` | Public workflow study, anonymous source review, advisory metadata, and CI fix. |
| 12 | `16d9fea` | Glass UI polish, stored-data views, responsive and theme verification, and this overview in the follow-up docs commit. |

## 12. Viva quick sheet

1. **Why analyze the workflow?** CI may hold repository and deployment privileges. Its triggers, code references, and token scopes are a security boundary worth reviewing alongside application code.
2. **How does the parser preserve source lines?** It reads bounded YAML with source marks and builds typed workflow, job, and step objects.
3. **Why does `on` need special handling?** YAML scalar resolution can interpret it as a Boolean. The workflow loader normalizes that syntax before building trigger data.
4. **What makes a rule deterministic?** It evaluates the same parsed fields and fixed checks for a given input. It can return an empty list or concrete findings with evidence and severity.
5. **How do you avoid counting a harmless ref as mutable?** The parser classifies it syntactically. A full hexadecimal SHA is eligible as immutable, but its provenance remains a reviewer question.
6. **Why do omitted permissions and write-all differ?** An omission leaves effective permissions dependent on repository policy. An explicit write-all request is stronger evidence and gets higher severity.
7. **How are attack chains formed?** A declarative pattern requires specific findings and a job-context predicate. Secondary findings provide context, and a directed graph shows the inferred path.
8. **Does a chain prove compromise?** It identifies a reviewable configuration path. Actual execution and permissions require external evidence.
9. **Why use rank decay?** It lets the highest score contribute fully and reduces the influence of lower-ranked scores, keeping numerous hygiene issues from dominating the index.
10. **How does scan comparison handle line shifts?** A fingerprint uses the rule, file, job, and stable step name or action/command text. It excludes step index and line number.
11. **Can the model alter findings or scores?** Detection, correlation, and scoring complete first. The optional provider explains bounded evidence and falls back to templates when needed.
12. **How do you protect the webhook?** Authenticate raw bytes, check repository and signed commit, bound work, and claim the body hash before handling a scan.
13. **Why report two recall views?** Shared rules reduce coverage differences when comparing overlapping checks. All-rule recall describes how much of the full labelled corpus each tool detected.
14. **Why is benchmark agreement limited evidence?** The corpus is small, retrospective, and partly labelled from the tool's output. It cannot replace an independent test set.
15. **What can the public study conclude?** It estimates observed prevalence in the scanned popular-repository sample. The stratified, non-independent source review characterizes classifications in its selected sample.

**Scope exclusions**

- Running workflows, proving exploitation, or emulating arbitrary GitHub expressions and shell commands.
- Resolving transitive action code, matrix behavior, or every reusable-workflow call.
- Verifying secret validity, organization defaults, cloud trust relations, or environment reviewers.
- Applying fixes or modifying audited repositories.
- Providing public service authentication, multi-tenant isolation, or support for other CI platforms.

## 13. Glossary and repository map

| Term | Meaning |
|---|---|
| Workflow / job / step | A YAML automation definition, its execution unit, and an action or command within that unit. |
| Trigger | Event that starts a workflow, such as push, pull request, or dispatch. |
| Action ref | A commit SHA, tag, branch, or dynamic reference selecting an action revision. |
| Finding / evidence | A rule match and the redacted, source-linked details that support it. |
| Fingerprint | Stable finding identity used to compare scans. |
| Chain | A graph of related findings and context for a possible path to impact. |
| PAT | Personal access token supplied by the server operator. |
| OIDC | OpenID Connect, used by workflows to request federated identity. |
| CSP | Content Security Policy, a browser policy for allowed resource and execution sources. |
| SSRF | Server-side request forgery, where a server is induced to contact an unintended destination. |
| TP / FP / FN | A matched label, an unmatched diagnostic, and a missed label under the benchmark's mapping. |
| OSV | Open Source Vulnerabilities advisory service used for opted-in CLI enrichment. |

| Location | Contents |
|---|---|
| `app/ingest/`, `app/parser/` | GitHub and local readers, bounded YAML loader, and workflow models. |
| `app/rules/` | Registry, rule contracts, redaction and fingerprint helpers, and individual detectors. |
| `app/correlation/`, `app/scoring/` | Chain definitions, graph model, deterministic scoring and weights. |
| `app/explain/`, `app/advisories.py` | Explanations, suggested patches, optional LLM integration, and OSV provider. |
| `app/storage/` | SQLite setup, transactions, saved scan history, and differential queries. |
| `app/api/`, `app/integrations/` | Flask routes, validation, rate limiting, GitHub configuration and signed webhook handling. |
| `app/web/` | HTML template, CSS and ES modules, bundled fonts, and chart/graph vendor files. |
| `app/pipeline.py`, `cli.py`, `run.py` | Persistent scan orchestration, command-line entry point, and loopback web entry point. |
| `benchmark/` | Comparators, mappings, metrics, benchmark data products, and explanation-study scripts. |
| `study/` | Public collection, offline replay and aggregation, plus anonymous checked-in results. |
| `demo/` | Synthetic demo manifest, hardened workflow, and PowerShell/POSIX runners. |
| `docs/` | Architecture, rule catalogue, chain/scoring notes, API, usage, security, and viva material. |
| `tests/` | Parser, scanner, benchmark, storage, API, frontend, and security tests plus fixtures. |
| `.github/workflows/` | CI for pytest, Ruff, and the project's own workflow scan. |
| `instance/` | Ignored local runtime database and optional study cache. |
