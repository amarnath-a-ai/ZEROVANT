# Security Rules Specification (32 Rules)

The CI/CD Pipeline Security Auditor implements 32 deterministic static security analysis rules covering GitHub Actions CI/CD supply chain risks, secret exfiltration, permission escalation, and operational hygiene.

## Examples and severity rationale

The examples describe what to look for in a workflow review. The safe example addresses the named rule and may still require separate checks. Severity defaults appear in the catalog below.

| Rule | Severity rationale | Flagged example | Safer example | False-positive boundary |
|---|---|---|---|---|
| R001 | Mutable action ref can change after review | Checkout uses a major-version tag | Pin the reviewed full SHA | Tag stability is outside the scan. |
| R002 | Broad token permissions amplify the impact of execution | A job has write-all | Declare only contents read for a test job | Omission inherits repository defaults and receives lower severity. |
| R003 | PR-head code runs in a privileged trigger context | Privileged event checks out the proposed revision | Use pull_request for untrusted tests | The parser cannot prove later execution reachability. |
| R004 | Inline substitution changes shell source | A run command interpolates an issue title expression | Bind the title through env and quote shell expansion | Shell and expression analysis is heuristic. |
| R005 | Plaintext credentials may become readable in source | An API key field contains a static token | Use a named secret reference | Dummy credentials and lookalike identifiers can match. |
| R006 | Printing secrets exposes data to runner logs | A logging command references a secret expression | Log a status message independently of the secret | Masking and called scripts are outside the scan. |
| R007 | Long-lived cloud credentials do not expire with the job | AWS authentication receives static access keys | Use a scoped OIDC role on trusted events | Some organization auth wrappers are invisible. |
| R008 | Release or deploy actions may lack an approval boundary | A deploy job omits environment | Name a protected environment and configure reviewers | Job naming is heuristic and YAML cannot prove approvals. |
| R009 | Untrusted jobs can affect persistent runner state | Fork jobs use self-hosted runners | Use GitHub-hosted or isolated ephemeral runners | Runner persistence and network placement are not visible. |
| R010 | Third-party code adds a supply-chain trust decision | A step invokes a publisher outside the built-in allowlist | Use a reviewed official action where suitable | A trusted internal vendor can still be flagged. |
| persist-credentials | Checkout can leave credentials for later steps | Checkout omits the opt-out before an artifact upload | Set persist-credentials to false | Exposure depends on checkout version and upload contents. |
| secret-to-unpinned-action | A moving third-party reference receives secrets | A version-tagged vendor action receives a named secret | Pin the reviewed SHA and minimize secret scope | Mappings may be conditional at runtime. |
| overprovisioned-secrets | Bulk or dynamic lookup increases credential exposure | An expression serializes the secrets context | Pass only explicitly named fields | An expression's actual scope can be narrower. |
| artifact-leak | Broad upload paths can contain sensitive files | An artifact upload targets the workspace root | Upload only the dedicated build output directory | The scanner cannot see runtime file contents. |
| secrets-inherit | A reusable workflow receives all caller secrets | A caller job uses secrets inherit | Provide a mapping with the required named secrets | The callee may legitimately use many secrets. |
| github-env-injection | Inline untrusted text can modify runner metadata | An event value is written directly to a runner output file | Validate the value and use a safe file-writing format | Precise quoting and record encoding are not modelled. |
| workflow-run-untrusted-artifact | A privileged run may trust upstream artifacts | A workflow_run job downloads an upstream artifact | Verify provenance or move processing to an unprivileged job | External signature checks may be opaque to the rule. |
| comment-trigger-no-auth | An unauthorised comment can invoke privileged automation | Comment-triggered work lacks an author check | Apply a trusted collaborator or ownership gate before privileged work | The presence of a check does not prove the whole Boolean condition. |
| dispatch-input-injection | Dispatcher input can alter shell syntax | A run command interpolates a dispatch parameter | Bind it to an environment variable and validate it | Dispatcher authorization and input typing vary. |
| bot-actor-spoofing | Username matching alone is a weak authorization signal | A job condition relies solely on a bot login string | Use trusted sender metadata and a stable identity | A username comparison can be used for routing rather than authorization. |
| unpinned-reusable-workflow | A mutable caller reference gives the callee change control | A reusable workflow points at a release tag | Pin the reviewed full commit SHA | Local reusable workflows are resolved with the caller revision. |
| unpinned-docker-image | A mutable image tag may change between runs | A service image references latest | Pin the reviewed image digest | Digest integrity does not verify image provenance. |
| curl-pipe-shell | Immediate execution prevents independent verification | A downloaded script is piped to a shell | Use a pinned artifact with independent integrity verification | The line-based heuristic does not parse all shell syntax. |
| insecure-commands-enabled | Deprecated workflow commands interpret stdout as runner control | A workflow enables unsecure commands | Use current environment files where necessary | Literal migration documentation in a shell snippet may match. |
| cache-poisoning-risk | Privileged builds can consume less-trusted artifacts | A release job restores a dependency cache | Avoid shared caches in privileged builds | The scanner cannot evaluate all cache keys and restoration scopes. |
| oidc-write-untrusted | Cloud identity issuance needs tightly scoped trust | An untrusted event can reach a job granting OIDC write | Restrict issuance to a trusted event and configure cloud claims | Job conditions and cloud policies may block issuance. |
| permissions-overbroad-job | Unneeded write scopes enlarge blast radius | A lint-only job explicitly grants contents write | Use contents read | Opaque actions or scripts may perform legitimate writes. |
| continue-on-error-security-step | A failed check may be silently bypassed | A scan step allows errors to continue | Make required security checks blocking | Name-based recognition may misclassify informational checks. |
| missing-timeout | Unbounded job runtime consumes runner capacity | An execution job omits a job-level timeout | Set a timeout based on observed duration | Repository-level runner policies may impose their own caps. |
| known-vulnerable-action | The curated advisory database associates the reference with a vulnerability | An action version matches a recorded affected range | Use a verified patched release pinned to its commit | Advisory coverage and SHA-to-version knowledge are incomplete. |

---

## 1. Core Rules (R001 - R010)

| Rule ID | Rule Identifier | Category | Default Severity | Description | Remediated By |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **R001** | `unpinned_action` | Supply Chain | HIGH | Action ref is pinned to a mutable tag (`@v4`) or branch (`@main`) instead of an immutable 40-character commit SHA. | Pin to full SHA with comment tag e.g. `uses: actions/checkout@b4ffde... # v4.1.1` |
| **R002** | `excessive_permissions` | Access Control | HIGH / MEDIUM | Explicit broad writes score HIGH. Omitting both job and workflow permission declarations scores MEDIUM because the repository default is unknown. | Set explicit least privilege for the workflow and each job. |
| **R003** | `pr_target_checkout` | Supply Chain | CRITICAL | Workflow triggered by `pull_request_target` checks out PR head commit (`ref: ${{ github.event.pull_request.head.sha }}`). | Checkout base repository or use isolated `pull_request` workflow without secrets. |
| **R004** | `script_injection` | Code Injection | CRITICAL | Shell `run:` script contains inline interpolation of untrusted user context (e.g. `${{ github.event.issue.title }}`). | Pass untrusted context into an environment variable (`env:`) and reference via `$VAR`. |
| **R005** | `plaintext_secret` | Secret Exposure | HIGH | Hardcoded API keys, private keys, or static bearer tokens committed directly into workflow files. | Store in GitHub Encrypted Secrets and reference via `${{ secrets.MY_SECRET }}`. |
| **R006** | `secret_in_log` | Secret Exposure | MEDIUM | Step prints or echoes secrets directly into logs (`echo $TOKEN` or `${{ secrets.TOKEN }}`). | Avoid echoing secrets; rely on GitHub Actions secret masking. |
| **R007** | `long_lived_credentials` | Credentials | MEDIUM | Long-lived cloud credentials (static AWS keys, GCP service account JSON) passed to action steps. | Migrate to OpenID Connect (OIDC) identity federation. |
| **R008** | `deploy_environment` | Access Control | MEDIUM | Production deployment job executed without specifying a protected GitHub environment (`environment: production`). | Bind job to protected GitHub environment with required reviewers. |
| **R009** | `self_hosted_runner` | Infrastructure | HIGH | Workflows processing untrusted events (e.g. `pull_request`) execute on persistent `self-hosted` runners. | Run untrusted jobs on GitHub-hosted runners or ephemeral VMs. |
| **R010** | `third_party_action` | Supply Chain | MEDIUM | Use of third-party actions from unvetted repositories outside official organizations (`actions/*`, `github/*`). | Audit action repository, pin SHA, and review source code. |

---

## 2. Batch A: Credential and Secret Handling (Rules 11 - 15)

| Rule ID | Category | Severity | Description | Remediated By |
| :--- | :--- | :--- | :--- | :--- |
| **persist-credentials** | Credentials | HIGH | `actions/checkout` used without `persist-credentials: false` in jobs uploading artifacts or invoking third-party actions. | Add `with: persist-credentials: false` to all `actions/checkout` steps. |
| **secret-to-unpinned-action** | Credentials | HIGH | Secrets passed via `with:` or `env:` to third-party actions pinned to mutable tags or branches. | Pin the third-party action to an immutable full commit SHA. |
| **overprovisioned-secrets** | Credentials | MEDIUM | Dynamic dumping or indexing of secret contexts (e.g. `toJSON(secrets)` or `secrets[input]`). | Reference explicit, named secrets only (e.g. `${{ secrets.DEPLOY_KEY }}`). |
| **artifact-leak** | Secret Exposure | HIGH | `actions/upload-artifact` configured with path targeting workspace root (`.`, `./`), `.git`, or `.env`. | Restrict uploaded artifact paths to dedicated build directories (e.g. `dist/`, `build/`). |
| **secrets-inherit** | Credentials | MEDIUM | Caller job invokes reusable workflow with `secrets: inherit`, passing all repo secrets unconditionally. | Pass only explicitly required secrets via caller job `secrets:` mapping. |

---

## 3. Batch B: Untrusted Input and Trigger Abuse (Rules 16 - 20)

| Rule ID | Category | Severity | Description | Remediated By |
| :--- | :--- | :--- | :--- | :--- |
| **github-env-injection** | Injection | HIGH | Untrusted event context written directly into `$GITHUB_ENV`, `$GITHUB_PATH`, or `$GITHUB_OUTPUT`. | Sanitize input and pass through intermediate environment variables. |
| **workflow-run-untrusted-artifact** | Privilege Escalation | HIGH | Privileged `workflow_run` workflow downloads artifacts from upstream completed run without validation. | Validate artifact checksums or run untrusted steps in unprivileged workflows. |
| **comment-trigger-no-auth** | Access Control | HIGH | Workflow triggered by `issue_comment` or `pull_request_review_comment` without verifying `author_association`. | Add job gate: `if: github.event.comment.author_association == 'OWNER' \|\| ...`. |
| **dispatch-input-injection** | Injection | LOW | `inputs.*` interpolated directly into shell `run:` commands instead of mapped to environment variables. | Map input parameters into step `env:` block. |
| **bot-actor-spoofing** | Authentication Bypass | MEDIUM | Conditions relying on `github.actor == 'dependabot[bot]'` or username matching for authorization. | Check numeric account ID (`github.event.pull_request.user.id == 49699333`). |

---

## 4. Batch C: Supply Chain and Execution Hygiene (Rules 21 - 25)

| Rule ID | Category | Severity | Description | Remediated By |
| :--- | :--- | :--- | :--- | :--- |
| **unpinned-reusable-workflow** | Supply Chain | HIGH | Reusable workflow called via mutable git branch or tag instead of immutable commit SHA. | Pin reusable workflow reference to full 40-character commit SHA. |
| **unpinned-docker-image** | Supply Chain | HIGH | Job container or service image specified by tag or `:latest` without sha256 digest. | Pin image by immutable digest e.g. `image: node@sha256:...`. |
| **curl-pipe-shell** | Supply Chain | HIGH | Remote script downloaded via `curl` or `wget` piped directly into shell (`curl ... \| bash`). | Download script to file, verify SHA256 checksum, then execute. |
| **insecure-commands-enabled** | Injection | CRITICAL | `ACTIONS_ALLOW_UNSECURE_COMMANDS: true` enabled or deprecated `::set-env` / `::add-path` used. | Remove unsecure commands flag and migrate to `$GITHUB_ENV` files. |
| **cache-poisoning-risk** | Supply Chain | HIGH | `actions/cache` restored in privileged workflow with write permissions or release triggers. | Avoid restoring caches during privileged release packaging. |

---

## 5. Batch D: OIDC, Permissions, and Reliability Hygiene (Rules 26 - 30)

| Rule ID | Category | Severity | Description | Remediated By |
| :--- | :--- | :--- | :--- | :--- |
| **oidc-write-untrusted** | Access Control | HIGH | Workflow grants `id-token: write` on untrusted triggers (`pull_request`, `issue_comment`). | Restrict OIDC token minting to protected push/release workflows. |
| **permissions-overbroad-job** | Access Control | MEDIUM | Job requests write permissions while executing strictly read-only commands (e.g. unit tests, linting). | Restrict job permissions to `contents: read`. |
| **continue-on-error-security-step** | Reliability Hygiene | HIGH | Security scanner or signing step specifies `continue-on-error: true`, silencing failures. | Remove `continue-on-error: true` so failed security gates block the pipeline. |
| **missing-timeout** | Reliability Hygiene | LOW | Job omits `timeout-minutes`, allowing runaway jobs to lock runners for up to 6 hours. | Specify explicit `timeout-minutes: 15` on all execution jobs. |
| **known-vulnerable-action** | Supply Chain | CRITICAL | Action version matches verified published security advisory (e.g. CVE-2025-30066). | Upgrade action to patched release or pin to an audited commit SHA. |

---

## Non-Mechanical Remediation Rules (Architectural / Policy Decisions Required)

While 17 rules in the engine have fully deterministic mechanical fixes that can be automatically generated and validated, the following 13 rules require deliberate human architectural decisions or policy choices:

| Rule ID | Category | Reason Automated Mechanical Patching Is Unsafe / Infeasible |
|---|---|---|
| `artifact-leak` (R14) | Credentials | The auditor cannot determine which build artifacts are intended for distribution vs internal/confidential without developer intent. Automatically stripping upload paths could break production delivery pipelines. |
| `overprovisioned-secrets` (R13) | Credentials | Deciding which subset of secrets is truly necessary requires deep domain knowledge of the internal logic of the scripts executed during the job. |
| `secret-to-unpinned-action` (R12) | Credentials | The secret is legitimately required by the action; safely pinning the third-party action requires human review and verification of the upstream git commit history. |
| `workflow-run-untrusted-artifact` (R17) | Privilege Escalation | Eliminating the risk requires an architectural redesign of the dual-workflow communication mechanism (e.g. status check polling, signature verification, or OIDC tokens). |
| `cache-poisoning-risk` (R25) | Supply Chain | Cache key generation depends on the exact build tool, lockfiles, and branching strategy used across the organization. |
| `oidc-write-untrusted` (R26) | Access Control | Configuring cloud IAM role trust policies and deciding which branch names are permitted to assume AWS/GCP roles requires cloud administrator authorization. |
| `R003` (`pr-target-checkout`) | Privilege Escalation | Developers must choose between migrating to an unprivileged `pull_request` workflow or decomposing the workflow into separate untrusted build and trusted publisher jobs. |
| `R005` (`plaintext-secret`) | Secrets Management | The secret value must be uploaded to GitHub Repository Secrets storage (`gh secret set` or web UI) and deleted from the repository git history. |
| `R006` (`secret-in-log`) | Information Disclosure | Deciding whether the logging was unintended debug code or necessary audit output requires developer intent. |
| `R007` (`long-lived-credentials`) | Credential Management | Transitioning to cloud OIDC federation requires establishing OpenID Connect identity providers in AWS IAM, GCP Workload Identity, or Azure AD. |
| `R008` (`deploy-environment`) | Environment Protection | Adding an `environment:` tag requires creating the corresponding Environment entity in the GitHub repository settings with designated human reviewers. |
| `R009` (`self-hosted-runner`) | Infrastructure Security | Deciding whether to migrate to GitHub-hosted cloud runners (`ubuntu-latest`) or deploy an ephemeral runner autoscaling infrastructure (e.g. Actions Runner Controller) is an infrastructure architecture decision. |
| `R010` (`third-party-action`) | Supply Chain | Organizations must evaluate whether to vendor the third-party action internally, fork it into their enterprise organization, or audit and pin the external upstream version. |



## Integrated Phase A additions and contextual corrections

### insecure-tls — explicit TLS verification bypass

Medium, high pattern confidence; CWE-295. Checks simple POSIX curl `-k`/`--insecure`, wget `--no-check-certificate`, and recognized GIT_SSL_NO_VERIFY/NODE_TLS_REJECT_UNAUTHORIZED settings. Inherited workflow/job/step settings respect leading command assignment overrides. Actual interception is not established. Example: `curl -k https://example.invalid/file`; safe alternative: `curl --cacert trusted-ca.pem https://example.invalid/file`. Review CA provenance. Quoted examples and header arguments are not flags. Complex shell grammar and other language TLS libraries are deferred. Remediation is guidance only. See curl's official certificate-verification documentation.

### world-writable-permissions — explicit other-user write access

Medium, high pattern confidence; CWE-732. Checks simple POSIX chmod with numeric other-write bits (for example 777/666) or symbolic o/a write grants and a target path. Example: `chmod -R 777 build`; a narrower example is `chmod 750 build` when only the owner/group require access. That replacement is not automatically valid for all repositories. `chmod +x`, ordinary owner/group-only modes and quoted examples do not establish this issue. Unknown shells, runtime ownership, umask, container isolation and legitimate shared-directory needs can change impact. Guidance only; no automatic patch.

### Updated R005 and existing contextual rules

R005 now observes recognizable literals across bounded workflow text and sensitive assignments, with scoped redaction before output. Provider-shaped credentials are High; generic sensitive assignments Medium. Valid secret/environment expressions, known examples/placeholders, public keys and common SHA/hash forms are conservatively excluded. Example: `DATABASE_PASSWORD: SyntheticOnly_example_42`; safe pattern: `DATABASE_PASSWORD: ${{ secrets.DATABASE_PASSWORD }}`. No active credential is inferred. Encoded/split/generated values and arbitrary language semantics are not comprehensively covered; no entropy-only detector is claimed.

OIDC now respects explicit job overrides. Checkout uses parsed exact action identity and flags persistence only with an observable subsequent risk. Remote curl/wget-to-shell detection uses simple command tokens rather than quoted/comment text. These checks still cannot prove external IAM, branch protection or execution reachability. Review the measured false positives and deferred gaps in `reports/phase_a_security_engine.md`.
