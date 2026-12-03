# Phase 10 · Security assessment and pre-deployment readiness

1 December 2026 · `codex/zerovant-platform` · source revision `3c03ab4` · expenditure ₹0.

**Verdict: Conditionally ready for a limited public beta after the deployment gates.** No public services, new credentials, permissions or external provider settings were activated. The original visual identity and UI code remain unchanged.

## Security decisions

Five Medium and two Low issues were confirmed and fixed locally. No critical or high application issue was established in scope. The fixes stop partial YAML and GitHub listings becoming complete scan results, mask recognizable secret material in artifacts, bound input and output work, constrain hosted browser requests to their canonical origin, retain unique finding IDs, improve legacy suggestion safety, and update packaging tools. The register includes prerequisites, impact, prior controls and remaining risk. [Assessment register](../SECURITY_ASSESSMENT.md) · [STRIDE threat model](../THREAT_MODEL.md)

Authentication and isolation were checked with controlled providers and real PostgreSQL. Workspace accesses, role changes, worker leases, approval and export paths remain server-authorized. Earlier live read-only App evidence remains valid for its checked scope. Phase 10 added no external tests against unrelated repositories or services. Live OAuth, webhook and hosted scheduling remain pending. [Privacy draft](../PRIVACY_AND_DATA_RETENTION.md)

## Verification

| Check | Phase 9 baseline | Phase 10 |
| --- | --- | --- |
| Windows full pytest | 462 passed, 1 skipped | `470 passed, 1 skipped in 60.53s` |
| Disposable PostgreSQL | 24 passed | `24 passed in 27.07s` |
| Chromium subset | 18 passed | `18 passed in 35.53s` |
| Self-audit | 0.0/100 | `Repository Risk Score: 0.0/100 [LOW]` |

The Windows skip is the PostgreSQL module, which ran separately. The 18 Chromium cases are included in Windows results. Combined Windows and PostgreSQL coverage is 494 unique passing cases. Ruff, Compose and non-root Podman smoke checks passed. A second disposable PostgreSQL database restored an authorized scan and monitor from a real dump. The local launcher stopped and restarted the service, returning HTTP 200 from health and readiness. Earlier partial runs exposed incompatible legacy diff generation and regression fixture assumptions. Those were corrected before the final run.

pip-audit reported 21 advisory entries with repeated IDs affecting two old bootstrap packages. The updated environment audit reported no known vulnerabilities in 32 indexed packages, with one local package skipped. Bandit reported 13 Medium and eight Low heuristics, reviewed separately from the confirmed findings. Trivy, Semgrep and Gitleaks were unavailable. [SBOM](../../benchmark/results/phase10/windows-python-sbom.cdx.json) · [Supply-chain scope and gaps](../SECURITY_ASSESSMENT.md#supply-chain-and-credential-review)

## Benchmarks

The reference corpus measured 260 TP, 32 FP, and 0 FN over 90 files. Precision was 89.04%, recall 100% and F1 94.20%. The author-labelled structural panel included six accepted and four rejected inputs. One valid case documented a checkout-persistence policy gap under the scanner's narrower rule. The earlier external comparator results were preserved. [Dataset, per-rule metrics and scoring](../SCANNER_ACCURACY.md)

The 120-job scan measured 65.682 ms median and 69.436 ms p95. The verified local restart took 11.15 s. The benchmark process peaked at 94.70 MiB working set. A two- or four-request concurrent guest batch admitted one of 12 attempts, with eleven expected 429s. CPU, browser and database measurements are local observations. [Workloads, tails and raw results](../PERFORMANCE_BENCHMARKS.md)

## Next decision

Phase 11 requires separately approved infrastructure and zero-charge enforcement, trusted HTTPS, managed PostgreSQL role and restore verification, live OAuth, trusted ingress admission, retention and alerting, workflow execution verification for the reusable Action, and an explicit decision on signed webhook delivery. See the [prioritized checklist](../DEPLOYMENT_READINESS.md). The original external roadmap file was unavailable in the checkout and known project locations. The Phase 10 prompt and recorded roadmap checkpoint supplied the scope.
