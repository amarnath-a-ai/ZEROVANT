# Phase 9 · Unified platform and dashboard

1 December 2026 · `codex/zerovant-platform` · implementation `49cdd9a` · expenditure ₹0.

## What changed

The intended public deployment uses one HTTPS origin. The landing links to sign-in, sign-up, guest scanning and the onboarding guide. The dashboard lives under `/workspace` and uses the existing opaque session and tenant membership checks. Providers appear as unavailable unless configured. The first verified provider sign-in creates a personal workspace, and switching and deletion continue to use Phase 4 controls. Local operator credentials only work in loopback staging. Standalone Flask/SQLite remains available.

The established emerald palette, Inter type, translucent navigation, solid data panels, brand mark, hero, icons and chart/graph components are still in use. Improvements include smaller-screen toolbar wrapping, a keyboard skip link, consistent theme selection on account pages, and scoped loading and empty states. Desktop 1440 px, tablet 820 px, and mobile 390 px were inspected. There were 12 before and 15 after captures. The five report figures show the [landing](phase09-ui/landing.jpg), [login](phase09-ui/login.jpg), [guest scanner](phase09-ui/guest.jpg), [workspace](phase09-ui/overview.jpg), and [repository connections](phase09-ui/connections.jpg). The figures use a controlled connection and actual scan results from benign synthetic YAML.

## Workspace data and access

- The overview surfaces stored scans, monitored changes and pending approval records. Monitoring shows retries and revocation separately from retained successful scan results. An enabled schedule still requires a worker.
- Repository search and connection filters use the authorized workspace inventory. Finding filters include repository, path, rule, severity, and comparison status. Findings render in bounded pages.
- History displays timestamps and commits. Added, removed and edited workflow paths come from inventories. A rename requires a unique exact-content match. Recurrence searches up to 32 prior scans. For legacy rows with no digest, edit status is unverified. A zero score represents a completed scan rather than a missing result.
- JSON, Markdown, SARIF, and remediation report downloads use the same server-side scope and RLS. GitHub App reads remain separate from provider sign-in. Live PR writes remain disabled.

## Actual verification

| Check | Recorded result |
| --- | --- |
| Phase 8 baseline, Windows | `456 passed, 2 failed, 1 skipped in 332.28s`. Two Chromium tests timed out reaching local sign-in during the baseline. |
| Phase 9 full Windows pytest | `462 passed, 1 skipped in 63.54s`. PostgreSQL fixtures ran separately. |
| Disposable PostgreSQL | `24 passed in 27.54s`. Covered controlled OAuth workspace creation and switching, App authorization, monitoring, remediation, revocation, and cross-tenant download denial. |
| Chromium | `18 passed in 35.77s`. Covered landing, guest, workspace, controlled provider/App navigation, graphs, and remediation. |
| Ruff and Compose | `All checks passed!` from Ruff. Compose configuration validated. |
| Podman | Non-root SQLite and PostgreSQL images started, retained data across restart, served local HTTPS, and loaded a restricted test key. An initial run used an expired disposable test certificate and was rerun with a fresh test-only certificate. |
| Workflow self-audit | `Repository Risk Score: 0.0/100 [LOW]`. This describes the scanned workflow set. |
| Contrast sample | Solid-panel body, muted and accent text in dark mode measured 16.48:1, 6.97:1 and 11.20:1. In light mode the same pairs measured 17.01:1, 6.75:1 and 7.01:1. No full accessibility certification was performed. |

## Operation and limits

```powershell
.\deploy\local-platform.ps1 start
.\deploy\local-platform.ps1 stop
```

The local launcher uses Ubuntu WSL, rootless Podman, a checkout-local Python environment, the existing protected credential directory and PostgreSQL volume, and a self-signed local certificate. See [operation](../LOCAL_PLATFORM.md) and [onboarding](../DASHBOARD.md).

Live GitHub and Google OAuth require configured Supabase projects and consent. The authorized read-only App has earlier live verification. This phase used controlled upstream responses for workspace connection flows. Public HTTPS, live webhooks, a public scheduler and live pull requests remain gated by the roadmap and approval. No accounts or paid infrastructure were created. Phase 10 remains pending.
