"""Command Line Interface (CLI) for CI/CD Pipeline Security Auditor."""

import argparse
import json
import re
import sys
from html import escape
from pathlib import Path

from app.analysis import analyze_workflows
from app.correlation import Chain
from app.ingest import GitHubClient
from app.ingest.github_client import GitHubClientError
from app.parser import load_workflows
from app.parser.model import Workflow
from app.reporting import SCANNER_VERSION, build_result
from app.rules import default_registry
from app.rules.base import Finding, Severity
from app.rules.registry import RuleEvaluationError
from app.scoring.scorer import exceeds_policy
from app.secret_scan import secret_scope


def risk_ceiling(value: str) -> float:
    try:
        result = float(value)
    except ValueError:
        result = -1
    if not 0 <= result <= 100:
        raise argparse.ArgumentTypeError("choose a risk ceiling from 0 to 100")
    return result


def parse_args(args=None):
    parser = argparse.ArgumentParser(
        description="CI/CD Pipeline Security Auditor - Statically scan GitHub Actions workflows."
    )
    parser.add_argument("--version", action="version", version=f"ZEROVANT {SCANNER_VERSION}")
    subparsers = parser.add_subparsers(dest="command", help="Command to execute")

    subparsers.add_parser("rules", help="List the available static checks")
    explain_parser = subparsers.add_parser("explain", help="Describe a rule")
    explain_parser.add_argument("rule_id", help="Rule identifier from zerovant rules")

    scan_parser = subparsers.add_parser("scan", help="Scan workflows")
    scan_parser.add_argument(
        "target",
        nargs="?",
        default=None,
        help="Target path to local workflow file or directory (positional)",
    )
    scan_parser.add_argument(
        "--path", type=str, default=None, help="Path to local workflow file or directory"
    )
    scan_parser.add_argument(
        "--repo", type=str, default=None, help="GitHub repository (owner/repo or https://github.com/owner/repo)"
    )
    scan_parser.add_argument(
        "--format",
        choices=["table", "json", "markdown", "sarif"],
        default="table",
        help="Output format (default: table)",
    )
    scan_parser.add_argument(
        "--advisories",
        choices=["offline", "online"],
        help="Attach advisory metadata to JSON findings. Online mode sends action references to OSV.",
    )
    scan_parser.add_argument(
        "--chains",
        action="store_true",
        default=False,
        help="Include correlated attack chain analysis in output",
    )
    scan_parser.add_argument(
        "--explain",
        action="store_true",
        default=False,
        help="Generate detailed What/Why/How explanations and remediation patches",
    )
    scan_parser.add_argument(
        "--llm",
        action="store_true",
        default=False,
        help="Use optional Anthropic Claude LLM provider for explanation enrichment",
    )
    scan_parser.add_argument(
        "--exit-code",
        action="store_true",
        default=False,
        help="Exit with code 1 if CRITICAL or HIGH findings are discovered",
    )
    scan_parser.add_argument("--max-risk", type=risk_ceiling, help="Exit 1 when risk exceeds this ceiling")
    scan_parser.add_argument("--fail-on-severity", type=str.upper, choices=[level.value for level in Severity],
                             help="Exit 1 on this severity or higher")
    scan_parser.add_argument(
        "--save",
        action="store_true",
        default=False,
        help="Save scan results to SQLite database",
    )
    scan_parser.add_argument(
        "--db",
        type=str,
        default=None,
        help="SQLite database path for saving scan results",
    )

    return parser.parse_args(args)


def format_table(findings: list[Finding], chains: list[Chain] | None = None) -> str:
    """Format findings and correlated attack chains as a human-readable ASCII table."""
    if not findings and not chains:
        return "\n[+] No security vulnerabilities detected. All checks passed!\n"

    lines = []
    if findings:
        lines.append("\n" + "=" * 110)
        lines.append(f"{'RULE':<32} {'SEV':<10} {'LOCATION':<32} {'TITLE'}")
        lines.append("-" * 110)

        from collections import Counter
        sev_counts = Counter()
        rule_counts = Counter()

        for f in findings:
            loc = f"{Path(f.file).name}:{f.line}"
            if f.job:
                loc += f" [{f.job}]"
            sev_str = f.severity.value if isinstance(f.severity, Severity) else str(f.severity)
            sev_counts[sev_str] += 1
            rule_counts[f.rule_id] += 1
            lines.append(f"{f.rule_id:<32} {sev_str:<10} {loc:<32} {f.title}")

        lines.append("=" * 110)
        lines.append(f"Total findings: {len(findings)}")

        # Severity summary breakdown
        ordered_sevs = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
        sev_parts = [f"{s}: {sev_counts[s]}" for s in ordered_sevs if sev_counts[s] > 0]
        if sev_parts:
            lines.append("Severity breakdown: " + ", ".join(sev_parts))

        lines.append("")

    if chains:
        lines.append("=" * 110)
        lines.append("DISCOVERED ATTACK CHAINS (Phase 3 Correlation Engine)")
        lines.append("=" * 110)
        lines.append(f"{'CHAIN ID':<12} {'CHAIN TYPE':<32} {'JOB':<22} {'FINDINGS'}")
        lines.append("-" * 110)
        for c in chains:
            c_type = c.chain_type.value if hasattr(c.chain_type, "value") else str(c.chain_type)
            job_name = c.job_id or (c.jobs[0] if c.jobs else "-")
            f_str = ", ".join(c.finding_ids[:4])
            if len(c.finding_ids) > 4:
                f_str += f" (+{len(c.finding_ids)-4} more)"
            lines.append(f"{c.id:<12} {c_type:<32} {job_name:<22} {f_str}")
        lines.append("=" * 110)
        lines.append(f"Total attack chains: {len(chains)}")
        lines.append("")

    return "\n".join(lines)


def markdown_text(value: str) -> str:
    """Keep source-derived text inert in a Markdown renderer."""
    single_line = " ".join(value.splitlines())
    return re.sub(r"([\\`*_{}\[\]()#+.!|~])", r"\\\1", escape(single_line))


def format_markdown(findings, chains, score, explanation) -> str:
    lines = ["# ZEROVANT workflow audit", "", f"Risk score: {score:.6f}/100 (lower is safer).", "",
             f"Findings: {len(findings)}", ""]
    for finding in findings:
        lines.append(f"- **{finding.severity.value}** {finding.rule_id}: {markdown_text(finding.title)}"
                     f" - {markdown_text(finding.file)}:{finding.line}")
        if explanation and (item := explanation.findings.get(finding.id)):
            for label, text in (("What", item.what), ("Why", item.why), ("How", item.how)):
                lines.append(f"  - {label}: {markdown_text(text)}")
    if chains:
        lines.extend(["", "## Hypothetical attack paths", ""])
        for chain in chains:
            lines.append(f"- {markdown_text(chain.chain_type.value)}: {markdown_text(chain.narrative)}")
    return "\n".join(lines)


def run_scan(args) -> int:
    """Execute static security scan according to parsed CLI arguments."""
    advisory_mode = getattr(args, "advisories", None)
    if advisory_mode and args.format != "json":
        print("[-] --advisories requires --format json.", file=sys.stderr)
        return 2
    target_path = args.path or args.target
    workflows: list[Workflow] = []

    if args.repo:
        client = GitHubClient()
        try:
            workflow_tuples = client.fetch_workflows(args.repo)
            for file_path, content in workflow_tuples:
                results = load_workflows(content, file_path=file_path)
                for res in results:
                    if not res.is_valid:
                        print("[-] Invalid GitHub workflow definition.", file=sys.stderr)
                        return 2
                    if res.is_valid and res.workflow:
                        workflows.append(res.workflow)
        except (GitHubClientError, ValueError):
            print("[-] Unable to read GitHub workflow definitions.", file=sys.stderr)
            return 2

    elif target_path:
        p = Path(target_path)
        if not p.exists():
            print(f"[-] Target path does not exist: {target_path}", file=sys.stderr)
            return 2

        results = load_workflows(p)
        for res in results:
            if not res.is_valid:
                print("[-] Invalid local workflow definition.", file=sys.stderr)
                return 2
            if res.is_valid and res.workflow:
                workflows.append(res.workflow)
    else:
        print("[-] Must provide either a local path or --repo to scan.", file=sys.stderr)
        return 2

    if not workflows:
        print("[-] No valid workflow definitions were found.", file=sys.stderr)
        return 2

    with secret_scope(workflows):
        findings, all_chains, scoring_result = analyze_workflows(workflows)

        action_advisories = None
        if advisory_mode:
            from app.advisories import OsvAdvisoryProvider, enrich_findings

            action_advisories = enrich_findings(
                findings, workflows, OsvAdvisoryProvider(online=advisory_mode == "online"),
            )

        # Generate explanations if requested (Phase 5)
        scan_explanation = None
        if getattr(args, "explain", False):
            from app.explain import RemediationExplainer
            explainer = RemediationExplainer(enable_llm=getattr(args, "llm", False))
            scan_explanation = explainer.explain_all(findings, all_chains, workflows)

        # Render results
        if args.format == "json":
            if getattr(args, "chains", False):
                shared = build_result(findings, all_chains, scoring_result)
                payload = {
                    "findings": shared["findings"], "chains": shared["chains"], "scoring": shared["scoring"],
                }
                if scan_explanation:
                    payload["explanations"] = scan_explanation.to_dict()
                if action_advisories is not None:
                    payload["action_advisories"] = action_advisories
                print(json.dumps(payload, indent=2))
            else:
                # Flat list of findings (base_score already set by compute_scores)
                # Keep this shape for backward compatibility with existing tests.
                out_list = []
                for f in findings:
                    fd = f.to_dict()
                    if scan_explanation and f.id in scan_explanation.findings:
                        fd["explanation"] = scan_explanation.findings[f.id].to_dict()
                    out_list.append(fd)
                output = out_list if action_advisories is None else {
                    "findings": out_list, "action_advisories": action_advisories,
                }
                print(json.dumps(output, indent=2))
        elif args.format == "table":
            print(format_table(findings, chains=all_chains))
            # Show repo risk score summary
            rs = scoring_result.repo_score
            risk_lvl = "CRITICAL" if rs >= 75 else "HIGH" if rs >= 50 else "MEDIUM" if rs >= 25 else "LOW"
            print(f"Repository Risk Score: {rs:.1f}/100  [{risk_lvl}]")

            if scan_explanation and findings:
                print("\n" + "=" * 110)
                print("REMEDIATION GUIDANCE & EXPLANATIONS (Phase 5)")
                print("=" * 110)
                for f in findings:
                    exp = scan_explanation.findings.get(f.id)
                    if exp:
                        print(f"\n[{f.rule_id}] {f.title} ({f.file}:{f.line}) [Source: {exp.source}]")
                        print(f"  WHAT: {exp.what}")
                        print(f"  WHY:  {exp.why}")
                        print(f"  HOW:  {exp.how}")
                        if exp.fix_diff:
                            print("  FIX PATCH:")
                            for diff_line in exp.fix_diff.strip().splitlines()[:6]:
                                print(f"    {diff_line}")
                if scan_explanation.chains:
                    print("\n" + "-" * 110)
                    print("ATTACK CHAIN REMEDIATION:")
                    print("-" * 110)
                    for cid, cexp in scan_explanation.chains.items():
                        print(f"\n[{cid}] {cexp.chain_type.upper()}")
                        print(f"  NARRATIVE: {cexp.narrative}")
                        print(f"  BREAK THE CHAIN: {cexp.break_the_chain}")
        elif args.format == "markdown":
            print(format_markdown(findings, all_chains if args.chains else [], scoring_result.repo_score, scan_explanation))
        elif args.format == "sarif":
            # SARIF baseline format
            sarif_data = {
                "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
                "version": "2.1.0",
                "runs": [
                    {
                        "tool": {
                            "driver": {
                                "name": "cicd-auditor",
                                "rules": [
                                    {"id": r.id, "name": r.name, "shortDescription": {"text": r.description}}
                                    for r in default_registry.list_rules()
                                ],
                            }
                        },
                        "results": [
                            {
                                "ruleId": f.rule_id,
                                "level": "error" if f.severity in (Severity.CRITICAL, Severity.HIGH) else "warning",
                                "message": {"text": f.title},
                                "locations": [
                                    {
                                        "physicalLocation": {
                                            "artifactLocation": {"uri": f.file},
                                            "region": {"startLine": f.line},
                                        }
                                    }
                                ],
                            }
                            for f in findings
                        ],
                    }
                ],
            }
            print(json.dumps(sarif_data, indent=2))

        if getattr(args, "save", False):
            from app.storage.repository import ScanRepository, synthetic_repo_identity

            target_str = args.repo or target_path or "inline-scan"
            source_t = "github_repo" if args.repo else "local_directory"
            s_name, s_url = synthetic_repo_identity(source_t, str(target_str))
            repo_mgr = ScanRepository(db_path=getattr(args, "db", None))
            rep_id = repo_mgr.get_or_create_repo(s_name, s_url)
            saved_scan_id = repo_mgr.save_scan(
                repo_id=rep_id,
                scan_data={
                    "repo_score": scoring_result.repo_score,
                    "source_type": source_t,
                    "severity_distribution": scoring_result.severity_distribution,
                    "findings": findings,
                    "chains": all_chains,
                    "explanations": scan_explanation.findings if scan_explanation else {},
                    "workflows": workflows,
                },
            )
            if args.format == "table":
                print(f"\n[+] Scan saved to database with ID: {saved_scan_id}")

        severity = getattr(args, "fail_on_severity", None)
        floor = Severity(severity) if severity else None
        if args.exit_code and (floor is None or floor == Severity.CRITICAL):
            floor = Severity.HIGH
        return int(exceeds_policy(findings, scoring_result.repo_score,
                                  max_risk=getattr(args, "max_risk", None), min_severity=floor))


def main(argv=None):
    args = parse_args(argv)
    if not args.command:
        print("CI/CD Pipeline Security Auditor CLI. Run with --help for options.")
        return 0

    if args.command == "rules":
        for rule in default_registry.list_rules():
            print(f"{rule.id}  {rule.default_severity.value}  {rule.name}")
        return 0

    if args.command == "explain":
        rule = next((rule for rule in default_registry.list_rules() if rule.id.lower() == args.rule_id.lower()), None)
        if rule is None:
            print("Unknown rule. Use 'zerovant rules' to list identifiers.", file=sys.stderr)
            return 2
        print(f"{rule.id} - {rule.name} [{rule.default_severity.value}]")
        print(rule.description)
        for reference in rule.references:
            print(reference)
        return 0

    if args.command == "scan":
        try:
            return run_scan(args)
        except RuleEvaluationError:
            print("[-] Security analysis failed; no complete result is available.", file=sys.stderr)
            return 2

    print(f"Unknown command: {args.command}", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
