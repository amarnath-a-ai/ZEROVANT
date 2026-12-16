"""Rule: Detection of id-token: write on untrusted triggers."""

from app.parser.model import Workflow
from app.rules.base import BaseRule, Finding, Severity
from app.rules.conditions import event_excluded
from app.rules.context import effective_permissions, grants_oidc_write

UNTRUSTED_OIDC_TRIGGERS = {
    "pull_request",
    "pull_request_target",
    "issue_comment",
    "pull_request_review_comment",
    "discussion_comment",
}

class OidcWriteUntrustedRule(BaseRule):
    """Flags granting id-token: write permissions on untrusted trigger workflows."""

    id = "oidc-write-untrusted"
    name = "oidc_write_untrusted"
    description = (
        "Workflow grants 'id-token: write' on untrusted triggers (e.g. pull_request). "
        "Token issuance and cloud-role access depend on event restrictions, job conditions "
        "and external identity trust policies that this check cannot verify."
    )
    default_severity = Severity.HIGH
    category = "Access Control"
    tags = ["oidc", "id-token", "permissions", "access-control", "privilege-escalation"]
    references = [
        "https://docs.github.com/en/actions/deployment/security-hardening-your-deployments/about-security-hardening-with-openid-connect",
        "https://securitylab.github.com/research/github-actions-preventing-pwn-requests/",
    ]

    def evaluate(self, workflow: Workflow) -> list[Finding]:
        if not workflow:
            return []

        active_untrusted = sorted(t for t in UNTRUSTED_OIDC_TRIGGERS if t in workflow.triggers)
        if not active_untrusted:
            return []

        findings: list[Finding] = []
        job_events = {
            job.id: [event for event in active_untrusted if not event_excluded(job.if_condition, event)]
            for job in workflow.jobs.values()
        }
        at_risk_jobs = [job for job in workflow.jobs.values() if job_events[job.id]]
        if not at_risk_jobs:
            return []
        inherited = [job for job in at_risk_jobs if job.permissions is None]
        workflow_grant = grants_oidc_write(workflow.permissions)
        # Retain the existing workflow-level finding when every job inherits it.
        # Mixed overrides must be job-scoped to avoid contaminating other chains.
        shared = workflow_grant and bool(inherited) and len(inherited) == len(at_risk_jobs)
        if shared:
            target_line = workflow.permission_lines.get("id-token", workflow.permissions_line or workflow.line)
            first_event = sorted({event for job in at_risk_jobs for event in job_events[job.id]})[0]
            findings.append(self.build_finding(
                workflow=workflow, job=None, line=target_line,
                message=(f"Workflow grants 'id-token: write' while triggered by untrusted event '{first_event}'. "
                         "Restrict OIDC minting to protected branch push events or verify PR head repository."),
            ))
        for job in at_risk_jobs:
            if not grants_oidc_write(effective_permissions(workflow, job)):
                continue
            if shared and job.permissions is None:
                continue
            target_line = (workflow.permission_lines.get("id-token", workflow.permissions_line or workflow.line)
                           if job.permissions is None else
                           job.permission_lines.get("id-token", job.permissions_line or job.line))
            findings.append(self.build_finding(
                workflow=workflow, job=job, line=target_line,
                message=(f"Job '{job.id}' requests 'id-token: write' on untrusted trigger '{job_events[job.id][0]}'. "
                         "Review event restrictions, job conditions and external cloud trust policies before granting access."),
            ))
        return findings
