"""Rule R004: Detection of script injection vulnerabilities via inline GitHub context interpolation."""

import re

from app.config import UNTRUSTED_CONTEXT_PATTERNS
from app.parser.model import Workflow
from app.rules.base import BaseRule, Finding, Severity
from app.rules.context import effective_env
from app.rules.dataflow import flow_interpolations

# Additional regex matching any ${{ github.event.* }} context containing user-controllable input
GENERIC_UNTRUSTED_INJECTION = re.compile(
    r"\$\{\{\s*github\.(?:event\.(?:issue|pull_request|comment|review|review_comment|discussion|commits|head_commit|client_payload)[^}$]*+|head_ref\s*)\}\}",
    re.IGNORECASE,
)

# These exact webhook properties serialize as a number or boolean. This
# exception does not extend to the surrounding object, functions, or strings.
_SCALAR_EVENT_PROPERTY = re.compile(
    r"\$\{\{\s*github\.event\.(?:issue\.(?:number|id)|"
    r"pull_request\.(?:number|id|draft|merged)|comment\.id)\s*\}\}",
    re.IGNORECASE,
)
_ENV_INTERPOLATION = re.compile(r"\$\{\{\s*env\.([a-z_][a-z0-9_]*)\s*\}\}", re.I)
_WORKFLOW_RUN_BRANCH = re.compile(r"\$\{\{\s*github\.event\.workflow_run\.head_branch\s*\}\}", re.I)
_SERIALIZED_EVENT_VALUE = re.compile(
    r"\$\{\{\s*toJSON\(\s*(github\.[a-z0-9_.\[\]*]+)\s*\)\s*\}\}", re.I
)


def _untrusted_environment_binding(value: object) -> bool:
    """Follow an observable source through a binding, without expanding templates."""
    if not isinstance(value, str):
        return False
    value = value.strip()
    wrapped = _SERIALIZED_EVENT_VALUE.fullmatch(value)
    if wrapped:
        value = "${{ " + wrapped[1] + " }}"
    return (
        bool(_WORKFLOW_RUN_BRANCH.fullmatch(value))
        or any(pattern.fullmatch(value) for pattern in UNTRUSTED_CONTEXT_PATTERNS)
        or (bool(GENERIC_UNTRUSTED_INJECTION.fullmatch(value))
            and all(char not in value for char in ("'", '"', "(", ")", "=", "|", "&"))
            and not _SCALAR_EVENT_PROPERTY.fullmatch(value))
    )


class ScriptInjectionRule(BaseRule):
    """Flags direct interpolation of untrusted GitHub event context inside shell script run steps."""

    id = "R004"
    name = "script_injection"
    description = (
        "Shell 'run:' command contains direct inline interpolation of untrusted user context "
        "(e.g. issue titles, PR bodies, commit messages), enabling arbitrary command execution."
    )
    default_severity = Severity.CRITICAL
    category = "Code Injection"
    tags = ["injection", "script-injection", "cwe-78"]
    references = [
        "https://docs.github.com/en/actions/security-guides/security-hardening-for-github-actions#understanding-the-risk-of-script-injections"
    ]

    def evaluate(self, workflow: Workflow) -> list[Finding]:
        if not workflow or not workflow.jobs:
            return []

        findings: list[Finding] = []
        flows = flow_interpolations(workflow, _untrusted_environment_binding)

        for job_id, job in workflow.jobs.items():
            if job.uses:
                continue

            for index, step in enumerate(job.steps):
                if not step.run:
                    continue

                matched_expressions: list[str] = []
                matched_expressions.extend(flows.get((job_id, index), []))

                # Check specific untrusted context patterns
                for pattern in UNTRUSTED_CONTEXT_PATTERNS:
                    matches = pattern.findall(step.run)
                    if matches:
                        matched_expressions.extend(matches)

                # Check generic untrusted context pattern
                generic_matches = [
                    expression for expression in GENERIC_UNTRUSTED_INJECTION.findall(step.run)
                    if not _SCALAR_EVENT_PROPERTY.fullmatch(expression)
                ]
                if generic_matches:
                    for gm in generic_matches:
                        if gm not in matched_expressions:
                            matched_expressions.append(gm)

                matched_expressions.extend(_WORKFLOW_RUN_BRANCH.findall(step.run))
                bindings = list(_ENV_INTERPOLATION.finditer(step.run))
                if bindings:
                    env = effective_env(workflow, job, step)
                    matched_expressions.extend(
                        binding[0] for binding in bindings
                        if _untrusted_environment_binding(env.get(binding[1]))
                    )

                if matched_expressions:
                    step_display = step.name or "Script Execution"
                    finding_line = step.run_line or step.line
                    findings.append(
                        Finding(
                            id=f"f-r004-{len(findings)+1:04d}",
                            rule_id=self.id,
                            title="Script Injection via Untrusted Context Interpolation",
                            severity=Severity.CRITICAL,
                            file=workflow.file_path,
                            job=job_id,
                            step=step_display,
                            line=finding_line,
                            evidence=(
                                f"Step '{step_display}' interpolates untrusted GitHub context "
                                f"into shell script source: {', '.join(dict.fromkeys(matched_expressions))}. "
                                "Pass untrusted input as data through a quoted shell variable. "
                                "Interpolating an env context with GitHub expression syntax still inserts it into script source."
                            ),
                            tags=list(self.tags),
                            base_score=9.5,
                        )
                    )

        return findings
