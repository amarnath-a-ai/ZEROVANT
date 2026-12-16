"""Rule R006: Detection of direct echoing, printing, or logging of sensitive secret values."""

import re

from app.parser.model import Workflow
from app.rules.base import BaseRule, Finding, Severity
from app.rules.context import credential_reference, effective_env
from app.rules.shell import supports_posix

PRINT_COMMAND = re.compile(r"\b(?:echo|printf)\s+", re.IGNORECASE)
SECRET_REFERENCE = re.compile(r"\$\{\{\s*secrets\.[a-zA-Z0-9_]+\s*\}\}", re.IGNORECASE)
ENV_DUMP = re.compile(r"^\s*(?:printenv|env)\b(?:\s*\|.*)?$", re.IGNORECASE)
_SHELL_VARIABLE = r"(?:\$([a-zA-Z_][a-zA-Z0-9_]*)|\$\{([a-zA-Z_][a-zA-Z0-9_]*)\})"
_SIMPLE_PRINT = re.compile(
    r"""[ \t]*(?:echo[ \t]+|printf[ \t]+(?:'%s(?:\\n)?'|"%s(?:\\n)?")[ \t]+)"""
    rf'(?:"{_SHELL_VARIABLE}"|{_SHELL_VARIABLE})[ \t]*'
)


def logs_environment_credential(script: str, env: dict) -> bool:
    """Recognize the first simple command before possible shell reassignment."""
    if not env:
        return False
    first = script.split("\n", 1)[0]
    match = _SIMPLE_PRINT.fullmatch(first)
    name = next((part for part in match.groups() if part), "") if match else ""
    return bool(name and credential_reference(env.get(name)))


def secret_log_reason(script: str) -> str:
    for line in script.splitlines():
        command = PRINT_COMMAND.search(line)
        if command and SECRET_REFERENCE.search(line, command.end()):
            return "Echoing secret directly via expression interpolation"
    if ENV_DUMP.search(script):
        return "Dumping full environment with printenv/env"
    return ""


class SecretInLogRule(BaseRule):
    """Flags workflow steps that print or echo sensitive secrets directly to logs."""

    id = "R006"
    name = "secret_in_log"
    description = (
        "Step prints or echoes secret values directly into workflow execution logs. "
        "While GitHub Actions masks exact secret strings, variations, substrings, or transformed "
        "secrets may bypass masking and expose credentials in build logs."
    )
    default_severity = Severity.MEDIUM
    category = "Information Disclosure"
    tags = ["secrets", "logging", "cwe-532"]
    references = [
        "https://docs.github.com/en/actions/security-guides/security-hardening-for-github-actions#preventing-accidental-leakage-of-secrets-into-logs"
    ]

    def evaluate(self, workflow: Workflow) -> list[Finding]:
        if not workflow or not workflow.jobs:
            return []

        findings: list[Finding] = []

        for job_id, job in workflow.jobs.items():
            if job.uses:
                continue

            for step in job.steps:
                if not step.run:
                    continue

                desc = secret_log_reason(step.run)
                if (
                    not desc
                    and supports_posix(workflow, job, step)
                    and logs_environment_credential(step.run, effective_env(workflow, job, step))
                ):
                    desc = "Printing a shell variable bound to a GitHub credential"
                if desc:
                    step_display = step.name or "Script"
                    finding_line = step.run_line or step.line
                    findings.append(
                        Finding(
                            id=f"f-r006-{len(findings)+1:04d}",
                            rule_id=self.id,
                            title="Potential Secret Leakage in Workflow Logs",
                            severity=Severity.MEDIUM,
                            file=workflow.file_path,
                            job=job_id,
                            step=step_display,
                            line=finding_line,
                            evidence=(
                                f"Step '{step_display}' executes command that may log secret values: {desc}. "
                                "Refrain from echoing secrets or printing entire environment tables to build logs."
                            ),
                            tags=list(self.tags),
                            base_score=6.5,
                        )
                    )

        return findings
