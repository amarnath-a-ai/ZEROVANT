"""Small observable workflow facts, without evaluating expressions or scripts."""

import re

from app.parser.model import Job, Step, Workflow

_CREDENTIAL_CONTEXT = re.compile(
    r"\$\{\{\s*(?:secrets\.[a-z_][a-z0-9_]*|github\.token)\s*\}\}",
    re.IGNORECASE,
)


def effective_permissions(workflow: Workflow, job: Job):
    """None means unknown external defaults; an empty job mapping denies all."""
    return workflow.permissions if job.permissions is None else job.permissions


def grants_oidc_write(permissions) -> bool:
    return permissions == "write-all" or (
        isinstance(permissions, dict) and permissions.get("id-token") == "write"
    )


def effective_env(workflow: Workflow, job: Job, step: Step) -> dict:
    """Most specific workflow environment binding wins."""
    return workflow.env | job.env | step.env


def credential_reference(value: object) -> bool:
    """Recognize an explicit reference without resolving or reading its value."""
    return isinstance(value, str) and bool(_CREDENTIAL_CONTEXT.search(value))


def is_checkout(step: Step) -> bool:
    ref = step.action_ref
    return bool(ref and ref.owner.lower() == "actions" and
                ref.repository.lower() == "checkout" and not ref.path)
