"""Small observable workflow facts, without evaluating expressions or scripts."""

from app.parser.model import Job, Step, Workflow


def effective_permissions(workflow: Workflow, job: Job):
    """None means unknown external defaults; an empty job mapping denies all."""
    return workflow.permissions if job.permissions is None else job.permissions


def grants_oidc_write(permissions) -> bool:
    return permissions == "write-all" or (
        isinstance(permissions, dict) and permissions.get("id-token") == "write"
    )


def is_checkout(step: Step) -> bool:
    ref = step.action_ref
    return bool(ref and ref.owner.lower() == "actions" and
                ref.repository.lower() == "checkout" and not ref.path)
