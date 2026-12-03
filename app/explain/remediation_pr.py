"""Controlled PR orchestration. No production GitHub write transport is registered."""

import re
from dataclasses import dataclass

from app.explain.validation import SAFE_PATH, SUPPORTED_FIXES, ValidatedFix

WRITE_SCOPE = frozenset({"metadata:read", "contents:write", "workflows:write", "pull_requests:write"})


class PlanRejected(ValueError):
    """An approval, scope check, head check or idempotency check failed."""


def branch_for(proposal):
    if not re.fullmatch(r"[a-f0-9]{64}", proposal):
        raise PlanRejected("Invalid proposal identifier.")
    return "zerovant-remediation/" + proposal[:24]


@dataclass(frozen=True)
class ApprovedPlan:
    proposal: str
    repository_id: int
    base: str
    edit_digest: str


def simulate_pull_request(plan: ApprovedPlan, fix: ValidatedFix, *, authorize, remote):
    """Exercise a PR workflow via a controlled adapter with atomic branch operations.

    The caller must supply a repository- and proposal-bound authorization check.
    The adapter must guarantee compare-and-set commits and conditional cleanup.
    Runtime credential minting and repository writes are intentionally absent.
    """
    if (not re.fullmatch(r"[a-f0-9]{40}", plan.base) or plan.repository_id <= 0
            or not SAFE_PATH.fullmatch(fix.path) or fix.rule not in SUPPORTED_FIXES or fix.digest != plan.edit_digest):
        raise PlanRejected("The validated change does not match the approved plan.")
    branch = branch_for(plan.proposal)

    def check():
        if (not authorize(plan) or remote.repository_id != plan.repository_id
                or remote.permissions() != WRITE_SCOPE):
            raise PlanRejected("The plan or the repository write scope is unavailable.")

    try:
        check()
        previous = remote.pull_request(plan.proposal)
        if previous is not None:
            return previous
        default_branch, sha = remote.default_head()
        if sha != plan.base or default_branch == branch:
            raise PlanRejected("The default branch moved or conflicts with the remediation branch.")
        check()
        if not remote.create_branch(branch, sha, plan.proposal):
            raise PlanRejected("The remediation branch already exists. It was not modified.")
    except PlanRejected:
        raise
    except Exception:
        raise PlanRejected("PR preparation could not confirm its repository or branch state.") from None
    branch_head = sha
    try:
        check()
        branch_head = remote.commit_workflow(branch, sha, fix.path, fix.updated, plan.proposal)
        if not isinstance(branch_head, str) or not re.fullmatch(r"[a-f0-9]{40}", branch_head) or branch_head == sha:
            raise PlanRejected("The remediation commit could not be verified.")
        check()
        if remote.default_head() != (default_branch, sha):
            raise PlanRejected("The base branch changed during preparation.")
        return remote.open_draft(
            branch, default_branch, plan.proposal,
            f"ZEROVANT: address {fix.rule}",
            f"Static validation resolved the selected finding without adding findings. "
            f"Risk {fix.before_risk:.2f} to {fix.after_risk:.2f}. {SUPPORTED_FIXES[fix.rule]}",
        )
    except Exception:
        # A timeout after creating a PR can be ambiguous. The adapter may clean up
        # only if it can prove ownership, the expected HEAD, and absence of a PR.
        try:
            check()
            remote.cleanup_if_unpublished(branch, branch_head, plan.proposal)
        except Exception:
            pass
        raise PlanRejected("PR preparation stopped. Check the branch and PR state before retrying.") from None
