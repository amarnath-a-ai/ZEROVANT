"""Preview and approve a local remediation plan for an authorized App scan."""

import hashlib
import re
from contextlib import closing

from flask import Blueprint, current_app, g, jsonify, request

from app.api.limiter import reserve_hosted_scan_slot
from app.api.routes import check_rate_limit
from app.explain.remediation_pr import branch_for
from app.explain.validation import SUPPORTED_FIXES, ManualReview, validate_fix
from app.ingest.github_client import (
    GitHubClientError,
    GitHubInstallationClient,
    GitHubRateLimitError,
)
from app.integrations.github_app import (
    AppDenied,
    AppThrottled,
    AppUnavailable,
    authorize_repository,
    github_id,
)

remediation = Blueprint("validated_remediation", __name__, url_prefix="/api/remediation")
remediation.before_request(check_rate_limit)


class StaleProposal(ValueError):
    """The currently selected default HEAD moved."""


def _error(message, status):
    return jsonify({"error": {"code": "REMEDIATION", "message": message}}), status


@remediation.errorhandler(AppDenied)
def unavailable_repository(_):
    return _error("The scan or connected repository is unavailable.", 404)


@remediation.errorhandler(AppUnavailable)
@remediation.errorhandler(GitHubClientError)
def unavailable_upstream(_):
    return _error("GitHub workflow retrieval is temporarily unavailable.", 502)


@remediation.errorhandler(AppThrottled)
@remediation.errorhandler(GitHubRateLimitError)
def rate_limited(_):
    return _error("GitHub is rate limiting reads. Try again later.", 429)


@remediation.errorhandler(ManualReview)
def manual(error):
    return jsonify({"status": "manual_review", "message": str(error), "remote_write": False}), 422


@remediation.errorhandler(StaleProposal)
def stale(_):
    return _error("The default branch has changed. Rescan and review a new proposal.", 409)


def _inputs(keys):
    request.max_content_length = 4096
    body = request.get_json(silent=True)
    return body if isinstance(body, dict) and set(body) == keys else {}


def _verified_fix(scan_id, finding_id, *, current=False):
    extensions = current_app.extensions
    grant_store = extensions["github_app_store"]
    scan = extensions["hosted_accounts"].repository_for(g.account_id).get_scan(scan_id)
    if scan is None:
        raise AppDenied()
    match = re.fullmatch(r"github-app:([1-9][0-9]{0,18})", scan["repo_name"])
    sha = scan["commit_sha"]
    findings = [item for item in scan["findings"] if item["id"] == finding_id]
    if not match or not github_id(int(match[1])) or not re.fullmatch(r"[a-f0-9]{40}", sha or "") or len(findings) != 1:
        raise ManualReview("Select a stored finding from an exact-commit GitHub App scan.")
    finding, = findings
    if finding["rule_id"] not in SUPPORTED_FIXES:
        raise ManualReview("This finding supports recommendations that require human review.")
    allowed, delay = extensions["hosted_accounts"].admit_scan(g.account_id)
    if not allowed:
        raise AppThrottled(delay)
    repository, token = authorize_repository(extensions["github_app"], grant_store, g.account_id, int(match[1]))
    client = GitHubInstallationClient(token=token)
    with closing(client.session):
        if current and client.fetch_default_branch_commit(repository.name) != sha:
            raise StaleProposal()
        snapshot = client.fetch_workflows(repository.name, ref=sha, require_pinned=True)
        fix = validate_fix(snapshot, path=finding["file_path"], fingerprint=finding["fingerprint"],
                           rule=finding["rule_id"])
        if current and client.fetch_default_branch_commit(repository.name) != sha:
            raise StaleProposal()
    identity = hashlib.sha256(f"{scan['repo_id']}:{sha}:{finding['fingerprint']}:{fix.digest}".encode()).hexdigest()
    return scan, fix, identity


@remediation.post("/preview")
def preview():
    data = _inputs({"scan_id", "finding_id"})
    if not all(isinstance(data.get(k), str) and 0 < len(data[k]) <= 200 for k in ("scan_id", "finding_id")):
        return _error("Select a scan and finding.", 400)
    busy = reserve_hosted_scan_slot()
    if busy:
        return busy
    scan, fix, identity = _verified_fix(data["scan_id"], data["finding_id"])
    store = current_app.extensions["remediation_store"]
    evidence = fix.evidence()
    if not store.save(g.account_id, identity, scan, data["finding_id"], evidence):
        return _error("This workspace has reached its remediation record limit.", 429)
    owner = current_app.extensions["github_app_store"].can_manage(g.account_id)
    return jsonify(evidence | {"id": identity, "can_approve": owner, "remote_write": False})


@remediation.post("/<proposal>/approve")
def approve(proposal):
    if not re.fullmatch(r"[a-f0-9]{64}", proposal) or _inputs({"confirmed"}).get("confirmed") is not True:
        return _error("Explicitly approve the validated local plan.", 400)
    current_app.extensions["github_app_store"].require_owner(g.account_id)
    store = current_app.extensions["remediation_store"]
    record = store.get(g.account_id, proposal)
    if not record:
        raise AppDenied()
    if record["approved"]:
        return jsonify({"status": "approved_locally", "branch": branch_for(proposal), "remote_write": False})
    busy = reserve_hosted_scan_slot()
    if busy:
        return busy
    _, _, refreshed = _verified_fix(record["scan_id"], record["finding_id"], current=True)
    if refreshed != proposal:
        raise StaleProposal()
    if not store.approve(g.account_id, proposal):
        raise AppDenied()
    return jsonify({"status": "approved_locally", "branch": branch_for(proposal), "remote_write": False})


@remediation.get("/<proposal>/report")
def report(proposal):
    if not re.fullmatch(r"[a-f0-9]{64}", proposal):
        raise AppDenied()
    record = current_app.extensions["remediation_store"].report(g.account_id, proposal)
    if not record:
        raise AppDenied()
    response = jsonify(record | {"remote_write": False})
    response.headers["Content-Disposition"] = 'attachment; filename="zerovant-remediation.json"'
    return response
