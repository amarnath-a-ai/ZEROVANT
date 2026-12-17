"""Authenticated workspace monitor routes."""

import re

from flask import Blueprint, current_app, g, jsonify, request

from app.api.routes import check_rate_limit
from app.ingest.github_client import GitHubSSRFError, parse_and_validate_github_url
from app.storage.monitors import MonitorStore

monitor_bp = Blueprint("monitor_api", __name__, url_prefix="/api/monitors")
monitor_bp.before_request(check_rate_limit)


def _store() -> MonitorStore:
    return current_app.extensions["hosted_monitors"]


def _error(status: int, code: str, message: str):
    return jsonify({"error": {"code": code, "message": message}}), status


@monitor_bp.route("", methods=["GET", "POST"])
def monitors():
    if request.method == "GET":
        return jsonify({"monitors": _store().list(g.account_id)})

    data = request.get_json(silent=True)
    if not isinstance(data, dict) or set(data) - {"repo_url", "interval_hours", "github_repo_id"}:
        return _error(400, "BAD_REQUEST", "Specify a GitHub repository URL and check interval in hours.")
    url, hours = data.get("repo_url"), data.get("interval_hours", 6)
    if type(hours) is not int or not 1 <= hours <= 168:
        return _error(400, "BAD_REQUEST", "Enter a whole interval from 1 to 168 hours.")
    if "github_repo_id" in data:
        raw = data["github_repo_id"]
        if ("repo_url" in data or not isinstance(raw, str) or not re.fullmatch(r"[1-9][0-9]{0,18}", raw)
                or int(raw) >= 2**63):
            return _error(400, "BAD_REQUEST", "Select an authorized GitHub App repository.")
        grants = current_app.extensions.get("github_app_store")
        if grants is None or grants.grant(g.account_id, int(raw)) is None:
            return _error(404, "NOT_FOUND", "Repository is unavailable for this workspace.")
        try:
            return jsonify(_store().add(g.account_id, f"github-app:{raw}", hours, github_repo_id=int(raw))), 201
        except ValueError as exc:
            return _error(409, "MONITOR_LIMIT", str(exc))
    if not isinstance(url, str) or len(url) > 1024:
        return _error(400, "BAD_REQUEST", "Enter a GitHub repository URL.")
    try:
        owner, name, ref = parse_and_validate_github_url(url)
    except GitHubSSRFError:
        return _error(400, "INVALID_URL", "Enter a valid GitHub repository URL.")

    if ref is not None:
        return _error(400, "INVALID_URL", "Use the repository URL. Monitoring follows the default branch.")
    try:
        return jsonify(_store().add(g.account_id, f"{owner}/{name}".lower(), hours)), 201
    except ValueError as exc:
        return _error(409, "MONITOR_LIMIT", str(exc))


@monitor_bp.route("/<monitor_id>", methods=["PATCH", "DELETE"])
def update_monitor(monitor_id: str):
    if not re.fullmatch(r"[0-9a-f]{32}", monitor_id):
        return _error(404, "NOT_FOUND", "Monitor not found.")
    if request.method == "DELETE":
        if _store().remove(g.account_id, monitor_id):
            return "", 204
        return _error(404, "NOT_FOUND", "Monitor not found or currently being checked.")

    data = request.get_json(silent=True)
    if not isinstance(data, dict) or set(data) != {"enabled"} or type(data["enabled"]) is not bool:
        return _error(400, "BAD_REQUEST", "Provide a boolean enabled field.")
    result = _store().set_enabled(g.account_id, monitor_id, data["enabled"])
    if result is None:
        return _error(404, "NOT_FOUND", "Monitor not found.")
    return jsonify(result)


@monitor_bp.post("/<monitor_id>/check")
def check_now(monitor_id):
    if current_app.config.get("RENDER_UNIFIED"):
        from contextlib import closing

        from app.api.limiter import reserve_guest_github_request, reserve_hosted_scan_slot
        from app.ingest.github_client import GitHubClient
        from app.monitoring import configured_app_access, run_requested_monitor

        if not re.fullmatch(r"[0-9a-f]{32}", monitor_id):
            return _error(404, "NOT_AVAILABLE", "Monitor unavailable.")
        limit = current_app.extensions["pilot_repository_limiter"]
        allowed, delay = limit.is_allowed("global", limit=2, window_seconds=3600)
        if not allowed:
            body, code = _error(429, "REPOSITORY_RATE_LIMIT", "Repository capacity is exhausted.")
            return body, code, {"Retry-After": str(delay)}
        allowed, delay = current_app.extensions["pilot_scan_limiter"].is_allowed(
            "global", limit=96, window_seconds=86400,
        )
        if not allowed:
            body, code = _error(429, "PILOT_RATE_LIMIT", "Daily scan capacity is exhausted.")
            return body, code, {"Retry-After": str(delay)}
        if denied := reserve_hosted_scan_slot():
            return denied
        client = GitHubClient.hosted_public(
            current_app.config["HOSTED_GITHUB_EGRESS"], guest_budget=reserve_guest_github_request,
            public_oauth=current_app.extensions.get("hosted_public_github_oauth"),
        )
        with closing(client.session):
            status = run_requested_monitor(
                current_app.extensions["hosted_accounts"], _store(), g.account_id, monitor_id,
                client=client, app_access=configured_app_access(current_app.extensions),
            )
        if status not in {"scanned", "unchanged"}:
            return jsonify({"status": status, "error": {
                "code": "MONITOR_CHECK_INCOMPLETE", "message": "Check did not complete: " + status.replace("_", " "),
            }}), 409
        return jsonify({"status": status}), 200
    request_check = getattr(_store(), "request_check", None)
    if (request_check is None or not re.fullmatch(r"[0-9a-f]{32}", monitor_id)
            or not request_check(g.account_id, monitor_id)):
        return _error(404, "NOT_AVAILABLE", "Monitor unavailable, paused, running or waiting for quota.")
    return jsonify({"status": "queued"}), 202
