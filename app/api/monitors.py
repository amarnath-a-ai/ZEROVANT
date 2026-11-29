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
    if not isinstance(data, dict) or set(data) - {"repo_url", "interval_hours"}:
        return _error(400, "BAD_REQUEST", "Specify a GitHub repository URL and check interval in hours.")
    url, hours = data.get("repo_url"), data.get("interval_hours", 6)
    if not isinstance(url, str) or len(url) > 1024 or type(hours) is not int or not 1 <= hours <= 168:
        return _error(400, "BAD_REQUEST", "Enter a GitHub repository URL and a whole interval from 1 to 168 hours.")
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
