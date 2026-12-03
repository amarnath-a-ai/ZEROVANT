"""Signed public monitor ingress and an optional operator scheduler callback."""

import hashlib
import os
import re
import time
from typing import Any

from flask import Blueprint, current_app, jsonify, request

from app.api.limiter import reserve_hosted_scan_slot
from app.api.routes import check_rate_limit
from app.integrations.github import (
    WEBHOOK_MAX_BYTES,
    WebhookRepositoryDenied,
    authorize_webhook_repository,
    verify_webhook_signature,
)
from app.monitoring import configured_app_access, run_due_monitors
from app.storage.monitors import TICK_COOLDOWN

automation_bp = Blueprint("automation_api", __name__, url_prefix="/api/monitoring")
automation_bp.before_request(check_rate_limit)


class InvalidDelivery(ValueError):
    def __init__(self, status: int, code: str, message: str):
        super().__init__(message)
        self.status = status
        self.code = code


@automation_bp.errorhandler(InvalidDelivery)
def invalid_delivery(exc: InvalidDelivery):
    return jsonify({"error": {"code": exc.code, "message": str(exc)}}), exc.status


def _signed_body(secret_setting: str, signature_header: str, max_bytes: int) -> tuple[bytes, dict[str, Any]]:
    secret = os.environ.get(secret_setting, "")
    if len(secret.encode("utf-8")) < 32:
        raise InvalidDelivery(503, "AUTOMATION_DISABLED", "This integration is not configured.")
    request.max_content_length = min(request.max_content_length or max_bytes, max_bytes)
    raw = request.get_data(cache=True)
    if not verify_webhook_signature(raw, request.headers.get(signature_header), secret):
        raise InvalidDelivery(401, "INVALID_SIGNATURE", "Request signature did not match.")
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        raise InvalidDelivery(400, "BAD_REQUEST", "Expected a JSON object.")
    return raw, payload


@automation_bp.post("/github/push")
def github_push():
    raw, payload = _signed_body("ZEROVANT_HOSTED_WEBHOOK_SECRET", "X-Hub-Signature-256", WEBHOOK_MAX_BYTES)
    event = request.headers.get("X-GitHub-Event", "")
    if event == "ping":
        return jsonify({"status": "pong"})
    if event != "push":
        return jsonify({"status": "ignored"})

    try:
        repository = authorize_webhook_repository(payload, setting="ZEROVANT_HOSTED_WEBHOOK_REPOS")
    except WebhookRepositoryDenied as exc:
        raise InvalidDelivery(403, "REPOSITORY_NOT_ALLOWED", str(exc)) from None
    except ValueError:
        raise InvalidDelivery(400, "BAD_REQUEST", "Invalid webhook repository.") from None

    metadata = payload["repository"]
    if metadata.get("private") is not False:
        raise InvalidDelivery(403, "PUBLIC_REPOSITORY_REQUIRED", "Only public repository pushes can queue checks.")
    branch = metadata.get("default_branch")
    if not isinstance(branch, str) or not branch or len(branch) > 255 or not branch.isprintable():
        raise InvalidDelivery(400, "BAD_REQUEST", "Missing or invalid default branch.")
    if payload.get("deleted") is True or payload.get("ref") != f"refs/heads/{branch}":
        return jsonify({"status": "ignored"})

    commit = payload.get("after")
    if not isinstance(commit, str) or not re.fullmatch(r"[0-9a-f]{40}", commit):
        raise InvalidDelivery(400, "BAD_REQUEST", "Missing or invalid webhook commit SHA.")
    if commit == "0" * 40:
        return jsonify({"status": "ignored"})

    store = current_app.extensions["hosted_monitors"]
    result = store.accept_push(hashlib.sha256(raw).hexdigest(), repository.lower(), int(time.time()))
    if result == "full":
        raise InvalidDelivery(503, "WEBHOOK_CAPACITY", "Webhook receipt storage is full.")
    return jsonify({"status": result}), 202


@automation_bp.post("/worker")
def worker_tick():
    _, payload = _signed_body("ZEROVANT_MONITOR_TICK_SECRET", "X-Zerovant-Signature-256", 1024)
    issued_at = payload.get("issued_at")
    now = int(time.time())
    if set(payload) != {"issued_at"} or type(issued_at) is not int or not now - 300 <= issued_at <= now + 30:
        raise InvalidDelivery(400, "INVALID_TIMESTAMP", "Invalid or expired scheduler timestamp.")

    if busy := reserve_hosted_scan_slot():
        return busy
    store = current_app.extensions["hosted_monitors"]
    result = store.accept_tick(issued_at, now)
    if result == "duplicate":
        return jsonify({"status": "duplicate"}), 202
    if result == "busy":
        return jsonify({"status": "retry_later"}), 429, {"Retry-After": str(TICK_COOLDOWN)}

    results = run_due_monitors(
        current_app.extensions["hosted_accounts"], store, limit=1,
        egress=current_app.config["HOSTED_GITHUB_EGRESS"],
        app_access=configured_app_access(current_app.extensions),
    )
    if results["storage_error"]:
        raise InvalidDelivery(503, "WORKER_STORAGE_ERROR", "A repository check could not store its scan.")
    return jsonify({"status": "processed"})
