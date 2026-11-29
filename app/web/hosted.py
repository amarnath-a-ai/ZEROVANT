"""Separate hosted-mode HTTP policy from the existing trusted local app."""

import os
import re
from pathlib import Path
from threading import BoundedSemaphore
from urllib.parse import urlsplit

import click
from flask import (
    Blueprint,
    Flask,
    current_app,
    g,
    jsonify,
    make_response,
    redirect,
    render_template,
    request,
    url_for,
)
from flask.cli import with_appcontext

from app.api.automation import automation_bp
from app.api.limiter import InMemoryRateLimiter, reserve_hosted_scan_slot
from app.api.monitors import monitor_bp
from app.ingest.github_client import HOSTED_GITHUB_PROXIES
from app.monitoring import monitor_due
from app.storage.accounts import SESSION_TTL, AccountStore, normalize_username
from app.storage.hosted_backup import hosted_backup, hosted_restore
from app.storage.monitors import MonitorStore

COOKIE = "__Host-zerovant_session"
SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}
PUBLIC_ENDPOINTS = {"static", "health", "ready", "api.health_check"}
SIGNED_ENDPOINTS = {"automation_api.github_push", "automation_api.worker_tick"}
LOCAL_GITHUB_ENDPOINTS = {
    "api.github_integration_status", "api.github_connect_token", "api.github_list_repos",
    "api.github_repo_branches", "api.github_webhook_receiver",
}

hosted = Blueprint("hosted", __name__)


def _error(status: int, code: str, message: str):
    return jsonify({"error": {"code": code, "message": message}}), status


def _account_store() -> AccountStore:
    return current_app.extensions["hosted_accounts"]


def _attempts_exhausted(client_id: str, username: str) -> int:
    limiter = current_app.extensions["hosted_login_limiter"]
    allowed, retry_after = limiter.is_allowed("peer:" + client_id, limit=8)
    if not allowed:
        return retry_after
    if name := normalize_username(username):
        allowed, retry_after = limiter.is_allowed("account:" + name, limit=8)
    return 0 if allowed else retry_after


def _login_page(message: str = "", status: int = 200):
    return make_response(render_template("login.html", error=message), status)


@hosted.route("/login", methods=["GET", "POST"])
def login():
    if g.account_id:
        return redirect(url_for("index", _anchor="overview"), code=303)
    if request.method != "POST":
        return _login_page()

    request.max_content_length = 4096
    username = request.form.get("username", "")
    password = request.form.get("password", "")
    retry_after = _attempts_exhausted(request.remote_addr or "unknown", username)
    if retry_after:
        response = _login_page("Too many sign-in attempts. Try again shortly.", 429)
        response.headers["Retry-After"] = str(retry_after)
        return response

    permits = current_app.extensions["hosted_login_slots"]
    if not permits.acquire(blocking=False):
        response = _login_page("Sign-in is busy. Try again shortly.", 429)
        response.headers["Retry-After"] = "1"
        return response
    try:
        token = _account_store().authenticate(username, password)
    finally:
        permits.release()

    if not token:
        return _login_page("The username or password was incorrect.", 401)

    response = redirect(url_for("index", _anchor="overview"), code=303)
    response.set_cookie(COOKIE, token, max_age=SESSION_TTL, secure=True, httponly=True, samesite="Lax", path="/")
    return response


@hosted.post("/logout")
def logout():
    _account_store().revoke_session(request.cookies.get(COOKIE, ""))
    response = redirect(url_for("hosted.login"), code=303)
    response.delete_cookie(COOKIE, secure=True, httponly=True, samesite="Lax", path="/")
    return response


@click.group("accounts")
def accounts_cli():
    """Provision and revoke hosted accounts from the server console."""


@accounts_cli.command("add")
@click.argument("username")
@with_appcontext
def add_account(username: str):
    password = click.prompt("Password", hide_input=True, confirmation_prompt=True)
    try:
        _account_store().add(username, password)
    except ValueError as exc:
        raise click.ClickException(str(exc)) from None
    click.echo("Account created.")


@accounts_cli.command("reset-password")
@click.argument("username")
@with_appcontext
def reset_password(username: str):
    password = click.prompt("New password", hide_input=True, confirmation_prompt=True)
    try:
        updated = _account_store().reset_password(username, password)
    except ValueError as exc:
        raise click.ClickException(str(exc)) from None
    if not updated:
        raise click.ClickException("Active account not found.")
    click.echo("Password changed and sessions revoked.")


@accounts_cli.command("disable")
@click.argument("username")
@with_appcontext
def disable_account(username: str):
    if not _account_store().disable(username):
        raise click.ClickException("Account not found.")
    click.echo("Account disabled and sessions revoked.")


def _parse_origin(origin: str) -> str:
    try:
        parsed = urlsplit(origin)
        hostname = parsed.hostname or ""
        port = parsed.port
        host = re.fullmatch(r"[a-z0-9]+(?:[.-][a-z0-9]+)*", hostname)
        expected = "https://" + hostname + (f":{port}" if port and port != 443 else "")
        if host and origin == expected:
            return hostname
    except ValueError:
        pass
    raise RuntimeError("Hosted mode requires ZEROVANT_PUBLIC_ORIGIN as a canonical HTTPS origin.")


def register_hosted(app: Flask) -> None:
    """Fail closed when hosted mode cannot safely serve isolated workspaces."""
    origin = app.config["PUBLIC_ORIGIN"]
    hostname = _parse_origin(origin)
    data_dir = app.config["HOSTED_DATA_DIR"]
    if not data_dir or not Path(data_dir).is_absolute():
        raise RuntimeError("Hosted mode requires ZEROVANT_DATA_DIR as an absolute private directory.")
    if app.config["HOSTED_GITHUB_EGRESS"] not in HOSTED_GITHUB_PROXIES:
        raise RuntimeError("ZEROVANT_GITHUB_EGRESS must be direct or pythonanywhere.")
    root = Path(data_dir)
    static_root = Path(app.static_folder).resolve()
    if root.is_symlink() or root.resolve().is_relative_to(static_root):
        raise RuntimeError("Hosted data cannot use a symbolic link or a public static directory.")
    if any((root / name).is_symlink() for name in ("accounts.db", "workspaces")):
        raise RuntimeError("Hosted data paths cannot use symbolic links.")
    root.mkdir(parents=True, exist_ok=True, mode=0o700)
    if os.name == "posix" and root.stat().st_mode & 0o077:
        raise RuntimeError("Hosted data directory must be private to the service account.")
    app.config.update(DEBUG=False, TRUSTED_HOSTS=[hostname], ALLOW_LOCAL_PATH=False, RATELIMIT_ENABLED=True)
    accounts = AccountStore(root)
    app.extensions["hosted_accounts"] = accounts
    app.extensions["hosted_monitors"] = MonitorStore(accounts.db_path)
    app.extensions["hosted_login_limiter"] = InMemoryRateLimiter()
    app.extensions["hosted_login_slots"] = BoundedSemaphore(1)
    app.extensions["hosted_scan_slots"] = BoundedSemaphore(1)
    app.extensions["hosted_scan_limiter"] = InMemoryRateLimiter()
    app.register_blueprint(hosted)
    app.register_blueprint(monitor_bp)
    app.register_blueprint(automation_bp)
    app.cli.add_command(accounts_cli)
    app.cli.add_command(monitor_due)
    app.cli.add_command(hosted_backup)
    app.cli.add_command(hosted_restore)

    @app.before_request
    def protect_workspace():
        endpoint = request.endpoint
        if endpoint is None:
            return None
        if not request.is_secure:
            return _error(400, "HTTPS_REQUIRED", "Hosted mode requires HTTPS.")
        if endpoint in PUBLIC_ENDPOINTS or endpoint in SIGNED_ENDPOINTS:
            return None

        if endpoint in LOCAL_GITHUB_ENDPOINTS:
            return _error(404, "NOT_FOUND", "This integration is unavailable in hosted mode.")

        if request.method not in SAFE_METHODS and request.headers.get("Origin") != origin:
            return _error(403, "ORIGIN_NOT_ALLOWED", "Send this request from the configured HTTPS origin.")

        g.account_id = _account_store().account_for_session(request.cookies.get(COOKIE, ""))
        if g.account_id and endpoint == "api.trigger_scan":
            scan_limiter = app.extensions["hosted_scan_limiter"]
            allowed, retry_after = scan_limiter.is_allowed(g.account_id, limit=3)
            if not allowed:
                response, status = _error(429, "SCAN_RATE_LIMIT", "Too many scan requests. Try again shortly.")
                return response, status, {"Retry-After": str(retry_after)}
            return reserve_hosted_scan_slot()
        if g.account_id or endpoint == "hosted.login":
            return None
        if request.path.startswith("/api/"):
            return _error(401, "SIGN_IN_REQUIRED", "Sign in to access this workspace.")
        return redirect(url_for("hosted.login"), code=303)

    @app.teardown_request
    def release_scan_slot(_error):
        if g.pop("owns_hosted_scan_slot", False):
            app.extensions["hosted_scan_slots"].release()

    @app.after_request
    def protect_response(response):
        response.headers["Strict-Transport-Security"] = "max-age=31536000"
        if request.endpoint != "static":
            response.headers["Cache-Control"] = "no-store"
        return response
