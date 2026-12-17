"""Separate hosted-mode HTTP policy from the existing trusted local app."""

import os
import re
from functools import partial
from hashlib import blake2s
from ipaddress import ip_address, ip_network
from pathlib import Path
from secrets import token_bytes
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
from requests.auth import HTTPBasicAuth

from app.api.automation import automation_bp
from app.api.limiter import InMemoryRateLimiter, reserve_hosted_scan_slot
from app.api.monitors import monitor_bp
from app.ingest.github_client import HOSTED_GITHUB_PROXIES
from app.monitoring import monitor_due
from app.storage.accounts import AccountStore, normalize_username
from app.storage.hosted_backup import hosted_backup, hosted_restore
from app.storage.monitors import MonitorStore
from app.web.identity import (
    COOKIE,
    COOKIE_FLAGS,
    FLOW_COOKIE,
    PUBLIC_IDENTITY_ENDPOINTS,
    identity,
    providers,
    session_response,
)

SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}
PUBLIC_ENDPOINTS = {"static", "health", "ready", "api.health_check"}
SIGNED_ENDPOINTS = {"automation_api.github_push", "automation_api.worker_tick", "github_app.webhook"}
GUEST_SCAN_ENDPOINT = "api.guest_scan"
EXTENSION_SCAN_ENDPOINT = "api.extension_scan"
SCAN_ENDPOINTS = {GUEST_SCAN_ENDPOINT, "api.trigger_scan", "github_app.scan"}
PILOT_WINDOW_SECONDS = 24 * 60 * 60
PREVIEW_PAGES = {"home", "identity.guest", "health", "ready"}
PREVIEW_ASSETS = {
    "css/tokens.css", "css/base.css", "css/components.css", "css/landing.css", "css/hosted.css",
    "fonts/InterVariable.woff2", "js/landing.js", "js/theme.js", "js/icons.js", "js/guest.js",
}
LOCAL_GITHUB_ENDPOINTS = {
    "api.github_integration_status", "api.github_connect_token", "api.github_list_repos",
    "api.github_repo_branches", "api.github_webhook_receiver",
}

hosted = Blueprint("hosted", __name__)


def _error(status: int, code: str, message: str):
    return jsonify({"error": {"code": code, "message": message}}), status


def _account_store():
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
    return make_response(render_template(
        "login.html", error=message, providers=providers(),
        operator_login=current_app.extensions["hosted_operator_login"],
    ), status)


@hosted.route("/login", methods=["GET", "POST"])
def login():
    if g.account_id:
        return redirect(url_for("index", _anchor="overview"), code=303)
    if request.method != "POST":
        return _login_page("Your session ended. Sign in again." if request.args.get("expired") == "1" else "")
    if providers():
        return _login_page("Choose an available sign-in provider.", 405)
    if not current_app.extensions["hosted_operator_login"]:
        return _login_page("Sign-in is unavailable on this instance.", 405)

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

    return session_response(token, "index", _anchor="overview")


@hosted.get("/signup")
def signup():
    if g.account_id:
        return redirect(url_for("index", _anchor="overview"), code=303)
    return render_template("login.html", providers=providers(), signup=True)


@hosted.get("/guide")
def guide():
    return render_template("platform_guide.html", signed_in=bool(g.account_id))


@hosted.post("/logout")
def logout():
    _account_store().revoke_session(request.cookies.get(COOKIE, ""))
    response = redirect(url_for("hosted.login"), code=303)
    response.delete_cookie(COOKIE, **COOKIE_FLAGS)
    response.delete_cookie(FLOW_COOKIE, **COOKIE_FLAGS)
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


def _configure_public_github_oauth(app: Flask) -> None:
    mode = os.environ.get("ZEROVANT_PUBLIC_GITHUB_AUTH", "anonymous")
    client_id = os.environ.get("ZEROVANT_PUBLIC_GITHUB_CLIENT_ID", "")
    secret = os.environ.get("ZEROVANT_PUBLIC_GITHUB_CLIENT_SECRET", "")
    if mode == "anonymous" and not (client_id or secret):
        return
    if (mode != "oauth-app" or not app.config.get("RENDER_FREE_PILOT")
            or not (app.config.get("RENDER_REPOSITORY_PREVIEW") or app.config.get("RENDER_UNIFIED"))
            or not app.config.get("RENDER_REPOSITORY_GLOBAL")
            or app.config["HOSTED_GITHUB_EGRESS"] != "direct"):
        raise RuntimeError("Public GitHub OAuth requires the direct global repository preview.")
    if not all(re.fullmatch(r"[A-Za-z0-9_-]{10,128}", value) for value in (client_id, secret)):
        raise RuntimeError("Public GitHub OAuth requires a valid client ID and secret.")
    app.extensions["hosted_public_github_oauth"] = HTTPBasicAuth(client_id, secret)


def register_hosted(app: Flask) -> None:
    """Fail closed when hosted mode cannot safely serve isolated workspaces."""
    origin = app.config["PUBLIC_ORIGIN"]
    hostname = _parse_origin(origin)
    if app.config["HOSTED_GITHUB_EGRESS"] not in HOSTED_GITHUB_PROXIES:
        raise RuntimeError("ZEROVANT_GITHUB_EGRESS must be direct or pythonanywhere.")
    if app.config.get("RENDER_UNIFIED"):
        if (not app.config.get("RENDER_FREE_PILOT") or app.config.get("RENDER_STATELESS_PREVIEW")
                or app.config["HOSTED_STORAGE"] != "postgresql"
                or app.config.get("RENDER_REPOSITORY_PEERS")):
            raise RuntimeError("Unified hosting requires PostgreSQL and global guest admission.")
    _configure_public_github_oauth(app)
    if app.config.get("RENDER_EXTENSION_SCAN") and "hosted_public_github_oauth" not in app.extensions:
        raise RuntimeError("Extension scanning requires the dedicated public GitHub OAuth configuration.")
    app.config.update(DEBUG=False, TRUSTED_HOSTS=[hostname], ALLOW_LOCAL_PATH=False, RATELIMIT_ENABLED=True)
    storage = app.config["HOSTED_STORAGE"]
    database_url = app.config.pop("HOSTED_DATABASE_URL")
    if app.config.get("RENDER_STATELESS_PREVIEW"):
        if not app.config.get("RENDER_FREE_PILOT") or app.config.get("RESTRICTED_PILOT"):
            raise RuntimeError("Invalid stateless Render preview configuration.")
        app.config.update(MAX_CONTENT_LENGTH=160 * 1024, SECRET_KEY=None)
        app.extensions.update(
            hosted_scan_slots=BoundedSemaphore(1),
            pilot_guest_limiter=InMemoryRateLimiter(max_clients=1),
            pilot_request_limiter=InMemoryRateLimiter(max_clients=1),
            pilot_scan_limiter=InMemoryRateLimiter(max_clients=1),
        )
        if app.config.get("RENDER_REPOSITORY_PREVIEW"):
            if app.config.get("RENDER_YAML_PREVIEW") or app.config.get("RENDER_ACCOUNTS_PREVIEW"):
                raise RuntimeError("Render previews must select just one scope.")
            peers = app.config.get("RENDER_REPOSITORY_PEERS", "")
            if app.config.get("RENDER_REPOSITORY_GLOBAL"):
                if peers:
                    raise RuntimeError("Global repository preview must leave ingress peers unset.")
            else:
                app.extensions.update(
                    render_repository_peers=_repository_peers(peers),
                    render_repository_key=token_bytes(32),
                    render_repository_clients=InMemoryRateLimiter(max_clients=1024),
                )
            app.extensions.update(
                pilot_repository_limiter=InMemoryRateLimiter(max_clients=1),
                hosted_guest_github_limiter=InMemoryRateLimiter(max_clients=1),
            )
        app.register_blueprint(identity)
        _protect_hosted(app, origin)
        return
    if storage not in {"", "sqlite", "postgresql"}:
        raise RuntimeError("ZEROVANT_HOSTED_STORAGE must be sqlite or postgresql.")
    if storage == "sqlite" and database_url:
        raise RuntimeError("SQLite hosted mode cannot be used with ZEROVANT_DATABASE_URL.")
    if storage == "postgresql" or database_url:
        _register_postgres(app, database_url)
    else:
        _register_sqlite(app)
    restricted = app.config.get("RESTRICTED_PILOT")
    if restricted:
        app.extensions.update(hosted_operator_login=False, hosted_providers={})
    else:
        _register_identity(app)
    if app.config.get("RENDER_UNIFIED"):
        app.extensions["pilot_repository_limiter"] = InMemoryRateLimiter(max_clients=1)
    if app.config.get("RENDER_ACCOUNTS_PREVIEW") or app.config.get("RENDER_UNIFIED"):
        app.extensions["pilot_login_limiter"] = InMemoryRateLimiter(max_clients=1)
        app.extensions["pilot_guest_limiter"] = InMemoryRateLimiter(max_clients=1)
    app.extensions["hosted_login_limiter"] = InMemoryRateLimiter()
    app.extensions["hosted_login_slots"] = BoundedSemaphore(1)
    app.extensions["hosted_scan_slots"] = BoundedSemaphore(1)
    app.extensions["hosted_scan_limiter"] = InMemoryRateLimiter()
    app.extensions["hosted_guest_limiter"] = InMemoryRateLimiter(requests_per_minute=2)
    app.extensions["hosted_guest_github_limiter"] = InMemoryRateLimiter(max_clients=1)
    if app.config.get("RENDER_FREE_PILOT"):
        app.extensions["pilot_request_limiter"] = InMemoryRateLimiter(max_clients=1)
        app.extensions["pilot_scan_limiter"] = InMemoryRateLimiter(max_clients=1)
    app.register_blueprint(hosted)
    app.register_blueprint(identity)
    app.register_blueprint(monitor_bp)
    app.register_blueprint(automation_bp)
    if not restricted and any(key.startswith("ZEROVANT_GITHUB_APP_") and value for key, value in os.environ.items()):
        from app.web.github_app import register_github_app

        register_github_app(app)
    app.cli.add_command(monitor_due)
    _protect_hosted(app, origin)


def _register_identity(app: Flask):
    configured = any(os.environ.get(f"ZEROVANT_SUPABASE_{provider}_{setting}")
                     for provider in ("GITHUB", "GOOGLE") for setting in ("URL", "KEY"))
    mode = os.environ.get("ZEROVANT_HOSTED_AUTH") or (
        "supabase" if configured else "operator" if app.testing else "disabled"
    )
    if mode not in {"disabled", "operator", "supabase"} or (mode != "supabase" and configured):
        raise RuntimeError("Select a valid hosted authentication mode.")
    if mode == "operator" and not app.testing and not _loopback(urlsplit(app.config["PUBLIC_ORIGIN"]).hostname):
        raise RuntimeError("Operator sign-in requires a loopback HTTPS origin.")
    app.extensions["hosted_operator_login"] = mode == "operator"
    app.extensions["hosted_providers"] = {}
    if mode != "supabase":
        return
    if "hosted_readiness" not in app.extensions:
        raise RuntimeError("Supabase authentication requires hosted PostgreSQL.")
    from app.integrations.supabase_auth import load_providers
    from app.storage.errors import StorageError
    from app.storage.postgres_identity import ExternalIdentityStore

    app.extensions["hosted_providers"] = load_providers()
    if not app.extensions["hosted_providers"]:
        raise RuntimeError("Configure at least one Supabase authentication provider.")
    store = ExternalIdentityStore(app.extensions["hosted_accounts"].engine)
    database_probe = app.extensions["hosted_readiness"]

    def readiness():
        database_probe()
        store.check_ready()
        if app.config.get("RENDER_ACCOUNTS_PREVIEW") or app.config.get("RENDER_UNIFIED"):
            from sqlalchemy import text

            from app.storage.postgres import runtime_transaction

            with runtime_transaction(store.engine) as connection:
                installed = connection.execute(text(
                    "SELECT to_regprocedure('zerovant.expire_workspace_records()') IS NOT NULL"
                )).scalar_one()
                if not installed:
                    raise StorageError("Workspace retention migration is missing.")

    try:
        readiness()
    except StorageError:
        raise RuntimeError("Hosted authentication requires the current PostgreSQL migrations.") from None
    app.extensions["hosted_identity"] = store
    app.extensions["hosted_accounts"].external_only = True
    app.extensions["hosted_readiness"] = readiness


def _loopback(host):
    if host == "localhost":
        return True
    try:
        return ip_address(host).is_loopback
    except ValueError:
        return False


def _register_postgres(app: Flask, database_url: str):
    if not database_url:
        raise RuntimeError("PostgreSQL hosted mode requires ZEROVANT_DATABASE_URL.")
    try:
        from app.storage.postgres import WorkspaceAccessError
        from app.storage.postgres_hosted import (
            PostgresAccounts,
            check_postgres_ready,
            start_postgres,
        )
        from app.storage.postgres_monitors import PostgresMonitorStore
    except ImportError:
        raise RuntimeError("Install the PostgreSQL extra to start hosted PostgreSQL mode.") from None
    engine = start_postgres(database_url)
    app.extensions["hosted_accounts"] = PostgresAccounts(engine)
    app.extensions["hosted_monitors"] = PostgresMonitorStore(engine)
    app.extensions["hosted_readiness"] = partial(check_postgres_ready, engine)

    @app.errorhandler(WorkspaceAccessError)
    def workspace_denied(_error_value):
        return _error(403, "WORKSPACE_ACCESS_DENIED", "Workspace access denied.")


def _register_sqlite(app: Flask):
    data_dir = app.config["HOSTED_DATA_DIR"]
    if not data_dir or not Path(data_dir).is_absolute():
        raise RuntimeError("Hosted mode requires ZEROVANT_DATA_DIR as an absolute private directory.")
    root = Path(data_dir)
    static_root = Path(app.static_folder).resolve()
    if root.is_symlink() or root.resolve().is_relative_to(static_root):
        raise RuntimeError("Hosted data cannot use a symbolic link or a public static directory.")
    if any((root / name).is_symlink() for name in ("accounts.db", "workspaces")):
        raise RuntimeError("Hosted data paths cannot use symbolic links.")
    root.mkdir(parents=True, exist_ok=True, mode=0o700)
    if os.name == "posix" and root.stat().st_mode & 0o077:
        raise RuntimeError("Hosted data directory must be private to the service account.")
    accounts = AccountStore(root)
    app.extensions["hosted_accounts"] = accounts
    app.extensions["hosted_monitors"] = MonitorStore(accounts.db_path)
    app.cli.add_command(accounts_cli)
    app.cli.add_command(hosted_backup)
    app.cli.add_command(hosted_restore)


def _repository_peers(configured: str):
    """Require explicit ingress socket addresses rather than guessed ranges."""
    try:
        peers = frozenset(ip_address(part.strip()) for part in configured.split(",") if part.strip())
    except (AttributeError, ValueError):
        raise RuntimeError("Render repository ingress peers must be literal IP addresses.") from None
    if not 1 <= len(peers) <= 16 or any(
        peer.is_unspecified or peer.is_loopback or peer.is_multicast or "%" in str(peer) for peer in peers
    ):
        raise RuntimeError("Render repository preview requires verified ingress socket addresses.")
    return peers


def _admit_render_repository(app: Flask):
    """Use the edge client field only through an explicitly trusted socket peer."""
    raw = request.headers.get("CF-Connecting-IP", "")
    try:
        peer = ip_address(request.remote_addr or "")
        if peer not in app.extensions["render_repository_peers"] or len(raw) > 45 or "%" in raw:
            raise ValueError
        client = ip_address(raw)
        client = getattr(client, "ipv4_mapped", None) or client
        if not client.is_global or client.is_multicast:
            raise ValueError
    except ValueError:
        return _error(503, "REPOSITORY_INGRESS_UNAVAILABLE",
                      "Public repository scanning is temporarily unavailable. You can still paste YAML.")

    network = ip_network((client, 32 if client.version == 4 else 64), strict=False)
    bucket = blake2s(network.network_address.packed, key=app.extensions["render_repository_key"]).hexdigest()
    allowed, retry_after = app.extensions["render_repository_clients"].is_allowed(bucket, limit=1)
    if not allowed:
        response, status = _error(429, "REPOSITORY_RATE_LIMIT", "Too many repository scans. Try again later.")
        return response, status, {"Retry-After": str(retry_after)}
    return None


def _protect_hosted(app: Flask, origin: str):
    def pilot_limit(resource, limit, window):
        limiter = app.extensions.get(f"pilot_{resource}_limiter")
        if limiter:
            allowed, retry_after = limiter.is_allowed("global", limit=limit, window_seconds=window)
            if not allowed:
                response, status = _error(429, "PILOT_RATE_LIMIT", "The free pilot is at capacity. Try again later.")
                return response, status, {"Retry-After": str(retry_after)}
        return None

    @app.before_request
    def protect_workspace():
        endpoint = request.endpoint
        unified = app.config.get("RENDER_UNIFIED")
        guest_request = endpoint in {GUEST_SCAN_ENDPOINT, EXTENSION_SCAN_ENDPOINT}
        if app.config.get("RENDER_STATELESS_PREVIEW") or (unified and guest_request):
            # Render terminates TLS. No preview trusts forwarding for the request scheme.
            if request.host != urlsplit(origin).netloc:
                return _error(400, "INVALID_ORIGIN", "Use the configured HTTPS origin.")
            if request.method in {"GET", "HEAD"} and (
                endpoint in PREVIEW_PAGES
                or (endpoint == "static" and request.view_args.get("filename") in PREVIEW_ASSETS)
            ):
                return None if endpoint == "health" else pilot_limit("request", 60, 60)
            extension_scan = endpoint == EXTENSION_SCAN_ENDPOINT and app.config.get("RENDER_EXTENSION_SCAN")
            if (endpoint != GUEST_SCAN_ENDPOINT and not extension_scan) or request.method != "POST":
                return _error(404, "NOT_FOUND", "Resource Not Found")
            if extension_scan:
                # This route has no session authority and treats every caller as an untrusted public guest.
                if any(name in request.headers for name in ("Cookie", "Authorization")):
                    return _error(400, "AMBIENT_CREDENTIALS", "Submit this public scan without credentials.")
                request.max_content_length = 2048
            elif request.headers.get("Origin") != origin:
                return _error(403, "ORIGIN_NOT_ALLOWED", "Send this request from the configured HTTPS origin.")
            if limited := pilot_limit("request", 60, 60):
                return limited
            if not extension_scan:
                request.max_content_length = 160 * 1024
            payload = (
                request.get_json(silent=True) if (app.config.get("RENDER_REPOSITORY_PREVIEW") or unified) and not extension_scan
                else None
            )
            if extension_scan or (isinstance(payload, dict) and "repo_url" in payload):
                shared_only = app.config.get("RENDER_REPOSITORY_GLOBAL")
                if not shared_only:
                    if denied := _admit_render_repository(app):
                        return denied
                if limited := pilot_limit("repository", 2 if shared_only else 12, 3600):
                    return limited
            elif limited := pilot_limit("guest", 2, 60):
                return limited
            return pilot_limit("scan", 96, PILOT_WINDOW_SECONDS) or reserve_hosted_scan_slot()
        if app.config.get("RESTRICTED_PILOT") and (
            endpoint not in {"health", "ready"} or request.method not in {"GET", "HEAD"}
        ):
            return _error(404, "NOT_FOUND", "Resource Not Found")
        render_probe = app.config.get("RESTRICTED_PILOT") and app.config.get("RENDER_EDGE_PROBES")
        if render_probe and request.host != urlsplit(origin).netloc:
            return _error(400, "INVALID_ORIGIN", "Use the configured HTTPS origin.")
        if endpoint is None:
            return None
        if unified and endpoint in SIGNED_ENDPOINTS:
            return _error(404, "NOT_FOUND", "Scheduled and webhook processing is disabled.")
        accounts_preview = app.config.get("RENDER_ACCOUNTS_PREVIEW")
        if accounts_preview and (
            request.blueprint in {"monitor_api", "automation_api", "github_app"}
            or endpoint in LOCAL_GITHUB_ENDPOINTS
        ):
            return _error(404, "NOT_FOUND", "Resource Not Found")
        if not request.is_secure and not render_probe:
            return _error(400, "HTTPS_REQUIRED", "Hosted mode requires HTTPS.")
        if endpoint != "health":
            if limited := pilot_limit("request", 60, 60):
                return limited
        if endpoint in PUBLIC_ENDPOINTS or endpoint in SIGNED_ENDPOINTS:
            return None

        if endpoint in LOCAL_GITHUB_ENDPOINTS:
            return _error(404, "NOT_FOUND", "This integration is unavailable in hosted mode.")

        if request.host_url.rstrip("/") != origin:
            return _error(400, "INVALID_ORIGIN", "Use the configured HTTPS origin.")

        if request.method not in SAFE_METHODS and request.headers.get("Origin") != origin:
            return _error(403, "ORIGIN_NOT_ALLOWED", "Send this request from the configured HTTPS origin.")

        if (accounts_preview or unified) and endpoint == "identity.start":
            if limited := pilot_limit("login", 8, 60):
                return limited

        if endpoint == "identity.guest":
            return None
        if endpoint == GUEST_SCAN_ENDPOINT:
            if accounts_preview:
                return (pilot_limit("guest", 2, 60) or pilot_limit("scan", 96, PILOT_WINDOW_SECONDS)
                        or reserve_hosted_scan_slot())
            allowed, retry_after = app.extensions["hosted_guest_limiter"].is_allowed(request.remote_addr or "unknown")
            if not allowed:
                response, status = _error(429, "SCAN_RATE_LIMIT", "Too many guest scans. Try again shortly.")
                return response, status, {"Retry-After": str(retry_after)}
            return pilot_limit("scan", 96, PILOT_WINDOW_SECONDS) or reserve_hosted_scan_slot()

        token = request.cookies.get(COOKIE)
        auth_enabled = app.extensions["hosted_operator_login"] or app.extensions.get("hosted_identity")
        g.account_id = _account_store().account_for_session(token) if token and auth_enabled else None
        if endpoint in {"home", "hosted.signup", "hosted.guide"}:
            return None
        if g.account_id and endpoint in SCAN_ENDPOINTS:
            if unified:
                payload = request.get_json(silent=True)
                if endpoint == "github_app.scan" or (isinstance(payload, dict) and "repo_url" in payload):
                    if limited := pilot_limit("repository", 2, 3600):
                        return limited
            accounts = _account_store()
            if hasattr(accounts, "admit_scan"):
                allowed, retry_after = accounts.admit_scan(g.account_id)
            else:
                allowed, retry_after = app.extensions["hosted_scan_limiter"].is_allowed(g.account_id, limit=3)
            if not allowed:
                response, status = _error(429, "SCAN_RATE_LIMIT", "Too many scan requests. Try again shortly.")
                return response, status, {"Retry-After": str(retry_after)}
            return pilot_limit("scan", 96, PILOT_WINDOW_SECONDS) or reserve_hosted_scan_slot()
        if g.account_id or endpoint in {"hosted.login", "hosted.logout"} or endpoint in PUBLIC_IDENTITY_ENDPOINTS:
            return None
        if request.path.startswith("/api/"):
            return _error(401, "SIGN_IN_REQUIRED", "Sign in to access this workspace.")
        return redirect(url_for("hosted.login", expired=1 if token else None), code=303)

    @app.teardown_request
    def release_scan_slot(_error):
        if g.pop("owns_hosted_scan_slot", False):
            app.extensions["hosted_scan_slots"].release()

    @app.after_request
    def protect_response(response):
        response.headers["Strict-Transport-Security"] = "max-age=31536000"
        if request.endpoint != "static":
            response.headers["Cache-Control"] = "no-store"
        if request.endpoint in {"identity.start", "identity.callback", "github_app.connect", "github_app.callback"}:
            response.headers["Referrer-Policy"] = "no-referrer"
        return response
