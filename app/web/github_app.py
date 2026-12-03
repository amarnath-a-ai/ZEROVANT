"""Workspace-owned GitHub App connection, scanning and signed events."""

import hashlib
import hmac
import re
import secrets
import time
from contextlib import closing
from uuid import UUID

from flask import (
    Blueprint,
    abort,
    current_app,
    g,
    jsonify,
    make_response,
    redirect,
    render_template,
    request,
    url_for,
)

from app.api.automation import InvalidDelivery, _signed_body, invalid_delivery
from app.api.limiter import InMemoryRateLimiter
from app.ingest.github_client import (
    GitHubClientError,
    GitHubInstallationClient,
    GitHubRateLimitError,
)
from app.integrations.github import WEBHOOK_MAX_BYTES
from app.integrations.github_app import (
    AppDenied,
    AppThrottled,
    AppUnavailable,
    GitHubApp,
    authorize_repository,
    github_id,
    verified_installation,
)
from app.pipeline import IncompleteWorkflowScan, run_scan
from app.storage.accounts import SESSION_ID
from app.storage.postgres_github_app import GitHubAppStore
from app.web.identity import CODE, COOKIE, COOKIE_FLAGS

github_app = Blueprint("github_app", __name__, url_prefix="/github-app")
APP_STATE = "__Host-zerovant_github_state"


def _settings():
    return current_app.extensions["github_app"]


def _store():
    return current_app.extensions["github_app_store"]


def _page(**values):
    return render_template("github_app.html", install_url=_settings().install_url, **values)


def _callback():
    return current_app.config["PUBLIC_ORIGIN"] + url_for("github_app.callback")


def _fail(message, status, **headers):
    if request.endpoint == "github_app.webhook":
        return jsonify({"error": {"code": "GITHUB_APP_ERROR", "message": message}}), status, headers
    return _page(error=message), status, headers


@github_app.errorhandler(AppDenied)
def denied(_error):
    return _fail("GitHub access is unavailable for this workspace.", 404)


@github_app.errorhandler(AppUnavailable)
def unavailable(_error):
    return _fail("GitHub App is temporarily unavailable. Try again later.", 502)


@github_app.errorhandler(AppThrottled)
def throttled(error):
    return _fail("GitHub rate limit reached. Try again later.", 429, **{"Retry-After": str(error.retry_after)})


github_app.register_error_handler(InvalidDelivery, invalid_delivery)


@github_app.before_request
def protect():
    origin = current_app.config["PUBLIC_ORIGIN"]
    if request.host_url.rstrip("/") != origin:
        abort(400)
    if request.method == "POST" and request.endpoint != "github_app.webhook":
        request.max_content_length = 4096
    kind = "webhook:" if request.endpoint == "github_app.webhook" else "browser:"
    allowed, delay = current_app.extensions["github_app_limiter"].is_allowed(kind + (request.remote_addr or "unknown"))
    if not allowed:
        return _fail("Too many GitHub App requests. Try again later.", 429, **{"Retry-After": str(delay)})
    return None


@github_app.get("")
@github_app.get("/setup")
def dashboard():
    # GitHub supplies an untrusted installation_id at /setup. It cannot enroll anything.
    return _page(installations=_store().installations(g.account_id), linked=_store().repositories(g.account_id),
                 manage=_store().can_manage(g.account_id))


@github_app.post("/connect")
def connect():
    _store().require_owner(g.account_id)
    verifier = secrets.token_urlsafe(48)
    nonce = _store().offer(g.account_id, request.cookies[COOKIE], "github_app", verifier)
    if nonce is None:
        return _fail("GitHub connection capacity reached. Try again shortly.", 429)
    destination = _settings().authorize_url(_callback(), nonce, verifier)
    response = make_response(render_template("authorize.html", destination=destination))
    response.set_cookie(APP_STATE, nonce, max_age=300, **COOKIE_FLAGS)
    return response


@github_app.get("/callback")
def callback():
    state, code = request.args.getlist("state"), request.args.getlist("code")
    cookie = request.cookies.get(APP_STATE, "")
    if (len(request.query_string) > 2048 or len(state) != 1 or not SESSION_ID.fullmatch(state[0])
            or not hmac.compare_digest(state[0], cookie)):
        return _fail("GitHub connection has expired or could not be verified.", 400)
    session = request.cookies[COOKIE]
    flow = _store().consume(g.account_id, session, state[0], "github_app")
    if not flow:
        return _fail("GitHub connection has expired or could not be verified.", 400)
    if "error" in request.args or len(code) != 1 or not CODE.fullmatch(code[0]):
        return _fail("GitHub authorization was cancelled or could not be completed.", 400)
    candidates = _settings().discover_installations(code[0], _callback(), flow["verifier"])
    if not candidates:
        return _page(error="No eligible selected-repository installations were verified.")
    offer = _store().offer(g.account_id, session, "github_app_offer", installations=candidates)
    if not offer:
        return _fail("GitHub connection capacity reached. Try again shortly.", 429)
    response = make_response(_page(candidates=candidates, offer=offer))
    response.delete_cookie(APP_STATE, **COOKIE_FLAGS)
    return response


def _form_id():
    raw = request.form.get("installation", "")
    return github_id(int(raw)) if raw.isascii() and raw.isdecimal() and len(raw) <= 19 else None


@github_app.post("/attach")
def attach():
    requested = _form_id()
    if requested is None:
        abort(400)
    offer = _store().consume(g.account_id, request.cookies[COOKIE], request.form.get("offer", ""), "github_app_offer")
    candidate = next((item for item in (offer["choices"] if offer else ()) if item["id"] == requested), None)
    if not candidate:
        raise AppDenied()
    installation = _settings().installation(requested)
    if installation.owner_id != candidate["owner_id"] or installation.kind != candidate["kind"]:
        raise AppDenied()
    if not _store().attach(g.account_id, installation):
        raise AppDenied()
    return redirect(url_for("github_app.dashboard"), code=303)


def _active_installation(installation_id):
    if not github_id(installation_id):
        raise AppDenied()
    return verified_installation(_settings(), _store(), g.account_id, installation_id)


@github_app.get("/installations/<int:installation_id>/repositories")
def discover(installation_id):
    _store().require_owner(g.account_id)
    installation = _active_installation(installation_id)
    available = _settings().repositories(installation)
    # Discovery refreshed the full allowed list. Previously selected IDs outside it are quarantined.
    ids = {record.id for record in available}
    removed = [row["id"] for row in _store().repositories(g.account_id)
               if row["installation_id"] == installation.id and row["id"] not in ids]
    if removed:
        _store().flag(g.account_id, installation.id, removed)
    return _page(available=available, installation=installation)


@github_app.post("/installations/<int:installation_id>/repositories/<int:repository_id>")
def select_repo(installation_id, repository_id):
    _store().require_owner(g.account_id)
    if not github_id(repository_id):
        abort(400)
    installation = _active_installation(installation_id)
    try:
        repository, _ = _settings().scoped_repository(installation, repository_id)
    except AppDenied:
        _store().flag(g.account_id, installation.id, [repository_id])
        raise
    if not _store().select_repo(g.account_id, installation, repository):
        raise AppDenied()
    return redirect(url_for("github_app.dashboard"), code=303)


@github_app.post("/installations/<int:installation_id>/disconnect")
def disconnect(installation_id):
    _store().require_owner(g.account_id)
    if not github_id(installation_id) or _store().installation(g.account_id, installation_id) is None:
        raise AppDenied()
    _store().flag(g.account_id, installation_id)
    _settings().forget(installation_id)
    return redirect(url_for("github_app.dashboard"), code=303)


@github_app.post("/repositories/<int:repository_id>/revoke")
def revoke(repository_id):
    _store().require_owner(g.account_id)
    iid = _store().grant(g.account_id, repository_id) if github_id(repository_id) else None
    if iid is None:
        raise AppDenied()
    _store().flag(g.account_id, iid, [repository_id])
    return redirect(url_for("github_app.dashboard"), code=303)


@github_app.post("/repositories/<int:repository_id>/scan")
def scan(repository_id):
    if not github_id(repository_id):
        raise AppDenied()
    repository, token = authorize_repository(_settings(), _store(), g.account_id, repository_id)
    try:
        client = GitHubInstallationClient(token=token)
        with closing(client.session):
            sha = client.fetch_default_branch_commit(repository.name)
            result = run_scan(source=repository.name, source_type="github_repo", repo_name=repository.key,
                              repo_url="https://github.com/" + repository.name, ref=sha, commit_sha=sha,
                              github_client=client, require_complete_source=True,
                              repository=current_app.extensions["hosted_accounts"].repository_for(g.account_id))
    except GitHubRateLimitError as error:
        now = int(time.time())
        raise AppThrottled(max(1, min((error.reset_timestamp or now + 60) - now, 3600))) from None
    except IncompleteWorkflowScan:
        return _fail("No complete workflow scan could be produced.", 422)
    except GitHubClientError:
        raise AppUnavailable() from None
    return redirect(url_for("index", _anchor=f"findings?scan_id={result}"), code=303)


def _event_targets(payload, event, app_id):
    installation = payload.get("installation")
    if not isinstance(installation, dict):
        raise InvalidDelivery(400, "BAD_REQUEST", "Invalid GitHub App event installation.")
    account = installation.get("account")
    iid = github_id(installation.get("id"))
    owner = github_id(account.get("id")) if isinstance(account, dict) else None
    if not iid or (event != "repository" and (not owner or installation.get("app_id") != app_id)):
        raise InvalidDelivery(400, "BAD_REQUEST", "Invalid GitHub App event installation.")
    action = payload.get("action")
    if event == "installation":
        return iid, owner, [] if action == "new_permissions_accepted" else None
    if event == "repository":
        # Repository events can carry only the compact installation ID; the signed receipt
        # routine intersects it with the repository grant in the recorded workspace.
        owner = None
        entry = payload.get("repository")
        ids = [github_id(entry.get("id"))] if isinstance(entry, dict) else None
    else:
        entries = payload.get("repositories_removed")
        ids = [github_id(entry.get("id")) if isinstance(entry, dict) else None for entry in entries] if (
            isinstance(entries, list) and 0 < len(entries) <= 100
        ) else None
    if not ids or not all(ids):
        raise InvalidDelivery(400, "BAD_REQUEST", "Invalid GitHub App repository event.")
    return iid, owner, ids


@github_app.post("/webhook")
def webhook():
    raw, payload = _signed_body("ZEROVANT_GITHUB_APP_WEBHOOK_SECRET", "X-Hub-Signature-256", WEBHOOK_MAX_BYTES)
    event, action = request.headers.get("X-GitHub-Event"), payload.get("action")
    if event == "ping":
        return jsonify({"status": "pong"})
    if not (event == "push" or (event == "installation" and action in ("deleted", "suspend", "new_permissions_accepted"))
            or (event == "installation_repositories" and action == "removed")
            or (event == "repository" and action in ("transferred", "deleted", "privatized", "publicized"))):
        return jsonify({"status": "ignored"}), 202
    try:
        delivery = UUID(request.headers.get("X-GitHub-Delivery", ""))
    except ValueError:
        raise InvalidDelivery(400, "BAD_REQUEST", "Invalid GitHub delivery identifier.") from None
    if event == "push":
        outcome = _push(payload, raw, delivery)
        if outcome == "full":
            raise InvalidDelivery(503, "WEBHOOK_CAPACITY", "Monitoring queue capacity reached.")
        return jsonify({"status": outcome}), 202
    iid, owner, ids = _event_targets(payload, event, _settings().app_id)
    if ids == []:
        # Treat new permissions as a re-verification requirement, never as a grant.
        ids = None
    digest = hashlib.sha256(b"github-app\x00" + raw).hexdigest()
    status = _store().event(digest, iid, owner, ids)
    _settings().forget(iid)
    if status == "full":
        raise InvalidDelivery(503, "WEBHOOK_CAPACITY", "Webhook receipt capacity reached.")
    return jsonify({"status": status}), 202


def _push(payload, raw, delivery):
    metadata, install = payload.get("repository"), payload.get("installation")
    repository = github_id(metadata.get("id")) if isinstance(metadata, dict) else None
    installation = github_id(install.get("id")) if isinstance(install, dict) else None
    if not repository or not installation:
        raise InvalidDelivery(400, "BAD_REQUEST", "Invalid GitHub App push target.")
    branch = metadata.get("default_branch")
    if not isinstance(branch, str) or not 1 <= len(branch) <= 255 or not branch.isprintable():
        raise InvalidDelivery(400, "BAD_REQUEST", "Invalid default branch.")
    if payload.get("deleted") is True or payload.get("ref") != f"refs/heads/{branch}":
        return "ignored"
    commit = payload.get("after")
    if not isinstance(commit, str) or not re.fullmatch(r"[0-9a-f]{40}", commit):
        raise InvalidDelivery(400, "BAD_REQUEST", "Missing or invalid webhook commit SHA.")
    if commit == "0" * 40:
        return "ignored"
    body_key = hashlib.sha256(b"github-app-push-body\x00" + raw).hexdigest()
    delivery_key = hashlib.sha256(b"github-app-push-id\x00" + delivery.bytes).hexdigest()
    return current_app.extensions["hosted_monitors"].accept_app_push(
        body_key, delivery_key, installation, repository, commit, int(time.time()),
    )


def register_github_app(app):
    from app.api.remediation import remediation
    from app.storage.postgres_remediation import RemediationStore

    configuration = GitHubApp.from_environment()
    if configuration is None:
        return
    if not app.extensions.get("hosted_readiness"):
        raise RuntimeError("GitHub App integration requires hosted PostgreSQL.")
    store = GitHubAppStore(app.extensions["hosted_accounts"].engine)
    store.ready()
    plans = RemediationStore(store.engine)
    plans.ready()
    app.extensions["github_app"] = configuration
    app.extensions["github_app_store"] = store
    app.extensions["remediation_store"] = plans
    app.extensions["github_app_limiter"] = InMemoryRateLimiter(requests_per_minute=30)
    app.register_blueprint(github_app)
    app.register_blueprint(remediation)
