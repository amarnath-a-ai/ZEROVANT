"""Hosted sign-in, account management and the guest entry point."""

import re
from uuid import UUID

from flask import (
    Blueprint,
    abort,
    current_app,
    g,
    make_response,
    redirect,
    render_template,
    request,
    url_for,
)

from app.storage.accounts import SESSION_TTL

identity = Blueprint("identity", __name__)
COOKIE = "__Host-zerovant_session"
FLOW_COOKIE = "__Host-zerovant_oauth"
FLOW_TTL = 300
COOKIE_FLAGS = {"secure": True, "httponly": True, "samesite": "Lax", "path": "/"}
CODE = re.compile(r"[A-Za-z0-9._~-]{16,512}", re.ASCII)
LABELS = {"github": "GitHub", "google": "Google"}
PUBLIC_IDENTITY_ENDPOINTS = {"identity.guest", "identity.start", "identity.callback"}


def _provider(name):
    provider = current_app.extensions["hosted_providers"].get(name)
    if provider is None:
        abort(404)
    return provider


def _store():
    store = current_app.extensions.get("hosted_identity")
    if store is None:
        abort(404)
    return store


def providers():
    return {provider: LABELS[provider] for provider in current_app.extensions["hosted_providers"]}


def session_response(token: str, endpoint: str, **values):
    response = redirect(url_for(endpoint, **values), code=303)
    response.set_cookie(COOKIE, token, max_age=SESSION_TTL, **COOKIE_FLAGS)
    return response


def _message(text, status=400):
    # The OAuth response suppresses its referrer, including the origin of
    # any form POST that Chromium would submit directly from this document.
    retry_endpoint = "identity.profile" if g.account_id else "hosted.login"
    return make_response(render_template("identity_error.html", error=text, retry_endpoint=retry_endpoint), status)


@identity.post("/auth/start/<provider_name>")
def start(provider_name):
    provider = _provider(provider_name)
    request.max_content_length = 2048
    intent = request.form.get("intent", "login")
    if intent not in {"login", "link"} or bool(g.account_id) != (intent == "link"):
        return _message("Sign out to start a new sign-in, or use the account linking form.")
    allowed, delay = current_app.extensions["hosted_login_limiter"].is_allowed(
        "oauth:" + (request.remote_addr or "unknown"), limit=8,
    )
    if not allowed:
        response = _message("Too many sign-in attempts. Try again shortly.", 429)
        response.headers["Retry-After"] = str(delay)
        return response
    linked_session = request.cookies.get(COOKIE) if intent == "link" else None
    flow = _store().start(provider.name, linked_session)
    if not flow:
        return _message("Sign in again before linking, or retry shortly.", 409)
    binding, verifier = flow
    callback_url = current_app.config["PUBLIC_ORIGIN"] + url_for("identity.callback", provider_name=provider.name)
    # A fresh top-level navigation preserves the existing self-only form-action policy.
    response = make_response(render_template(
        "authorize.html", destination=provider.authorization_url(callback_url, verifier),
    ))
    response.set_cookie(FLOW_COOKIE, binding, max_age=FLOW_TTL, **COOKIE_FLAGS)
    return response


@identity.get("/auth/callback/<provider_name>")
def callback(provider_name):
    provider = _provider(provider_name)
    from app.integrations.supabase_auth import AuthenticationError

    linked_session = request.cookies.get(COOKIE) if g.account_id else None
    if len(request.query_string) > 2048:
        return _message("Invalid sign-in response.")
    verifier = _store().consume(request.cookies.get(FLOW_COOKIE, ""), provider.name, linked_session)
    if verifier is None:
        return _message("Sign-in session is invalid or expired. Start again.")
    codes = request.args.getlist("code")
    if "error" in request.args or len(codes) != 1 or not CODE.fullmatch(codes[0]):
        response = _message("Sign-in was cancelled or could not be completed.")
    else:
        try:
            verified, name = provider.authenticate(codes[0], verifier)
            token = _store().finish(verified, name, linked_session)
            if not token:
                response = _message("Account linking or sign-in was declined.", 409)
            elif linked_session:
                response = session_response(token, "identity.profile")
            else:
                response = session_response(token, "index", _anchor="overview")
        except AuthenticationError:
            response = _message("The provider could not verify this sign-in. Start again.")
    response.delete_cookie(FLOW_COOKIE, **COOKIE_FLAGS)
    return response


@identity.get("/account")
def profile():
    workspaces = _store().profile(request.cookies[COOKIE])
    if not workspaces:
        return redirect(url_for("hosted.login", expired=1), code=303)
    return render_template("account.html", workspaces=workspaces, providers=providers())


@identity.post("/account/workspace")
def workspace():
    request.max_content_length = 1024
    try:
        target = UUID(request.form.get("workspace", ""))
    except ValueError:
        abort(400)
    if not _store().switch_workspace(request.cookies[COOKIE], target):
        abort(404)
    return redirect(url_for("index", _anchor="overview"), code=303)


@identity.post("/account/delete")
def delete_account():
    request.max_content_length = 1024
    if request.form.get("confirm") != "delete":
        return _message("Confirm account deletion before continuing.")
    if not _store().delete_account(request.cookies[COOKIE]):
        return _message("Sign in again before deleting your account. Transfer any sole organization ownership first.", 409)
    response = redirect(url_for("hosted.login"), code=303)
    response.delete_cookie(COOKIE, **COOKIE_FLAGS)
    response.delete_cookie(FLOW_COOKIE, **COOKIE_FLAGS)
    return response


@identity.get("/guest")
def guest():
    return render_template("guest.html")
