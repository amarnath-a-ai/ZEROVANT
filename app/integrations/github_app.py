"""GitHub App delegation kept separate from ZEROVANT sign-in."""

import base64
import hashlib
import json
import os
import re
import time
from collections import OrderedDict
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from threading import Lock
from urllib.parse import urlencode

import jwt
import requests
from cryptography.hazmat.primitives.serialization import load_pem_private_key

from app.ingest.github_client import (
    GitHubClientError,
    GitHubSession,
    parse_and_validate_github_url,
    read_bounded_response,
)

API = "https://api.github.com"
WEB = "https://github.com"
SLUG = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,98}[a-z0-9])?", re.ASCII)
LOGIN = re.compile(r"[A-Za-z0-9][A-Za-z0-9-]{0,38}", re.ASCII)
MAX_ID = 2**63 - 1


def github_id(value):
    return value if type(value) is int and 0 < value <= MAX_ID else None


class AppDenied(Exception):
    """An App permission or authorization is missing."""


class AppUnavailable(Exception):
    """A transient or invalid upstream response."""


class AppThrottled(AppUnavailable):
    def __init__(self, retry_after: int):
        self.retry_after = retry_after


@dataclass(frozen=True)
class Installation:
    id: int
    owner_id: int
    login: str
    kind: str


@dataclass(frozen=True)
class AppRepository:
    id: int
    name: str
    private: bool

    @property
    def key(self):
        return f"github-app:{self.id}"


class GitHubApp:
    def __init__(self, app_id, slug, client_id, client_secret, key_path):
        self.app_id = app_id
        self.slug = slug
        self.client_id = client_id
        self._client_secret = client_secret
        self._key_path = key_path
        self._discovery_tokens = OrderedDict()
        self._lock = Lock()

    @classmethod
    def from_environment(cls):
        names = ("ID", "SLUG", "CLIENT_ID", "CLIENT_SECRET", "KEY_FILE", "WEBHOOK_SECRET")
        values = [os.environ.get("ZEROVANT_GITHUB_APP_" + name, "") for name in names]
        if not any(values):
            return None
        app_id, slug, client_id, secret, key_path, webhook = values
        if (not re.fullmatch(r"[1-9][0-9]{0,18}", app_id) or not github_id(int(app_id))
                or not SLUG.fullmatch(slug) or not re.fullmatch(r"[A-Za-z0-9.]{10,100}", client_id)
                or not 16 <= len(secret) <= 256 or not key_path or len(webhook.encode()) < 32):
            raise RuntimeError("Configure all GitHub App settings before enabling the integration.")
        app = cls(int(app_id), slug, client_id, secret, Path(key_path))
        try:
            app._key()
        except AppUnavailable:
            raise RuntimeError("GitHub App private key configuration is invalid.") from None
        return app

    @property
    def install_url(self):
        return f"{WEB}/apps/{self.slug}/installations/new"

    def authorize_url(self, callback, state, verifier):
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest()).decode().rstrip("=")
        return WEB + "/login/oauth/authorize?" + urlencode({
            "client_id": self.client_id, "redirect_uri": callback, "state": state,
            "code_challenge": challenge, "code_challenge_method": "S256",
        })

    def _key(self):
        from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey

        path = self._key_path
        try:
            if not path.is_absolute() or path.is_symlink() or not path.is_file():
                raise ValueError
            if os.name == "posix" and path.stat().st_mode & 0o077:
                raise ValueError
            with path.open("rb") as stream:
                raw = stream.read(16385)
            key = load_pem_private_key(raw, None) if len(raw) <= 16384 else None
            if not isinstance(key, RSAPrivateKey) or key.key_size < 2048:
                raise ValueError
            return key
        except (OSError, TypeError, ValueError):
            raise AppUnavailable("GitHub App credential is unavailable.") from None

    def app_jwt(self):
        now = int(time.time())
        return jwt.encode({"iat": now - 60, "exp": now + 480, "iss": self.client_id},
                          self._key(), algorithm="RS256")

    def _request(self, method, url, token="", **options):
        headers = {"Accept": "application/json" if url.startswith(WEB + "/") else "application/vnd.github+json",
                   "X-GitHub-Api-Version": "2026-03-10", "User-Agent": "ZEROVANT"}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        try:
            with GitHubSession() as session:
                session.trust_env = False
                with session.request(method, url, headers=headers, timeout=(3, 6), stream=True,
                                     allow_redirects=False, **options) as response:
                    if response.status_code == 429 or (response.status_code == 403 and (
                            response.headers.get("X-RateLimit-Remaining") == "0" or "Retry-After" in response.headers)):
                        retry = response.headers.get("Retry-After", "")
                        reset = response.headers.get("X-RateLimit-Reset", "")
                        wait = int(retry) if retry.isdecimal() and len(retry) <= 5 else (
                            int(reset) - int(time.time()) if reset.isdecimal() and len(reset) <= 10 else 60
                        )
                        raise AppThrottled(max(1, min(wait, 3600)))
                    if response.status_code == 401 and url.startswith(API + "/app/installations/"):
                        raise AppUnavailable("GitHub App authentication failed.")
                    if response.status_code in {401, 403, 404, 422}:
                        raise AppDenied("GitHub App authorization is unavailable.")
                    if response.status_code not in {200, 201}:
                        raise AppUnavailable("GitHub App request failed.")
                    return json.loads(read_bounded_response(response, limit=1024 * 1024))
        except (requests.RequestException, GitHubClientError, ValueError, RecursionError):
            raise AppUnavailable("GitHub App request failed.") from None

    def _api(self, method, path, token, **options):
        return self._request(method, API + path, token, **options)

    def discover_installations(self, code, callback, verifier):
        result = self._request("POST", WEB + "/login/oauth/access_token", data={
            "client_id": self.client_id, "client_secret": self._client_secret, "code": code,
            "redirect_uri": callback, "code_verifier": verifier,
        })
        token = _token(result)
        user = self._api("GET", "/user", token)
        actor = github_id(user.get("id")) if isinstance(user, dict) else None
        if actor is None:
            raise AppDenied("GitHub identity could not be verified.")
        installations = _page(self._api("GET", "/user/installations", token, params={"per_page": 50}),
                              "installations", 50)
        organizations = set()
        if any(isinstance(item, dict) and item.get("target_type") == "Organization" for item in installations):
            members = self._api("GET", "/user/memberships/orgs", token, params={"state": "active", "per_page": 100})
            if not isinstance(members, list) or len(members) > 100:
                raise AppUnavailable("GitHub organization authorization could not be checked.")
            for item in members:
                if isinstance(item, dict) and item.get("state") == "active" and item.get("role") == "admin":
                    organization = item.get("organization")
                    if isinstance(organization, dict) and (org := github_id(organization.get("id"))):
                        organizations.add(org)
        allowed = []
        for data in installations:
            try:
                item = self._installation(data)
            except AppDenied:
                continue
            if (item.kind == "User" and item.owner_id == actor) or (
                    item.kind == "Organization" and item.owner_id in organizations):
                allowed.append(item)
        return allowed

    def _installation(self, data):
        account = data.get("account") if isinstance(data, dict) else None
        if isinstance(account, dict):
            iid, owner = github_id(data.get("id")), github_id(account.get("id"))
            kind, login = data.get("target_type"), account.get("login")
            permissions = data.get("permissions")
            if (iid and owner and data.get("target_id") == owner and kind in ("User", "Organization")
                    and isinstance(login, str) and LOGIN.fullmatch(login) and _read_only(permissions)
                    and permissions.get("contents") == "read" and data.get("app_id") == self.app_id
                    and data.get("suspended_at") is None and data.get("repository_selection") == "selected"):
                return Installation(iid, owner, login, kind)
        raise AppDenied("GitHub installation is unavailable.")

    def installation(self, installation_id):
        item = self._installation(self._api("GET", f"/app/installations/{installation_id}", self.app_jwt()))
        if item.id != installation_id:
            raise AppDenied("GitHub installation is unavailable.")
        return item

    def forget(self, installation_id):
        with self._lock:
            self._discovery_tokens.pop(installation_id, None)

    def _mint(self, installation_id, repository_id=None):
        permissions = {"metadata": "read"}
        payload = {"permissions": permissions}
        if repository_id is not None:
            permissions["contents"] = "read"
            payload["repository_ids"] = [repository_id]
        result = self._api("POST", f"/app/installations/{installation_id}/access_tokens", self.app_jwt(), json=payload)
        token = _token(result)
        try:
            end = datetime.fromisoformat(result["expires_at"].replace("Z", "+00:00")).timestamp()
        except (AttributeError, KeyError, OSError, TypeError, ValueError, OverflowError):
            raise AppDenied("GitHub installation token expiry is invalid.") from None
        if end <= time.time() + 20 or not _read_only(result.get("permissions"), permissions):
            raise AppDenied("GitHub installation token is unavailable.")
        return token, end

    def repositories(self, installation):
        with self._lock:
            cached = self._discovery_tokens.get(installation.id)
        token, deadline = cached or ("", 0)
        if deadline <= time.time():
            token, ends = self._mint(installation.id)
            with self._lock:
                self._discovery_tokens[installation.id] = (token, min(ends - 20, time.time() + 60))
                self._discovery_tokens.move_to_end(installation.id)
                while len(self._discovery_tokens) > 32:
                    self._discovery_tokens.popitem(last=False)
        try:
            data = self._api("GET", "/installation/repositories", token, params={"per_page": 100})
        except AppDenied:
            self.forget(installation.id)
            token, _ = self._mint(installation.id)
            data = self._api("GET", "/installation/repositories", token, params={"per_page": 100})
        return [_repository(item, installation.owner_id) for item in _page(data, "repositories", 100)]

    def scoped_repository(self, installation, repository_id):
        token, _ = self._mint(installation.id, repository_id)
        data = self._api("GET", "/installation/repositories", token, params={"per_page": 2})
        rows = _page(data, "repositories", 1)
        if len(rows) != 1:
            raise AppDenied("GitHub repository is unavailable.")
        repository = _repository(rows[0], installation.owner_id)
        if repository.id != repository_id:
            raise AppDenied("GitHub repository is unavailable.")
        return repository, token


def verified_installation(app, store, principal, installation_id):
    """Resolve a stored installation and quarantine detected changes in its authority."""
    stored = store.installation(principal, installation_id)
    if not isinstance(stored, Installation):
        raise AppDenied()
    try:
        verified = app.installation(stored.id)
        if verified.owner_id != stored.owner_id or verified.kind != stored.kind:
            raise AppDenied()
    except AppDenied:
        app.forget(stored.id)
        store.flag(principal, stored.id)
        raise
    return verified


def authorize_repository(app, store, principal, repository_id):
    installation_id = store.grant(principal, repository_id)
    if installation_id is None:
        raise AppDenied()
    installation = verified_installation(app, store, principal, installation_id)
    try:
        return app.scoped_repository(installation, repository_id)
    except AppDenied:
        store.flag(principal, installation.id, [repository_id])
        raise


def _token(data):
    value = data.get("access_token") or data.get("token") if isinstance(data, dict) else None
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_.=-]{12,4096}", value):
        raise AppDenied("GitHub authorization token is unavailable.")
    return value


def _read_only(permissions, expected=None):
    expected = {"contents": "read", "metadata": "read"} if expected is None else expected
    return isinstance(permissions, dict) and permissions == expected


def _page(data, field, limit):
    rows = data.get(field) if isinstance(data, dict) else None
    if (not isinstance(rows, list) or type(data.get("total_count")) is not int
            or len(rows) != data["total_count"] or len(rows) > limit):
        raise AppUnavailable("GitHub returned an incomplete discovery result.")
    return rows


def _repository(data, owner_id):
    owner = data.get("owner") if isinstance(data, dict) else None
    if not isinstance(owner, dict) or owner.get("id") != owner_id:
        raise AppDenied("GitHub repository is unavailable.")
    try:
        full_name = data["full_name"]
        account, name, ref = parse_and_validate_github_url(full_name)
        if ref is None and full_name == f"{account}/{name}" and type(data.get("private")) is bool:
            if identifier := github_id(data.get("id")):
                return AppRepository(identifier, full_name, data["private"])
    except (KeyError, GitHubClientError):
        pass
    raise AppDenied("GitHub repository is unavailable.")
