"""GitHub App authentication and fixed-host content handling."""

import base64
import time
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import pytest
import requests

jwt = pytest.importorskip("jwt")
crypto = pytest.importorskip("cryptography")


@pytest.fixture
def app_config(tmp_path):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa

    from app.integrations.github_app import GitHubApp

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    path = tmp_path / "test-only.pem"
    path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                      serialization.NoEncryption()))
    path.chmod(0o600)
    return GitHubApp(91, "zerovant-testing", "Iv1.testclient", "test-only-client-secret", path), key


def installation(iid=41, owner=12, login="example", kind="User"):
    return {"id": iid, "target_id": owner, "target_type": kind, "app_id": 91,
            "account": {"id": owner, "login": login}, "repository_selection": "selected",
            "permissions": {"contents": "read", "metadata": "read"}, "suspended_at": None}


def test_app_jwt_is_signed_short_lived_and_fails_with_another_key(app_config):
    from cryptography.hazmat.primitives.asymmetric import rsa

    app, key = app_config
    token = app.app_jwt()
    claims = jwt.decode(token, key.public_key(), algorithms=["RS256"], issuer=app.client_id)
    assert 0 < claims["exp"] - time.time() <= 480
    other = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    with pytest.raises(jwt.InvalidSignatureError):
        jwt.decode(token, other.public_key(), algorithms=["RS256"])


def test_discovery_checks_caller_and_active_org_authority(app_config, monkeypatch):
    from app.integrations.github_app import GitHubApp

    app, _ = app_config
    rows = [installation(), installation(42, 22, "authorized-org", "Organization"),
            installation(43, 33, "other-org", "Organization"), installation(44, 55, "unrelated")]
    rows.append(installation(45, 12) | {"repository_selection": "all"})
    responses = {
        "/user": {"id": 12},
        "/user/installations": {"total_count": len(rows), "installations": rows},
        "/user/memberships/orgs": [
            {"organization": {"id": 22}, "role": "admin", "state": "active"},
            {"organization": {"id": 33}, "role": "member", "state": "active"},
        ],
    }

    def fake_exchange(_self, method, url, **options):
        assert method == "POST" and url == "https://github.com/login/oauth/access_token"
        assert options["data"]["code_verifier"] == "test-verifier"
        return {"access_token": "test-user-credential"}

    def api(_self, method, path, token, **_options):
        assert method == "GET" and token == "test-user-credential"
        return responses[path]

    monkeypatch.setattr(GitHubApp, "_request", fake_exchange)
    monkeypatch.setattr(GitHubApp, "_api", api)
    result = app.discover_installations("test-authorization-code", "https://example.test/github-app/callback",
                                        "test-verifier")
    assert [(item.id, item.kind) for item in result] == [(41, "User"), (42, "Organization")]


@pytest.mark.parametrize("problem", ["expired", "invalid", "write", "transfer"])
def test_scoped_repo_fails_closed_for_invalid_credentials_or_owner(app_config, monkeypatch, problem):
    from app.integrations.github_app import AppDenied, GitHubApp

    app, _ = app_config
    observed = []

    def api(_self, method, path, _token, **options):
        if method == "POST":
            observed.append(options["json"])
            end = datetime.now(UTC) + timedelta(seconds=-10 if problem == "expired" else 3600)
            return {"token": "" if problem == "invalid" else "test-installation-credential",
                    "expires_at": end.isoformat(),
                    "permissions": {"contents": "write" if problem == "write" else "read", "metadata": "read"}}
        assert path == "/installation/repositories" and problem == "transfer"
        return {"total_count": 1, "repositories": [
            {"id": 51, "full_name": "other/private", "owner": {"id": 82}, "private": True},
        ]}

    monkeypatch.setattr(GitHubApp, "_api", api)
    with pytest.raises(AppDenied):
        app.scoped_repository(app._installation(installation()), 51)
    assert observed == [{"permissions": {"contents": "read", "metadata": "read"}, "repository_ids": [51]}]


@pytest.mark.parametrize("failure", ["timeout", "limit", "invalid_jwt"])
def test_transport_is_bounded_and_redacts_failure(app_config, monkeypatch, failure):
    from app.ingest.github_client import GitHubSession
    from app.integrations.github_app import AppThrottled, AppUnavailable

    app, _ = app_config

    def fail(*_args, **options):
        assert options["allow_redirects"] is False
        assert options["timeout"] == (3, 6)
        if failure == "timeout":
            raise requests.Timeout("test-only-sensitive-detail")
        response = requests.Response()
        response.status_code = 429 if failure == "limit" else 401
        response._content_consumed = True
        response.headers["Retry-After"] = "31"
        return response

    monkeypatch.setattr(GitHubSession, "request", fail)
    expected = AppThrottled if failure == "limit" else AppUnavailable
    with pytest.raises(expected) as error:
        app.installation(41)
    assert "test-only-sensitive-detail" not in str(error.value)
    if failure == "limit":
        assert error.value.retry_after == 31


def test_installation_workflows_use_only_pinned_contents_api(monkeypatch):
    from app.ingest.github_client import GitHubInstallationClient

    repo, sha = "example/private", "f" * 40
    path = ".github/workflows/ci.yml"
    calls = []

    def request(_client, url, params, deadline):
        assert deadline > 0
        calls.append((url, params))
        if url.endswith("ci.yml"):
            body = {"type": "file", "path": path, "encoding": "base64",
                    "content": base64.b64encode(b"name: Controlled").decode()}
        else:
            body = [{"type": "file", "name": "ci.yml", "path": path,
                     "download_url": "https://outside.invalid/ignored"}]
        return SimpleNamespace(status_code=200, json=lambda: body)

    monkeypatch.setattr(GitHubInstallationClient, "_make_request", request)
    client = GitHubInstallationClient(token="test-only-installation")
    try:
        assert client.fetch_workflows(repo, sha) == [(path, "name: Controlled")]
        assert "test-only-installation" not in repr(client)
        assert calls == [
            (f"https://api.github.com/repos/{repo}/contents/.github/workflows", {"ref": sha}),
            (f"https://api.github.com/repos/{repo}/contents/{path}", {"ref": sha}),
        ]
    finally:
        client.session.close()


@pytest.mark.parametrize(("commit_status", "response_sha", "empty"), [
    (200, "a" * 40, True), (200, "b" * 40, False), (404, "a" * 40, False),
])
def test_monitor_only_accepts_absent_workflow_tree_at_verified_commit(
    monkeypatch, commit_status, response_sha, empty,
):
    from app.ingest.github_client import GitHubClientError, GitHubInstallationClient

    repo, ref = "example/private", "a" * 40
    calls = []

    def request(_client, url, params, deadline):
        calls.append((url, params))
        if url.endswith("/contents/.github/workflows"):
            return SimpleNamespace(status_code=404)
        return SimpleNamespace(status_code=commit_status, json=lambda: {"sha": response_sha})

    monkeypatch.setattr(GitHubInstallationClient, "_make_request", request)
    client = GitHubInstallationClient(token="controlled-test-value")
    try:
        if empty:
            assert client.fetch_monitor_snapshot(repo, ref) == []
        else:
            with pytest.raises(GitHubClientError):
                client.fetch_monitor_snapshot(repo, ref)
    finally:
        client.session.close()
    assert calls == [
        (f"https://api.github.com/repos/{repo}/contents/.github/workflows", {"ref": ref}),
        (f"https://api.github.com/repos/{repo}/commits/{ref}", {}),
    ]
