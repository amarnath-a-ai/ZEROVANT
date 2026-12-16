"""Access, persistence and trust boundary tests for hosted mode."""

import hashlib
from contextlib import closing

import pytest

from app import create_app
from app.ingest import GitHubClient
from app.storage.db import get_db_connection
from app.web.hosted import COOKIE

ORIGIN = "https://platform.test"
PASSWORD = "generated test passphrase"
CLEAN = """name: CI
on: push
permissions: read-all
jobs:
  build:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      - run: echo ok
"""


@pytest.fixture
def hosted_app(tmp_path):
    return create_app("testing", {
        "ZEROVANT_MODE": "hosted",
        "PUBLIC_ORIGIN": ORIGIN,
        "HOSTED_DATA_DIR": str(tmp_path / "hosted"),
        "DATABASE_PATH": str(tmp_path / "original.db"),
        "ALLOW_LOCAL_PATH": True,
        "LOCAL_SCAN_ROOT": str(tmp_path),
    })


def get(client, path):
    return client.get(path, base_url=ORIGIN)


def post(client, path, *, origin=ORIGIN, **kwargs):
    headers = {"Origin": origin} if origin is not None else {}
    return client.post(path, base_url=ORIGIN, headers=headers, **kwargs)


def sign_in(client, username, password=PASSWORD):
    return post(client, "/login", data={"username": username, "password": password})


@pytest.mark.parametrize("origin", [
    "", "http://platform.test", "https://platform.test/", "https://user@platform.test",
    "https://platform.test:443", "https://platform.test#anchor", "https://platform.test:99999",
])
def test_invalid_https_origin_fails_closed(tmp_path, origin):
    with pytest.raises(RuntimeError, match="canonical HTTPS origin"):
        create_app("testing", {
            "ZEROVANT_MODE": "hosted", "PUBLIC_ORIGIN": origin, "HOSTED_DATA_DIR": str(tmp_path),
        })


def test_missing_data_directory_and_unknown_mode_fail_closed():
    with pytest.raises(RuntimeError, match="absolute private directory"):
        create_app("testing", {"ZEROVANT_MODE": "hosted", "PUBLIC_ORIGIN": ORIGIN, "HOSTED_DATA_DIR": "relative"})
    with pytest.raises(RuntimeError, match="must be local or hosted"):
        create_app("testing", {"ZEROVANT_MODE": "hosetd"})


def test_hosted_public_surface_and_session_headers(hosted_app):
    client = hosted_app.test_client()
    store = hosted_app.extensions["hosted_accounts"]
    store.add("Alice", PASSWORD)
    home = get(client, "/")
    assert home.status_code == 200 and b"Continue as Guest" in home.data
    assert b'id="view-workspace"' not in home.data
    assert get(client, "/workspace").location == "/login"
    assert get(client, "/signup").status_code == 200
    assert get(client, "/guide").status_code == 200
    assert get(client, "/register").status_code == 404
    assert get(client, "/api/stats").status_code == 401
    assert get(client, "/api/health").status_code == 200
    assert get(client, "/static/css/hosted.css").status_code == 200
    assert client.get("/login", base_url="https://wrong.test").status_code == 400
    insecure = client.post(
        "/login", base_url="http://platform.test", headers={"Origin": ORIGIN, "X-Forwarded-Proto": "https"},
    )
    assert insecure.status_code == 400
    assert insecure.json["error"]["code"] == "HTTPS_REQUIRED"
    page = get(client, "/login")
    assert page.status_code == 200
    assert page.headers["Cache-Control"] == "no-store"
    assert page.headers["Content-Security-Policy"].startswith("default-src 'self';")
    assert page.headers["Strict-Transport-Security"] == "max-age=31536000"

    for origin in (None, "null", "https://platform.test.evil.invalid"):
        assert post(client, "/login", origin=origin).status_code == 403
    assert sign_in(client, "unknown").data == sign_in(client, "alice", "incorrect").data

    response = sign_in(client, "ALICE")
    assert response.status_code == 303
    cookie = response.headers["Set-Cookie"]
    assert cookie.startswith(COOKIE + "=")
    assert all(attribute in cookie for attribute in ("Secure", "HttpOnly", "SameSite=Lax", "Path=/"))
    assert "Domain=" not in cookie
    shell = get(client, "/workspace")
    assert shell.status_code == 200
    assert shell.headers["Cache-Control"] == "no-store"
    assert b"Sign out" in shell.data
    assert b'data-source="local_path"' not in shell.data
    assert b"Test Connection" not in shell.data
    assert post(client, "/logout", origin="https://wrong.test").status_code == 403
    assert get(client, "/api/stats").status_code == 200
    assert post(client, "/logout").status_code == 303
    assert get(client, "/api/stats").status_code == 401


def test_sessions_survive_restart_and_reset_revokes_copied_cookie(hosted_app):
    store = hosted_app.extensions["hosted_accounts"]
    store.add("alice", PASSWORD)
    client = hosted_app.test_client()
    assert sign_in(client, "alice").status_code == 303
    session = client.get_cookie(COOKIE, domain="platform.test").value
    with closing(get_db_connection(store.db_path)) as conn:
        row = conn.execute("SELECT digest, expires_at FROM account_sessions").fetchone()
        assert row["digest"] == hashlib.sha256(session.encode()).hexdigest()
        assert conn.execute("SELECT password_hash FROM accounts").fetchone()[0].startswith("scrypt:")
        conn.execute("UPDATE account_sessions SET expires_at = 0")
        conn.commit()
    assert get(client, "/api/stats").status_code == 401
    assert sign_in(client, "alice").status_code == 303
    session = client.get_cookie(COOKIE, domain="platform.test").value

    restarted = create_app("testing", {
        "ZEROVANT_MODE": "hosted", "PUBLIC_ORIGIN": ORIGIN, "HOSTED_DATA_DIR": str(store.root),
    }).test_client()
    restarted.set_cookie(COOKIE, session, domain="platform.test")
    assert get(restarted, "/api/stats").status_code == 200

    with closing(get_db_connection(store.db_path)) as conn:
        account_id = conn.execute("SELECT id FROM accounts").fetchone()[0]
    with pytest.raises(ValueError, match="Invalid workspace identity"):
        store.workspace_path("../original")
    rotated = "a different test passphrase"
    assert store.reset_password("alice", rotated)
    assert get(restarted, "/api/stats").status_code == 401
    assert sign_in(client, "alice", PASSWORD).status_code == 401
    assert sign_in(client, "alice", rotated).status_code == 303
    assert store.workspace_path(account_id).is_file()
    assert store.disable("alice")
    assert get(client, "/api/stats").status_code == 401
    assert sign_in(client, "alice", rotated).status_code == 401


def test_workspace_isolation_on_all_persistence_routes(hosted_app):
    store = hosted_app.extensions["hosted_accounts"]
    store.add("alice", PASSWORD)
    store.add("bob", PASSWORD)
    alice, bob = hosted_app.test_client(), hosted_app.test_client()
    assert sign_in(alice, "alice").status_code == 303
    assert sign_in(bob, "bob").status_code == 303
    assert post(alice, "/api/scan", origin="https://wrong.test", json={"yaml": CLEAN}).status_code == 403

    by_client = {}
    for client, ref in ((alice, "alice"), (bob, "bob")):
        response = post(client, "/api/scan", json={"yaml": CLEAN, "ref": ref})
        assert response.status_code == 201
        scan_id = response.json["scan_id"]
        assert get(client, f"/api/scans/{scan_id}").json["ref"] == ref
        assert get(client, "/api/stats").json["total_scans"] == 1
        repo_id = get(client, "/api/repos").json["repos"][0]["id"]
        assert get(client, f"/api/repos/{repo_id}/history").json["history"][0]["scan_id"] == scan_id
        other = post(client, "/api/scan", json={"yaml": CLEAN, "ref": ref + "-second"})
        assert other.status_code == 201
        assert get(client, f"/api/repos/{repo_id}/compare?a={scan_id}&b={other.json['scan_id']}").status_code == 200
        by_client[client] = (scan_id, repo_id)

    for owner, outsider in ((alice, bob), (bob, alice)):
        scan_id, repo_id = by_client[owner]
        own_scan, own_repo = by_client[outsider]
        assert get(outsider, f"/api/scans/{scan_id}").status_code == 404
        assert get(outsider, f"/api/repos/{repo_id}/history").status_code == 404
        assert get(outsider, f"/api/repos/{repo_id}/compare?a={scan_id}&b={own_scan}").status_code == 404
        assert get(outsider, f"/api/repos/{own_repo}/compare?a={own_scan}&b={scan_id}").status_code == 404
        assert "no-store" in get(outsider, "/api/stats").headers["Cache-Control"]
    assert not (store.root.parent / "original.db").exists()
    assert len(list((store.root / "workspaces").glob("*.db"))) == 2


def test_hosted_mode_cannot_use_local_paths_or_server_github_identity(hosted_app, monkeypatch):
    monkeypatch.setenv("GITHUB_TOKEN", "synthetic-local-credential")
    store = hosted_app.extensions["hosted_accounts"]
    store.add("alice", PASSWORD)
    client = hosted_app.test_client()
    assert sign_in(client, "alice").status_code == 303

    def public_listing(self, repo_url, ref=None):
        assert "Authorization" not in self.session.headers
        assert not self.session.trust_env
        assert repo_url == "https://github.com/owner/public-repo"
        return [("ci.yml", CLEAN)]

    monkeypatch.setattr(GitHubClient, "fetch_workflows", public_listing)
    assert post(client, "/api/scan", json={"repo_url": "https://github.com/owner/public-repo"}).status_code == 201
    local = post(client, "/api/scan", json={"local_path": str(store.root)})
    assert local.status_code == 400
    assert local.json["error"]["code"] == "LOCAL_PATH_DISABLED"
    prefix = "/api/integrations/github"
    for path in ("/status", "/repos", "/repos/owner/public-repo/branches"):
        assert get(client, prefix + path).status_code == 404
    for path in ("/connect", "/webhook"):
        assert post(client, prefix + path, json={}).status_code == 404


def test_sign_in_limit_and_cli_provisioning(hosted_app, monkeypatch):
    runner = hosted_app.test_cli_runner()
    response = runner.invoke(args=["accounts", "add", "alice"], input=(PASSWORD + "\n") * 2)
    assert response.exit_code == 0
    assert PASSWORD not in response.output
    assert sign_in(hosted_app.test_client(), "alice").status_code == 303

    store = hosted_app.extensions["hosted_accounts"]
    monkeypatch.setattr(store, "authenticate", lambda *_: None)
    client = hosted_app.test_client()
    for _ in range(7):
        assert sign_in(client, "baduser").status_code == 401
    limited = sign_in(client, "baduser")
    assert limited.status_code == 429
    assert int(limited.headers["Retry-After"]) >= 1

def test_guest_repository_scan_records_the_exact_public_commit(hosted_app, monkeypatch):
    from base64 import b64encode
    from types import SimpleNamespace

    commit = "a" * 40
    calls = []

    def github_response(self, url, params, deadline):
        assert "Authorization" not in self.session.headers
        calls.append((url, params))
        if url.endswith("/commits"):
            return SimpleNamespace(status_code=200, json=lambda: [{"sha": commit}])
        workflow = {"name": "ci.yml", "type": "file", "encoding": "base64",
                    "content": b64encode(CLEAN.encode()).decode()}
        return SimpleNamespace(status_code=200, json=lambda: [workflow])

    monkeypatch.setattr(GitHubClient, "_make_request", github_response)
    response = post(hosted_app.test_client(), "/api/guest/scan",
                    json={"repo_url": "https://github.com/owner/public-repo/tree/stable"})
    assert response.status_code == 200
    scan = response.json["scan"]
    assert scan["commit_sha"] == commit and scan["ref"] == commit
    assert scan["repo_url"] == "https://github.com/owner/public-repo"
    assert response.headers["Cache-Control"] == "no-store"
    assert calls == [
        ("https://api.github.com/repos/owner/public-repo/commits", {"per_page": 1, "sha": "stable"}),
        ("https://api.github.com/repos/owner/public-repo/contents/.github/workflows", {"ref": commit}),
    ]


def test_guest_repository_scan_rejects_a_different_resolved_sha(hosted_app, monkeypatch):
    monkeypatch.setattr(GitHubClient, "fetch_commit", lambda *args: "b" * 40)
    response = post(hosted_app.test_client(), "/api/guest/scan",
                    json={"repo_url": "https://github.com/owner/public-repo", "ref": "a" * 40})
    assert response.status_code == 502
    assert response.json["error"]["code"] == "UPSTREAM_ERROR"


def test_guest_scans_only_the_selected_workflow_at_the_pinned_commit(hosted_app, monkeypatch):
    from base64 import b64encode
    from types import SimpleNamespace

    commit = "a" * 40
    calls = []

    def github_response(self, url, params, deadline):
        calls.append((url, params))
        assert "Authorization" not in self.session.headers
        if url.endswith("/commits"):
            return SimpleNamespace(status_code=200, json=lambda: [{"sha": commit}])
        assert params == {"ref": commit}
        workflow = {"name": "ci.yml", "path": ".github/workflows/ci.yml", "type": "file",
                    "encoding": "base64", "content": b64encode(CLEAN.encode()).decode()}
        return SimpleNamespace(status_code=200, json=lambda: [workflow, {"name": "not-selected.yml", "type": "symlink"}])

    monkeypatch.setattr(GitHubClient, "_make_request", github_response)
    client = hosted_app.test_client()
    source = {"repo_url": "https://github.com/owner/repo"}
    assert post(client, "/api/guest/scan", json={**source, "workflow": "../ci.yml"}).status_code == 400
    assert calls == []
    response = post(client, "/api/guest/scan", json={**source, "workflow": "ci.yml"})
    assert response.status_code == 200
    assert response.json["scan"]["workflow_scope"] == "ci.yml"
    assert response.json["scan"]["workflow_count"] == 1
    assert response.json["scan"]["commit_sha"] == commit
    assert len(calls) == 2


def test_guest_repository_rate_limit_returns_a_safe_retry(hosted_app, monkeypatch):
    from app.ingest.github_client import GitHubRateLimitError

    def rate_limited(self, url, ref):
        assert "Authorization" not in self.session.headers
        raise GitHubRateLimitError("Upstream detail must not be returned")

    monkeypatch.setattr(GitHubClient, "fetch_commit", rate_limited)
    client = hosted_app.test_client()
    response = post(client, "/api/guest/scan", json={"repo_url": "https://github.com/owner/public-repo"})
    assert response.status_code == 503
    assert response.headers["Retry-After"] == "60"
    assert response.headers["Cache-Control"] == "no-store"
    assert response.json["error"]["code"] == "GITHUB_RATE_LIMIT"
    assert b"Upstream detail" not in response.data
    assert post(client, "/api/guest/scan", json={"yaml": CLEAN}).status_code == 200
