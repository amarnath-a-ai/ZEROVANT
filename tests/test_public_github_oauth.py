"""Transport-boundary tests for the app-only public GitHub REST credential."""

import base64
import json
from urllib.parse import urlsplit

import pytest
import requests

from app import create_app

ORIGIN = "https://zerovant-test.onrender.com"
TRANSPORT = ORIGIN.replace("https:", "http:")
CLIENT_ID = "synthetic-client-id"
CLIENT_SECRET = "synthetic-client-secret"
SHA = "a" * 40
TARGET = {"repo_url": f"https://github.com/example/public/tree/{SHA}", "workflow": "ci.yml"}
PUBLIC = {"full_name": "Example/Public", "visibility": "public", "private": False}
QUOTA = {"X-RateLimit-Limit": "5000", "X-RateLimit-Resource": "core"}
WORKFLOW = """name: Test
on: push
permissions: read-all
jobs:
  audit:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      - run: echo audit
"""


def create(**overrides):
    return create_app("testing", {
        "ZEROVANT_MODE": "hosted", "PUBLIC_ORIGIN": ORIGIN,
        "RENDER_FREE_PILOT": True, "RENDER_REPOSITORY_PREVIEW": True, "RENDER_REPOSITORY_GLOBAL": True,
        **overrides,
    })


@pytest.fixture
def oauth_env(monkeypatch):
    monkeypatch.setenv("ZEROVANT_PUBLIC_GITHUB_AUTH", "oauth-app")
    monkeypatch.setenv("ZEROVANT_PUBLIC_GITHUB_CLIENT_ID", CLIENT_ID)
    monkeypatch.setenv("ZEROVANT_PUBLIC_GITHUB_CLIENT_SECRET", CLIENT_SECRET)


def post(app, payload=None):
    return app.test_client().post(
        "/api/guest/scan", base_url=TRANSPORT, headers={"Origin": ORIGIN},
        json=TARGET if payload is None else payload,
    )


def response(status=200, data=None, headers=None):
    result = requests.Response()
    result.status_code = status
    result._content = data if isinstance(data, bytes) else json.dumps(data).encode()
    result._content_consumed = True
    result.headers.update(QUOTA if headers is None else headers)
    return result


def test_public_oauth_authenticates_only_fixed_rest_paths(monkeypatch, oauth_env):
    monkeypatch.setenv("GITHUB_TOKEN", "unrelated-bearer-fixture")
    calls = []
    filename = ".github/workflows/ci.yml"
    raw = f"https://raw.githubusercontent.com/example/public/{SHA}/{filename}"
    replies = iter([
        response(data=PUBLIC),
        response(data=[{"sha": SHA}]),
        response(data=[{"name": "ci.yml", "type": "file", "path": filename, "download_url": raw}]),
        response(data=WORKFLOW.encode(), headers={}),
    ])

    def send(session, request, **kwargs):
        assert request.method == "GET"
        assert session.auth is None and "Authorization" not in session.headers and not session.trust_env
        calls.append(request)
        return next(replies)

    monkeypatch.setattr(requests.Session, "send", send)
    app = create()
    result = post(app)
    assert result.status_code == 200 and result.json["scan"]["commit_sha"] == SHA
    assert result.headers["Cache-Control"] == "no-store" and "Set-Cookie" not in result.headers
    assert [urlsplit(r.url).path for r in calls] == [
        "/repos/example/public", "/repos/example/public/commits",
        "/repos/example/public/contents/.github/workflows", f"/example/public/{SHA}/{filename}",
    ]
    expected = "Basic " + base64.b64encode(f"{CLIENT_ID}:{CLIENT_SECRET}".encode()).decode()
    assert all(r.url.startswith("https://api.github.com/") and r.headers["Authorization"] == expected for r in calls[:3])
    assert calls[3].url == raw and "Authorization" not in calls[3].headers
    assert CLIENT_SECRET.encode() not in result.data and CLIENT_SECRET not in repr(app.config)


@pytest.mark.parametrize("metadata", [
    {"full_name": "example/public", "visibility": "private", "private": True},
    {"full_name": "example/public", "visibility": "internal", "private": False},
    {"full_name": "unrelated/public", "visibility": "public", "private": False},
    {"full_name": "example/public", "visibility": "public"},
])
def test_public_oauth_validates_visibility_and_identity_before_content(monkeypatch, oauth_env, metadata):
    calls = []

    def send(session, request, **kwargs):
        calls.append(request.url)
        return response(data=metadata)

    monkeypatch.setattr(requests.Session, "send", send)
    result = post(create())
    assert result.status_code == 502 and result.json["error"]["code"] == "UPSTREAM_NOT_FOUND"
    assert calls == ["https://api.github.com/repos/example/public"]


@pytest.mark.parametrize(("status", "headers", "expected"), [
    (401, {}, "GITHUB_PUBLIC_AUTH_UNAVAILABLE"),
    (200, {"X-RateLimit-Limit": "60", "X-RateLimit-Resource": "core"}, "GITHUB_PUBLIC_AUTH_UNAVAILABLE"),
    (200, {}, "GITHUB_PUBLIC_AUTH_UNAVAILABLE"),
    (302, {"Location": "https://example.test/redirect"}, "UPSTREAM_ERROR"),
])
def test_public_oauth_never_redirects_or_retries_anonymously(monkeypatch, oauth_env, caplog, status, headers, expected):
    calls = []

    def send(session, request, **kwargs):
        calls.append(request)
        return response(status, PUBLIC, headers)

    monkeypatch.setattr(requests.Session, "send", send)
    app = create()
    result = post(app)
    assert result.status_code == (502 if status == 302 else 503)
    assert result.json["error"]["code"] == expected
    assert len(calls) == 1 and calls[0].headers["Authorization"].startswith("Basic ")
    assert CLIENT_SECRET not in caplog.text and CLIENT_SECRET.encode() not in result.data
    assert post(app, {"yaml": WORKFLOW}).status_code == 200


@pytest.mark.parametrize(("headers", "body", "expected"), [
    ({"X-RateLimit-Remaining": "0", "Retry-After": "75"}, {}, "GITHUB_PRIMARY_RATE_LIMIT"),
    ({"Content-Type": "application/json"}, {"message": "You have exceeded a secondary rate limit"},
     "GITHUB_SECONDARY_RATE_LIMIT"),
])
def test_public_oauth_preserves_upstream_rate_limits(monkeypatch, oauth_env, headers, body, expected):
    calls = []

    def send(session, request, **kwargs):
        calls.append(request)
        return response(403, body, headers)

    monkeypatch.setattr(requests.Session, "send", send)
    app = create()
    first = post(app)
    assert first.status_code == 503 and first.json["error"]["code"] == expected
    assert first.headers["Retry-After"] == headers.get("Retry-After", "60")
    second = post(app)
    assert second.status_code == 503 and second.json["error"]["code"] == "GITHUB_UPSTREAM_COOLDOWN"
    assert len(calls) == 1 and calls[0].headers["Authorization"].startswith("Basic ")


def test_public_oauth_rejects_invalid_and_inactive_configuration(oauth_env, monkeypatch):
    with pytest.raises(RuntimeError, match="requires the direct global repository preview"):
        create(RENDER_REPOSITORY_GLOBAL=False)
    with pytest.raises(RuntimeError, match="requires the direct global repository preview"):
        create(HOSTED_GITHUB_EGRESS="pythonanywhere")
    monkeypatch.delenv("ZEROVANT_PUBLIC_GITHUB_CLIENT_SECRET")
    with pytest.raises(RuntimeError, match="requires a valid client ID and secret"):
        create()
    monkeypatch.setenv("ZEROVANT_PUBLIC_GITHUB_AUTH", "anonymous")
    with pytest.raises(RuntimeError, match="requires the direct global repository preview"):
        create()


@pytest.mark.parametrize("metadata", [
    {"type": "symlink"},
    {"submodule_git_url": "https://example.test/submodule"},
    {"path": ".github/workflows/other.yml"},
    {"download_url": "https://raw.githubusercontent.com/example/public/main/.github/workflows/ci.yml"},
])
def test_public_oauth_denies_unpinned_or_irregular_workflows(monkeypatch, oauth_env, metadata):
    filename = ".github/workflows/ci.yml"
    listing = {"name": "ci.yml", "type": "file", "path": filename,
               "download_url": f"https://raw.githubusercontent.com/example/public/{SHA}/{filename}", **metadata}
    replies = iter([response(data=PUBLIC), response(data=[{"sha": SHA}]), response(data=[listing])])
    hosts = []

    def send(session, request, **kwargs):
        hosts.append(urlsplit(request.url).hostname)
        return next(replies)

    monkeypatch.setattr(requests.Session, "send", send)
    result = post(create(), {"repo_url": TARGET["repo_url"]})
    assert result.status_code == 502
    assert hosts == ["api.github.com"] * 3


def test_popup_endpoint_shares_budget_and_keeps_web_origin_protection(monkeypatch, oauth_env):
    filename = ".github/workflows/ci.yml"
    raw = f"https://raw.githubusercontent.com/example/public/{SHA}/{filename}"
    workflow = WORKFLOW.replace("    timeout-minutes: 5\n", "")
    calls = []

    def send(session, request, **kwargs):
        path = urlsplit(request.url).path
        calls.append(path)
        if request.url == raw:
            assert "Authorization" not in request.headers
            return response(data=workflow.encode(), headers={})
        assert request.headers["Authorization"].startswith("Basic ")
        if path == "/repos/example/public":
            return response(data=PUBLIC)
        if path.endswith("/commits"):
            return response(data=[{"sha": SHA}])
        return response(data=[{"name": "ci.yml", "type": "file", "path": filename, "download_url": raw}])

    monkeypatch.setattr(requests.Session, "send", send)
    app = create(RENDER_EXTENSION_SCAN=True)
    client = app.test_client(use_cookies=False)
    popup = "/api/guest/extension/scan"
    extension = {"Origin": "chrome-extension://abcdefghijklmnopabcdefghijklmnop"}
    assert client.post("/api/guest/scan", base_url=TRANSPORT, headers=extension, json=TARGET).status_code == 403
    assert client.post(popup, base_url=TRANSPORT, headers={**extension, "Authorization": "Bearer synthetic"},
                       json=TARGET).status_code == 400
    assert client.post(popup, base_url=TRANSPORT, headers={**extension, "Cookie": "synthetic=yes"},
                       json=TARGET).status_code == 400
    assert calls == []

    result = client.post(popup, base_url=TRANSPORT, headers=extension, json=TARGET)
    assert result.status_code == 200
    scan = result.json["scan"]
    assert scan["commit_sha"] == SHA and scan["workflow_scope"] == "ci.yml"
    assert scan["findings"] and set(scan["findings"][0]) == {
        "title", "severity", "file_path", "line_number", "remediation",
    }
    assert set(scan) == {
        "repo_url", "commit_sha", "workflow_scope", "workflow_count", "repo_score", "risk_level",
        "finding_count", "severity_distribution", "findings",
    }
    assert result.headers["Cache-Control"] == "no-store" and "Set-Cookie" not in result.headers
    assert "Access-Control-Allow-Origin" not in result.headers
    assert post(app).status_code == 200
    denied = client.post(popup, base_url=TRANSPORT, headers=extension, json=TARGET)
    assert denied.status_code == 429 and denied.headers["Retry-After"]
    assert len(calls) == 8
    assert post(app, {"yaml": WORKFLOW}).status_code == 200


@pytest.mark.parametrize(("payload", "status"), [({"yaml": WORKFLOW}, 400), ({"repo_url": "x" * 2500}, 413)])
def test_popup_endpoint_rejects_other_inputs(monkeypatch, oauth_env, payload, status):
    def send(*args, **kwargs):
        pytest.fail("Rejected input must not consume GitHub egress")

    monkeypatch.setattr(requests.Session, "send", send)
    app = create(RENDER_EXTENSION_SCAN=True)
    result = app.test_client().post("/api/guest/extension/scan", base_url=TRANSPORT, json=payload)
    assert result.status_code == status


def test_popup_endpoint_requires_explicit_mode(monkeypatch, oauth_env):
    result = create().test_client().post("/api/guest/extension/scan", base_url=TRANSPORT, json=TARGET)
    assert result.status_code == 404
    monkeypatch.delenv("ZEROVANT_PUBLIC_GITHUB_AUTH")
    monkeypatch.delenv("ZEROVANT_PUBLIC_GITHUB_CLIENT_ID")
    monkeypatch.delenv("ZEROVANT_PUBLIC_GITHUB_CLIENT_SECRET")
    with pytest.raises(RuntimeError, match="requires the dedicated public GitHub OAuth"):
        create(RENDER_EXTENSION_SCAN=True)
