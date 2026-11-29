"""Regression tests for the server-configured GitHub integration."""

import hashlib
import hmac
import json
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
import requests

from app.ingest.github_client import DEFAULT_MAX_DIR_SIZE
from app.integrations.github import WEBHOOK_MAX_BYTES, WEBHOOK_SCAN_LOCK, verify_webhook_signature
from app.parser import load_workflows
from app.rules import default_registry

INTEGRATION = "/api/integrations/github"
WEBHOOK = f"{INTEGRATION}/webhook"
SECRET = "synthetic-test-webhook-secret"
TOKEN = "synthetic-test-server-token"


def signed_headers(body, event="push"):
    return {
        "Content-Type": "application/json",
        "X-GitHub-Event": event,
        "X-Hub-Signature-256": "sha256=" + hmac.new(SECRET.encode(), body, hashlib.sha256).hexdigest(),
    }


def test_github_status_endpoint(client, monkeypatch):
    monkeypatch.setenv("GITHUB_TOKEN", TOKEN)
    res = client.get(f"{INTEGRATION}/status")
    assert res.status_code == 200
    assert res.get_json()["configured"]
    assert TOKEN not in res.get_data(as_text=True)


def test_github_connect_never_accepts_client_credentials(client, monkeypatch):
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    assert client.post(f"{INTEGRATION}/connect").status_code == 401
    assert client.post(f"{INTEGRATION}/connect", json={"token": TOKEN}).status_code == 400


@patch("requests.Session.get")
def test_github_connect_uses_bounded_fixed_host_and_filters_profile(mock_get, client, monkeypatch):
    monkeypatch.setenv("GITHUB_TOKEN", TOKEN)
    mock_get.return_value.status_code = 200
    mock_get.return_value.json.return_value = {"login": "example-user", "name": TOKEN, "token": TOKEN}
    response = client.post(f"{INTEGRATION}/connect")
    assert response.status_code == 200
    assert response.get_json()["user"]["login"] == "example-user"
    assert TOKEN not in response.get_data(as_text=True)
    assert mock_get.call_args.args == ("https://api.github.com/user",)
    assert mock_get.call_args.kwargs["headers"]["Authorization"] == f"Bearer {TOKEN}"
    assert mock_get.call_args.kwargs["stream"] is True
    assert mock_get.call_args.kwargs["allow_redirects"] is False
    assert mock_get.call_args.kwargs["timeout"] == (3.05, 10)
    mock_get.return_value.close.assert_called_once()


@pytest.mark.parametrize("status", [302, 401, 500])
def test_github_connect_rejects_unexpected_status(client, monkeypatch, status):
    monkeypatch.setenv("GITHUB_TOKEN", TOKEN)
    response = MagicMock(status_code=status)
    with patch("requests.Session.get", return_value=response):
        result = client.post(f"{INTEGRATION}/connect")
    assert result.status_code == (401 if status == 401 else 502)
    response.json.assert_not_called()


def test_github_response_size_and_error_privacy(client, monkeypatch, caplog):
    monkeypatch.setenv("GITHUB_TOKEN", TOKEN)
    response = MagicMock(status_code=200)
    response.iter_content.return_value = [b"x" * (DEFAULT_MAX_DIR_SIZE + 1)]
    with patch("requests.Session.get", return_value=response):
        assert client.post(f"{INTEGRATION}/connect").status_code == 502
    response.close.assert_called_once()
    with patch("requests.Session.get", side_effect=requests.Timeout(TOKEN)):
        result = client.get(f"{INTEGRATION}/repos")
    assert result.status_code == 502
    assert TOKEN not in result.get_data(as_text=True) + caplog.text


@pytest.mark.parametrize("limit", ["0", "101", "bad"])
def test_repository_limit_validated(client, limit):
    assert client.get(f"{INTEGRATION}/repos?limit={limit}").status_code == 400


def test_branches_reject_dot_segments(client):
    with patch("requests.Session.get") as get:
        assert client.get(f"{INTEGRATION}/repos/../project/branches").status_code == 400
    get.assert_not_called()


def test_webhook_hmac_uses_exact_body():
    body = b'{"action": "ping"}'
    signature = signed_headers(body)["X-Hub-Signature-256"]
    assert verify_webhook_signature(body, signature, SECRET)
    assert not verify_webhook_signature(body + b" ", signature, SECRET)
    assert not verify_webhook_signature(body, "sha256=nonascii-é", SECRET)
    assert not verify_webhook_signature(body, None, SECRET)


def test_webhook_requires_config_and_authenticates_ping(client, monkeypatch):
    monkeypatch.delenv("GITHUB_WEBHOOK_SECRET", raising=False)
    body = b'{"zen":"Test"}'
    assert client.post(WEBHOOK, data=body).status_code == 503
    monkeypatch.setenv("GITHUB_WEBHOOK_SECRET", SECRET)
    assert client.post(WEBHOOK, data=body, headers={"X-GitHub-Event": "ping"}).status_code == 401
    assert client.post(WEBHOOK, data=body, headers=signed_headers(body, "ping")).get_json() == {"status": "pong"}


def test_webhook_rejects_bad_signature_large_body_and_nonobject(client, monkeypatch):
    monkeypatch.setenv("GITHUB_WEBHOOK_SECRET", SECRET)
    assert client.post(WEBHOOK, data=b"{}", headers=signed_headers(b"[]")).status_code == 401
    assert client.post(WEBHOOK, data=b" " * (WEBHOOK_MAX_BYTES + 1)).status_code == 413
    assert client.post(WEBHOOK, data=b"[]", headers=signed_headers(b"[]")).status_code == 400


def test_webhook_scans_immutable_commit_once(client, monkeypatch):
    monkeypatch.setenv("GITHUB_WEBHOOK_SECRET", SECRET)
    monkeypatch.setenv("ZEROVANT_ALLOWED_REPOS", "other/project, ZEROVANT-Test/DEMO-Pipeline ")
    sha = "a" * 40
    body = json.dumps({
        "after": sha,
        "repository": {"name": "demo-pipeline", "owner": {"login": "zerovant-test"}},
    }).encode()
    workflow = "name: CI\non: push\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo test\n"
    with patch("app.pipeline.GitHubClient.fetch_workflows", return_value=[("ci.yml", workflow)]) as fetch:
        result = client.post(WEBHOOK, data=body, headers=signed_headers(body))
        replay = client.post(WEBHOOK, data=body, headers=signed_headers(body, "pull_request"))
    assert result.status_code == 200
    assert result.get_json()["status"] == "completed"
    assert result.get_json()["repository"] == "zerovant-test/demo-pipeline"
    assert replay.get_json() == {"status": "duplicate"}
    fetch.assert_called_once_with("https://github.com/zerovant-test/demo-pipeline", ref=sha)


def test_signed_webhook_rejects_unparseable_workflows(client, monkeypatch):
    monkeypatch.setenv("GITHUB_WEBHOOK_SECRET", SECRET)
    monkeypatch.setenv("ZEROVANT_ALLOWED_REPOS", "example/project")
    body = json.dumps({
        "after": "a" * 40,
        "repository": {"name": "project", "owner": {"login": "example"}},
    }).encode()
    with patch("app.pipeline.GitHubClient.fetch_workflows", return_value=[("ci.yml", "jobs: [")]):
        assert client.post(WEBHOOK, data=body, headers=signed_headers(body)).status_code == 422
        assert client.post(WEBHOOK, data=body, headers=signed_headers(body)).json == {"status": "duplicate"}
    assert client.get("/api/stats").json["total_scans"] == 0


def test_webhook_rejects_concurrent_scan(client, monkeypatch):
    monkeypatch.setenv("GITHUB_WEBHOOK_SECRET", SECRET)
    monkeypatch.setenv("ZEROVANT_ALLOWED_REPOS", "example/project")
    body = b'{"repository":{"owner":{"login":"example"},"name":"project"}}'
    with WEBHOOK_SCAN_LOCK:
        assert client.post(WEBHOOK, data=body, headers=signed_headers(body)).status_code == 429


@pytest.mark.parametrize(("configured", "event"), [
    (None, "push"),
    ("", "push"),
    ("example/other", "push"),
    ("example/other", "pull_request"),
    ("example/project, missing-slash", "push"),
    ("example/project, example/other.git", "push"),
    ("example/project, example/../other", "push"),
])
def test_webhook_rejects_missing_denied_or_malformed_allowlist(client, monkeypatch, configured, event):
    monkeypatch.setenv("GITHUB_WEBHOOK_SECRET", SECRET)
    monkeypatch.delenv("ZEROVANT_ALLOWED_REPOS", raising=False)
    if configured is not None:
        monkeypatch.setenv("ZEROVANT_ALLOWED_REPOS", configured)
    body = b'{"repository":{"owner":{"login":"example"},"name":"project"}}'
    with patch("app.api.routes.get_repository") as repository, patch("app.integrations.github.run_scan") as scan:
        response = client.post(WEBHOOK, data=body, headers=signed_headers(body, event))
    assert response.status_code == 403
    assert response.get_json()["error"]["code"] == "REPOSITORY_NOT_ALLOWED"
    assert "ZEROVANT_ALLOWED_REPOS" in response.get_json()["error"]["message"]
    repository.assert_not_called()
    scan.assert_not_called()


@pytest.mark.parametrize(("owner", "name"), [("bad/owner", "project"), ("example", ".."),
                                                ("example", "project.git"), ("-example", "project")])
def test_webhook_rejects_malformed_payload_repository(client, monkeypatch, owner, name):
    monkeypatch.setenv("GITHUB_WEBHOOK_SECRET", SECRET)
    monkeypatch.setenv("ZEROVANT_ALLOWED_REPOS", "example/project")
    body = json.dumps({"repository": {"owner": {"login": owner}, "name": name}}).encode()
    with patch("app.api.routes.get_repository") as repository:
        response = client.post(WEBHOOK, data=body, headers=signed_headers(body))
    assert response.status_code == 400
    repository.assert_not_called()


def test_ci_workflow_passes_auditor():
    result = load_workflows(Path(".github/workflows/zerovant-audit.yml"))[0]
    assert result.is_valid
    assert not default_registry.run_all(result.workflow)
