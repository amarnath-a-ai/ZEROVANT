"""Regression coverage for Phase 10 trust boundaries."""

import os
from pathlib import Path
from unittest.mock import patch

import pytest

from app.api.limiter import InMemoryRateLimiter
from app.ingest.github_client import (
    GitHubClient,
    GitHubSession,
    GitHubSSRFError,
    parse_and_validate_github_url,
)
from app.parser import WorkflowLoader, load_workflows
from app.rules import default_registry
from app.storage.db import get_db_connection


@pytest.mark.parametrize("url", [
    "https://[::1]/org/repo",
    "https://@github.com/org/repo",
    "https://github.com:bad/org/repo",
    "https://github.com/org/%252e%252e",
    "https://github.com/org%2frepo/other",
    "https://github.com/org/repo?token=untrusted",
    "https://github.com/org/repo#fragment",
    "https://git\thub.com/org/repo",
    "https://github.com/org//repo",
], ids=["ipv6", "userinfo", "port", "double-encoding", "encoded-slash", "query", "fragment", "control", "empty-segment"])
def test_ambiguous_github_references_are_rejected(client, url):
    with pytest.raises(ValueError):
        parse_and_validate_github_url(url)
    assert client.post("/api/scan", json={"repo_url": url}).status_code == 400


def test_content_client_rejects_custom_hosts_and_never_follows_api_redirects():
    with pytest.raises(GitHubSSRFError):
        GitHubClient(base_url="https://example.invalid")
    with patch("requests.Session.get") as get:
        get.return_value.status_code = 307
        with pytest.raises(GitHubSSRFError):
            GitHubClient().fetch_workflows("owner/project")
        assert get.call_args.kwargs["allow_redirects"] is False
        get.return_value.close.assert_called_once()


def test_github_session_disables_redirect_preparation_and_netrc():
    with GitHubSession() as session:
        assert not session.trust_env
        assert list(session.resolve_redirects(None, None)) == []


@pytest.mark.parametrize("yaml", [
    "jobs: " + "[" * 100 + "null" + "]" * 100,
    "jobs: &cycle [*cycle]",
    "a: &start x\njobs: [" + ", ".join(["*start"] * 33) + "]",
    "jobs: !!python/object:example.Type {}",
    "name: " + "x" * (1024 * 1024),
    "a: &a [" + ", ".join(["null"] * 1800) + "]\njobs: [" + ", ".join(["*a"] * 16) + "]",
], ids=["depth", "cycle", "alias-count", "unsafe-tag", "size", "expanded-nodes"])
def test_bounded_yaml_rejects_excess_and_unsafe_tags(yaml):
    parsed = WorkflowLoader().load_string(yaml)
    assert not parsed.is_valid
    assert parsed.errors[0].error_code == "YAML_LIMIT_EXCEEDED"


def test_small_alias_valid_and_string_is_not_used_as_path(tmp_path, client):
    content = "name: Test\non: push\njobs:\n  check:\n    env: &env {MODE: test}\n    steps:\n      - env: *env\n        run: echo check\n"
    assert WorkflowLoader().load_string(content).is_valid
    path = tmp_path / "workflow.yml"
    path.write_text(content, encoding="utf-8")
    assert not load_workflows(str(path), file_path="pasted.yml")[0].is_valid
    assert client.post("/api/scan", json={"yaml": str(path)}).status_code == 422


def test_cli_fails_closed_on_unparseable_workflow(tmp_path, capsys):
    from cli import parse_args, run_scan

    path = tmp_path / "workflow.yml"
    path.write_text("jobs: [", encoding="utf-8")
    assert run_scan(parse_args(["scan", str(path), "--exit-code"])) == 2
    assert "Invalid local workflow definition" in capsys.readouterr().err


def test_local_api_requires_root_and_rejects_escape(app, client, tmp_path):
    app.config.update(ALLOW_LOCAL_PATH=True, LOCAL_SCAN_ROOT=None)
    assert client.post("/api/scan", json={"local_path": "outside.yml"}).status_code == 400
    root = tmp_path / "allowed"
    root.mkdir()
    outside = tmp_path / "outside.yml"
    outside.touch()
    app.config["LOCAL_SCAN_ROOT"] = str(root)
    assert client.post("/api/scan", json={"local_path": "../outside.yml"}).status_code == 400


def test_log_metadata_only_and_endpoint_limits(app, client, caplog):
    app.config["RATELIMIT_PER_MINUTE"] = 2
    caplog.set_level("INFO")
    marker = "sensitive-test-marker"
    for index in range(2):
        response = client.get(
            f"/api/repos?limit=-1&debug={marker}",
            headers={"X-Forwarded-For": f"192.0.2.{index}"},
        )
        assert response.status_code == 400
    assert client.get("/api/repos", headers={"X-Forwarded-For": "192.0.2.20"}).status_code == 429
    assert marker not in caplog.text


def test_limiter_bounds_client_table():
    limiter = InMemoryRateLimiter(max_clients=1)
    assert limiter.is_allowed("first")[0]
    assert not limiter.is_allowed("second")[0]


def test_local_application_rejects_untrusted_host_header(client):
    assert client.get("/api/health", headers={"Host": "untrusted.example"}).status_code == 400


def test_remote_error_and_ref_are_sanitized(client, monkeypatch, caplog):
    from app.ingest.github_client import GitHubNetworkError
    marker = "sensitive-test-marker"

    def fail(**kwargs):
        raise GitHubNetworkError(marker)

    monkeypatch.setattr("app.api.routes.run_scan", fail)
    for ref in ({}, "a/../b", [], "x" * 256):
        assert client.post("/api/scan", json={"repo_url": "https://github.com/a/b", "ref": ref}).status_code == 400
    response = client.post("/api/scan", json={"repo_url": "https://github.com/a/b", "ref": "feature/test"})
    assert response.status_code == 502
    assert marker not in response.get_data(as_text=True) + caplog.text


def test_posix_database_requires_owner_permissions(tmp_path):
    path = tmp_path / "private" / "app.db"
    get_db_connection(path).close()
    assert path.is_file()
    if os.name == "posix":
        assert path.stat().st_mode & 0o777 == 0o600
        assert path.parent.stat().st_mode & 0o777 == 0o700


def test_llm_is_opt_in_at_pipeline_entry(client, monkeypatch):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "synthetic-llm-key")
    text = "name: CI\non: push\njobs:\n  ci:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo ok\n"
    with patch("app.explain.llm.LLMExplainer.enrich") as enrich:
        assert client.post("/api/scan", json={"yaml": text}).status_code == 201
    enrich.assert_not_called()


def test_extended_rule_patterns_handle_long_incomplete_input():
    import time

    repeated_tokens = ("curl " * 12000) + ("secrets[ " * 9000) + ("echo " * 12000)
    text = (
        "name: Static checks\non: workflow_dispatch\npermissions: read-all\n"
        "jobs:\n  check:\n    runs-on: ubuntu-latest\n    timeout-minutes: 2\n"
        "    steps:\n      - run: |\n          " + repeated_tokens + "\n"
    )
    start = time.monotonic()
    workflow = WorkflowLoader().load_string(text).workflow
    assert workflow is not None
    assert not default_registry.run_all(workflow)
    assert time.monotonic() - start < 5


def test_repository_links_validate_destination_before_html_rendering():
    asset = Path("app/web/static/js/repositories.js").read_text(encoding="utf-8")
    assert "url.origin === 'https://github.com'" in asset
    assert "const repositoryURL = githubRepositoryURL(r.url)" in asset
    assert 'repositoryURL ? `<a href="${escapeHTML(repositoryURL)}"' in asset
    assert ": escapeHTML(r.url || 'Local or pasted source')" in asset
