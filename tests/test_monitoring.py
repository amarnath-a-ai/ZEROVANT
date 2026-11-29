"""Exercise durable public monitoring and workspace-scoped controls."""

import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from unittest.mock import Mock

import pytest

from app import create_app
from app.ingest.github_client import GitHubClient, GitHubClientError, GitHubRateLimitError
from app.monitoring import run_due_monitors
from app.storage.db import get_db_connection
from app.storage.monitors import LEASE_SECONDS, MonitorResult, MonitorStore

ORIGIN = "https://platform.test"
REPO = "https://github.com/public/example"
SHA_1 = "a" * 40
SHA_2 = "b" * 40
PASSWORD = "a test-only monitor password"
CLEAN = """name: Example CI
on: push
permissions: read-all
jobs:
  test:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      - run: echo checked
"""
WITH_FINDING = CLEAN.replace("    timeout-minutes: 5\n", "")


@pytest.fixture
def platform(tmp_path):
    app = create_app("testing", {
        "ZEROVANT_MODE": "hosted", "PUBLIC_ORIGIN": ORIGIN, "HOSTED_DATA_DIR": str(tmp_path),
    })
    accounts = app.extensions["hosted_accounts"]
    accounts.add("alice", PASSWORD)
    client = app.test_client()
    assert write(client, "POST", "/login", data={"username": "alice", "password": PASSWORD}).status_code == 303
    return app, accounts, app.extensions["hosted_monitors"], client


def write(client, method, path, **kwargs):
    return client.open(path, method=method, base_url=ORIGIN, headers={"Origin": ORIGIN}, **kwargs)


def list_monitors(client):
    return client.get("/api/monitors", base_url=ORIGIN).json["monitors"]


def make_due(store):
    with closing(get_db_connection(store.db_path)) as conn, conn:
        conn.execute("UPDATE monitors SET next_check = 0")


def add_monitor(client, url=REPO, interval=1):
    return write(client, "POST", "/api/monitors", json={"repo_url": url, "interval_hours": interval})


def test_monitors_are_hosted_only_and_account_scoped(platform):
    app, accounts, _, client = platform
    assert create_app("testing").test_client().get("/api/monitors").status_code == 404
    anonymous = app.test_client()
    assert anonymous.get("/api/monitors", base_url=ORIGIN).status_code == 401
    assert write(anonymous, "POST", "/api/monitors", json={"repo_url": REPO}).status_code == 401
    assert client.post("/api/monitors", base_url=ORIGIN, json={"repo_url": REPO}).status_code == 403

    added = add_monitor(client, "https://github.com/Public/EXAMPLE")
    assert added.status_code == 201
    monitor = added.json
    assert monitor["repository"] == "public/example"
    assert "account_id" not in monitor and "lease_id" not in monitor
    assert add_monitor(client).status_code == 409
    assert list_monitors(client) == [monitor]
    assert add_monitor(client, REPO + "/tree/main").status_code == 400
    assert add_monitor(client, "https://github.com.example.invalid/public/example").status_code == 400
    assert add_monitor(client, interval=True).status_code == 400
    assert add_monitor(client, interval=169).status_code == 400

    accounts.add("other", PASSWORD)
    other = app.test_client()
    assert write(other, "POST", "/login", data={"username": "other", "password": PASSWORD}).status_code == 303
    assert list_monitors(other) == []
    path = f"/api/monitors/{monitor['id']}"
    assert write(other, "PATCH", path, json={"enabled": False}).status_code == 404
    assert write(other, "DELETE", path).status_code == 404
    assert write(client, "PATCH", path, json={"enabled": False}).json["enabled"] is False
    assert write(client, "PATCH", path, json={"enabled": True}).json["enabled"] is True
    assert write(client, "DELETE", path).status_code == 204
    assert list_monitors(client) == []


def test_monitor_limit_is_enforced(platform):
    _, _, _, client = platform
    for i in range(5):
        assert add_monitor(client, f"https://github.com/public/repo-{i}").status_code == 201
    assert add_monitor(client, REPO).status_code == 409


def test_worker_scans_exact_commits_and_links_real_remediation_history(platform, monkeypatch):
    app, _, store, client = platform
    assert add_monitor(client).status_code == 201
    monkeypatch.setenv("GITHUB_TOKEN", "synthetic-local-credential")
    commits = iter([SHA_1, SHA_1, SHA_2])
    refs = []

    def latest_commit(self, repo):
        assert repo == "public/example"
        assert "Authorization" not in self.session.headers
        return next(commits)

    def workflow(self, repo_url, ref=None, *, require_pinned=False):
        assert repo_url == REPO
        assert require_pinned
        refs.append(ref)
        return [(".github/workflows/check.yml", WITH_FINDING if ref == SHA_1 else CLEAN)]

    monkeypatch.setattr(GitHubClient, "fetch_default_branch_commit", latest_commit)
    monkeypatch.setattr(GitHubClient, "fetch_workflows", workflow)
    runner = app.test_cli_runner()
    first = runner.invoke(args=["monitor-due"])
    assert first.exit_code == 0 and first.output.strip() == "scanned: 1"
    assert runner.invoke(args=["monitor-due"]).output.strip() == "No due repository checks."
    make_due(store)
    assert runner.invoke(args=["monitor-due"]).output.strip() == "unchanged: 1"
    make_due(store)
    assert runner.invoke(args=["monitor-due", "--limit", "1"]).output.strip() == "scanned: 1"
    assert refs == [SHA_1, SHA_2]
    row = list_monitors(client)[0]
    assert row["commit_sha"] == SHA_2
    scan = client.get(f"/api/scans/{row['scan_id']}", base_url=ORIGIN).json
    previous = client.get(f"/api/scans/{row['prior_scan_id']}", base_url=ORIGIN).json
    assert scan["commit_sha"] == SHA_2 and scan["finding_count"] == 0
    assert previous["commit_sha"] == SHA_1 and previous["finding_count"] == 1
    comparison = client.get(
        f"/api/repos/{row['repo_id']}/compare?a={row['prior_scan_id']}&b={row['scan_id']}", base_url=ORIGIN,
    )
    assert comparison.status_code == 200


def test_abandoned_lease_reclaimed_and_stale_finish_rejected(platform):
    _, accounts, store, client = platform
    assert add_monitor(client).status_code == 201
    now = int(time.time())
    with ThreadPoolExecutor(max_workers=4) as pool:
        claims = list(pool.map(store.claim, (now,) * 4))
    acquired = [claim for claim in claims if claim is not None]
    assert len(acquired) == 1
    first = acquired[0]
    restarted = MonitorStore(store.db_path)
    second = restarted.claim(now + LEASE_SECONDS)
    assert second.id == first.id and second.lease_id != first.lease_id
    assert not store.finish(first, MonitorResult("unchanged"), now + LEASE_SECONDS)
    assert restarted.finish(second, MonitorResult("unavailable"), now + LEASE_SECONDS)
    assert list_monitors(client)[0]["last_status"] == "unavailable"
    make_due(store)
    assert accounts.disable("alice")
    assert restarted.claim(now + LEASE_SECONDS) is None


def test_retry_after_result_saved_is_idempotent(platform, monkeypatch):
    _, accounts, store, client = platform
    assert add_monitor(client).status_code == 201
    monkeypatch.setattr(GitHubClient, "fetch_default_branch_commit", lambda *_: SHA_1)
    fetch = Mock(return_value=[("check.yml", CLEAN)])
    monkeypatch.setattr(GitHubClient, "fetch_workflows", fetch)
    crashed = MonitorStore(store.db_path)
    monkeypatch.setattr(crashed, "finish", lambda *_args, **_kwargs: False)
    assert run_due_monitors(accounts, crashed, 1) == {"lease_expired": 1}
    with closing(get_db_connection(store.db_path)) as conn, conn:
        conn.execute("UPDATE monitors SET lease_until = 0")
    assert run_due_monitors(accounts, store, 1) == {"scanned": 1}
    assert fetch.call_count == 1
    assert client.get("/api/stats", base_url=ORIGIN).json["total_scans"] == 1


def test_failed_inputs_do_not_create_clean_scan_and_throttle_stops_batch(platform, monkeypatch):
    _, accounts, store, client = platform
    assert add_monitor(client).status_code == 201
    monkeypatch.setattr(GitHubClient, "fetch_default_branch_commit", lambda *_: SHA_1)
    monkeypatch.setattr(GitHubClient, "fetch_workflows", lambda *_a, **_kw: [
        ("valid.yml", CLEAN), ("broken.yml", "jobs: ["),
    ])
    assert run_due_monitors(accounts, store, 1) == {"incomplete": 1}
    assert client.get("/api/stats", base_url=ORIGIN).json["total_scans"] == 0
    assert list_monitors(client)[0]["scan_id"] is None

    assert add_monitor(client, REPO + "-2").status_code == 201
    make_due(store)
    rate_limit = Mock(side_effect=GitHubRateLimitError("rate limit", reset_timestamp=int(time.time()) + 45))
    monkeypatch.setattr(GitHubClient, "fetch_default_branch_commit", rate_limit)
    assert run_due_monitors(accounts, store, 3) == {"rate_limited": 1}
    assert rate_limit.call_count == 1


def test_commit_lookup_uses_fixed_endpoint_and_rejects_malformed_results(monkeypatch):
    client = GitHubClient(token="")
    response = Mock(status_code=200)
    response.json.return_value = [{"sha": SHA_1}]
    request = Mock(return_value=response)
    monkeypatch.setattr(client, "_make_request", request)
    assert client.fetch_default_branch_commit(REPO) == SHA_1
    assert request.call_args.args == ("https://api.github.com/repos/public/example/commits",)
    assert request.call_args.kwargs["params"] == {"per_page": 1}
    response.json.return_value = [{"sha": "main"}]
    with pytest.raises(GitHubClientError, match="Invalid GitHub commit listing"):
        client.fetch_default_branch_commit(REPO)


def test_pinned_workflow_download_rejects_moving_refs(monkeypatch):
    client = GitHubClient(token="")
    item = {"name": "check.yml", "type": "file"}
    item["download_url"] = "https://raw.githubusercontent.com/public/example/main/.github/workflows/check.yml"
    response = Mock(status_code=200)
    response.json.return_value = [item]
    request = Mock(return_value=response)
    download = Mock(return_value=CLEAN.encode())
    monkeypatch.setattr(client, "_make_request", request)
    monkeypatch.setattr(client, "_download_file_content", download)
    with pytest.raises(GitHubClientError, match="did not match the monitored commit"):
        client.fetch_workflows(REPO, ref=SHA_1, require_pinned=True)
    download.assert_not_called()

    item["download_url"] = item["download_url"].replace("/main/", f"/{SHA_1}/")
    assert client.fetch_workflows(REPO, ref=SHA_1, require_pinned=True) == [(".github/workflows/check.yml", CLEAN)]
    assert request.call_args.kwargs["params"] == {"ref": SHA_1}
