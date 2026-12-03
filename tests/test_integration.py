"""End-to-end workflow analysis and persistence checks."""

import pytest

from app import create_app
from app.ingest import GitHubClient
from app.rules import ALL_RULES

CLEAN_WORKFLOW = """name: CI
on: push
permissions: read-all
jobs:
  verify:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      - run: echo checked
"""


@pytest.mark.parametrize("source", ["local", "github"])
@pytest.mark.parametrize("inputs", [[], ["jobs: ["], [CLEAN_WORKFLOW, "jobs: ["]])
def test_incomplete_sources_do_not_store_clean_scans(tmp_path, monkeypatch, source, inputs):
    client = create_app("testing", {"ALLOW_LOCAL_PATH": True, "LOCAL_SCAN_ROOT": str(tmp_path)}).test_client()
    files = [(f"ci-{index}.yml", content) for index, content in enumerate(inputs)]
    if source == "local":
        for name, content in files:
            (tmp_path / name).write_text(content, encoding="utf-8")
        payload = {"local_path": str(tmp_path)}
    else:
        monkeypatch.setattr(GitHubClient, "fetch_workflows", lambda *_args, **_kwargs: files)
        payload = {"repo_url": "https://github.com/example/project"}
    assert client.post("/api/scan", json=payload).status_code == 422
    stats = client.get("/api/stats").json
    assert stats["total_scans"] == stats["total_repos"] == 0


def test_local_api_scans_authenticated_github_input(client, monkeypatch):
    monkeypatch.setenv("GITHUB_TOKEN", "synthetic-test-credential")

    def fetch(self, repo_url, **_kwargs):
        assert self.session.headers["Authorization"] == "Bearer synthetic-test-credential"
        assert repo_url == "https://github.com/example/private-project"
        return [("ci.yml", CLEAN_WORKFLOW)]

    monkeypatch.setattr(GitHubClient, "fetch_workflows", fetch)
    response = client.post("/api/scan", json={"repo_url": "https://github.com/example/private-project"})
    assert response.status_code == 201
    stored = client.get(f"/api/scans/{response.json['scan_id']}")
    assert stored.json["finding_count"] == 0
    assert "synthetic-test-credential" not in stored.get_data(as_text=True)

def test_system_integration_smoke():
    """Verify core components interface correctly without runtime error."""
    assert len(ALL_RULES) >= 10


def test_pasted_scan_persists_across_application_restart(tmp_path):
    database = tmp_path / "durable-scan.db"
    config = {"DATABASE_PATH": str(database), "ZEROVANT_MODE": "local"}
    content = """name: CI
on: push
permissions: read-all
jobs:
  verify:
    runs-on: ubuntu-latest
    steps:
      - run: echo checked
"""
    first = create_app("testing", config).test_client()
    invalid = first.post("/api/scan", json={"yaml": "jobs: ["})
    assert invalid.status_code == 422
    assert first.get("/api/stats").json["total_scans"] == 0

    result = first.post("/api/scan", json={"yaml": content})
    assert result.status_code == 201
    assert database.is_file()
    scan_id = result.json["scan_id"]
    before = first.get(f"/api/scans/{scan_id}").json
    assert [finding["rule_id"] for finding in before["findings"]] == ["missing-timeout"]

    restarted = create_app("testing", config).test_client()
    assert restarted.get(f"/api/scans/{scan_id}").json == before
    history = restarted.get(f"/api/repos/{before['repo_id']}/history").json["history"]
    assert [row["scan_id"] for row in history] == [scan_id]

