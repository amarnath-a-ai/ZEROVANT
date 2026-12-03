"""Local regressions for Phase 10 input and artifact controls."""

import json
from types import SimpleNamespace

import pytest

from app import create_app
from app.ingest.github_client import GitHubClient, GitHubClientError
from app.parser import load_workflows
from app.storage.repository import ScanRepository

WORKFLOW = """name: Verify
on: push
permissions: read-all
jobs:
  verify:
    runs-on: ubuntu-latest
    steps:
      - run: echo checked
"""


@pytest.mark.parametrize("source", [
    WORKFLOW + "  documented: unavailable\n",
    WORKFLOW.replace("      - run: echo checked", "      - checked"),
    WORKFLOW.replace("    runs-on:", "    runs-on: ubuntu-22.04\n    runs-on:"),
    "name: Empty catalog\non: push\njobs: {}\n",
])
def test_malformed_workflows_cannot_persist_partial_results(client, source):
    result = client.post("/api/scan", json={"yaml": source})
    assert result.status_code == 422
    assert client.get("/api/stats").json["total_scans"] == 0


def test_complete_workflow_fetch_requires_each_candidate(monkeypatch):
    upstream = SimpleNamespace(status_code=200, json=lambda: [
        {"name": "check.yml", "type": "file", "encoding": "base64", "content": "bmFtZTogQ2hlY2s="},
        {"name": "missing.yml", "type": "file", "download_url": None},
    ])
    service = GitHubClient()
    monkeypatch.setattr(service, "_make_request", lambda *args, **kwargs: upstream)
    with pytest.raises(GitHubClientError, match="all listed workflow content"):
        service.fetch_workflows("example/controlled")


def test_same_basename_in_workflow_catalog_has_unique_findings():
    from app.analysis import analyze_workflows

    workflows = [load_workflows(WORKFLOW, file_path=f"{root}/check.yml")[0].workflow for root in ("one", "two", "three")]
    findings, _, result = analyze_workflows(workflows)
    assert len(findings) == len({finding.id for finding in findings}) == 3
    assert len(result.finding_scores) == 3


def test_hosted_browser_routes_require_canonical_port(tmp_path):
    app = create_app("testing", {
        "ZEROVANT_MODE": "hosted", "PUBLIC_ORIGIN": "https://localhost:5086",
        "HOSTED_STORAGE": "sqlite", "HOSTED_DATABASE_URL": "", "HOSTED_DATA_DIR": str(tmp_path),
    })
    with app.test_client() as client:
        assert client.get("/guest", base_url="https://localhost:5086").status_code == 200
        assert client.get("/guest", base_url="https://localhost:5087").status_code == 400


def test_scan_storage_and_exports_redact_sensitive_display_fields(tmp_path, client, monkeypatch):
    placeholder = "gh" + "p_" + "samplevalue" * 3
    monkeypatch.setenv("ZEROVANT_GITHUB_APP_CLIENT_SECRET", placeholder)
    source = WORKFLOW.replace("    steps:", "    env:\n      API_TOKEN: " + placeholder + "\n    steps:")
    result = client.post("/api/scan", json={"yaml": source})
    assert result.status_code == 201
    path = "/api/scans/" + result.json["scan_id"]
    assert placeholder.encode() not in client.get(path).data
    assert placeholder.encode() not in client.get(path + "/export/json").data

    repo = ScanRepository(tmp_path / "privacy.db")
    source_id = repo.get_or_create_repo("controlled")
    scan = repo.save_scan(source_id, {"findings": [{"id": "one", "rule_id": "R005", "evidence": placeholder}]})
    assert placeholder not in json.dumps(repo.get_scan(scan))
