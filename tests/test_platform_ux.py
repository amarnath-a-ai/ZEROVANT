"""Platform navigation and report contracts."""

from app import create_app
from app.pipeline import run_scan
from app.storage.repository import ScanRepository
from app.storage.workflow_history import changed_workflows

YAML = """name: Check
on: [push]
permissions: {}
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - run: echo check
"""


def test_public_host_disables_operator_login(tmp_path, monkeypatch):
    config = {
        "ZEROVANT_MODE": "hosted", "HOSTED_STORAGE": "sqlite",
        "HOSTED_DATABASE_URL": "", "PUBLIC_ORIGIN": "https://platform.test",
        "HOSTED_DATA_DIR": str(tmp_path),
    }
    monkeypatch.delenv("ZEROVANT_HOSTED_AUTH", raising=False)
    app = create_app("production", config)
    base = {"base_url": "https://platform.test"}
    app.extensions["hosted_accounts"].add("local-owner", "test-only login passphrase")
    client = app.test_client()
    login = client.get("/login", **base)
    assert b"GitHub sign-in is unavailable" in login.data
    assert b"name=\"password\"" not in login.data
    assert client.post("/login", headers={"Origin": base["base_url"]},
                       data={"username": "local-owner", "password": "test-only login passphrase"}, **base).status_code == 405
    assert client.get("/workspace", **base).status_code == 303


def test_public_origin_rejects_explicit_operator_mode(tmp_path, monkeypatch):
    import pytest

    monkeypatch.setenv("ZEROVANT_HOSTED_AUTH", "operator")
    with pytest.raises(RuntimeError, match="requires a loopback HTTPS origin"):
        create_app("production", {
            "ZEROVANT_MODE": "hosted", "HOSTED_STORAGE": "sqlite",
            "HOSTED_DATABASE_URL": "", "PUBLIC_ORIGIN": "https://platform.test",
            "HOSTED_DATA_DIR": str(tmp_path),
        })


def test_workflow_changes_and_legacy_uncertainty():
    before = [{"file_path": path, "content_digest": digest} for path, digest in
              [("old.yml", "a"), ("same.yml", "b"), ("removed.yml", "c"), ("legacy.yml", None)]]
    after = [{"file_path": path, "content_digest": digest} for path, digest in
             [("new.yml", "a"), ("same.yml", "e"), ("added.yml", "d"), ("legacy.yml", "f")]]
    assert changed_workflows(before, after) == {
        "added": ["added.yml"], "removed": ["removed.yml"], "edited": ["same.yml"],
        "renamed": [{"from": "old.yml", "to": "new.yml"}], "unverified": ["legacy.yml"],
    }


def test_workflow_history_and_downloads(tmp_path):
    directory = tmp_path / "source"
    directory.mkdir()
    path = directory / "check.yml"
    path.write_text(YAML, encoding="utf-8")
    database = tmp_path / "scan.db"
    repo = ScanRepository(database)
    first = run_scan(directory, "local_directory", repository=repo)
    path.write_text(YAML.replace("    steps:", "    timeout-minutes: 10\n    steps:"), encoding="utf-8")
    second = run_scan(directory, "local_directory", repository=repo)
    path.write_text(YAML, encoding="utf-8")
    third = run_scan(directory, "local_directory", repository=repo)
    comparison = repo.compare_scans(second, third)
    assert len(comparison["recurring_findings"]) == 1
    assert comparison["workflow_changes"]["edited"]
    assert not repo.compare_scans(third, first)["recurring_findings"]

    client = create_app("testing", {"DATABASE_PATH": str(database)}).test_client()
    for suffix in ("json", "markdown", "sarif"):
        response = client.get(f"/api/scans/{third}/export/{suffix}")
        assert response.status_code == 200
        assert response.headers["Content-Disposition"].startswith("attachment;")
        assert response.headers["Cache-Control"] == "no-store"
        assert b"raw_content" not in response.data
        if suffix != "json":
            assert b"echo check" not in response.data
    assert client.get("/api/scans/missing/export/json").status_code == 404
