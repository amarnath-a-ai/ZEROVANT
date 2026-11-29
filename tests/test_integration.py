"""End-to-end workflow analysis and persistence checks."""

from app import create_app
from app.rules import ALL_RULES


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

