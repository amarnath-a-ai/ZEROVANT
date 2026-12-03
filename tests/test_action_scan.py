"""Local entrypoint, immutable GitHub object fixtures, and shared scanner parity."""

import base64
import hashlib
import json
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

from app import create_app
from app.action_scan import ActionConfig, ActionInputError, CommitWorkflows, main
from app.ingest.github_client import GitHubClient, GitHubNetworkError, GitHubRateLimitError
from benchmark.phase_a_cases import cases as enhancement_cases
from cli import main as cli_main

ROOT = Path(__file__).resolve().parents[1]
COMMIT = "a" * 40
SAFE = """name: Verification
on: push
permissions: read-all
jobs:
  check:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      - run: echo checked
"""
FINDING = SAFE.replace("    timeout-minutes: 5\n", "")


@pytest.fixture
def runner(tmp_path, monkeypatch):
    # The name and command emulate repository-controlled strings.
    token = "controlled-runner-token-only"
    monkeypatch.setenv("GITHUB_TOKEN", token)
    return {
        "GITHUB_REPOSITORY": "example/audit-demo", "GITHUB_SHA": COMMIT,
        "GITHUB_EVENT_NAME": "push", "GITHUB_RUN_ID": "1234", "GITHUB_RUN_ATTEMPT": "2",
        "GITHUB_SERVER_URL": "https://github.com", "GITHUB_TOKEN": token,
        "GITHUB_OUTPUT": str(tmp_path / "outputs"), "GITHUB_STEP_SUMMARY": str(tmp_path / "summary"),
    }


def fixture_api(monkeypatch, runner, files, *, extension=".github/workflows", alter=None):
    calls = []
    objects = {}
    sha = "b" * 40
    for part_index, part in enumerate(extension.split("/"), 3):
        child = str(part_index) * 40
        objects[f"trees/{sha}"] = {"sha": sha, "truncated": False, "tree": [
            {"path": part, "type": "tree", "mode": "040000", "sha": child},
        ]}
        sha = child
    objects[f"commits/{COMMIT}"] = {"sha": COMMIT, "tree": {"sha": "b" * 40}}
    tree = []
    for name, content in files.items():
        body = content.encode()
        digest = hashlib.sha1(f"blob {len(body)}\0".encode() + body, usedforsecurity=False).hexdigest()
        tree.append({"path": name, "type": "blob", "mode": "100644", "size": len(body), "sha": digest})
        objects[f"blobs/{digest}"] = {"sha": digest, "size": len(body), "encoding": "base64",
                                      "content": base64.b64encode(body).decode()}
    objects[f"trees/{sha}"] = {"sha": sha, "truncated": False, "tree": tree}
    if alter:
        alter(objects, tree)

    def request(client, url, params, deadline):
        calls.append(url)
        prefix = "https://api.github.com/repos/example/audit-demo/git/"
        assert url.startswith(prefix) and not params and deadline > 0
        assert client.session.headers["Authorization"] == "Bearer " + runner["GITHUB_TOKEN"]
        payload = objects[url.removeprefix(prefix)]
        return SimpleNamespace(status_code=200, json=lambda: payload)

    monkeypatch.setattr(GitHubClient, "_make_request", request)
    return calls


def test_metadata_has_pinned_dependencies_and_keeps_input_out_of_shell():
    action = yaml.safe_load((ROOT / "action.yml").read_text(encoding="utf-8"))
    assert action["runs"]["using"] == "composite"
    steps = action["runs"]["steps"]
    assert [step["uses"] for step in steps if "uses" in step] == [
        "actions/setup-python@a26af69be951a213d495a4c3e4e4022e16d87065",
    ]
    assert all("${{" not in step.get("run", "") for step in steps)
    assert "actions/checkout" not in str(action) and "upload-artifact" not in str(action)
    scan = steps[-1]
    assert scan["env"]["ZEROVANT_SCAN_TARGET"] == "${{ inputs.target }}"
    assert scan["env"]["GITHUB_TOKEN"] == "${{ github.token }}"
    assert "timeout 120s" in scan["run"] and "python\" -I" in scan["run"]
    assert "--require-hashes" in steps[-2]["run"] and "--only-binary=:all:" in steps[-2]["run"]


@pytest.mark.parametrize(("key", "value"), [
    ("GITHUB_EVENT_NAME", "pull_request_target"), ("GITHUB_EVENT_NAME", "workflow_run"),
    ("GITHUB_SHA", "latest"), ("GITHUB_SHA", "0" * 40), ("GITHUB_REPOSITORY", "example/../other"),
    ("GITHUB_RUN_ID", "123\ninvalid=true"), ("GITHUB_SERVER_URL", "https://example.invalid"),
    ("ZEROVANT_SCAN_TARGET", "../elsewhere"), ("ZEROVANT_SCAN_TARGET", "audit/$(something)"),
    ("ZEROVANT_SCAN_TARGET", "https://example.invalid/workflows"), ("ZEROVANT_SCAN_TARGET", "audit\\bad"),
    ("ZEROVANT_MAX_RISK", "NaN"), ("ZEROVANT_MAX_RISK", "101"), ("ZEROVANT_MAX_RISK", "1e2"),
    ("ZEROVANT_FAIL_ON_THRESHOLD", "yes"), ("ZEROVANT_FAIL_ON_THRESHOLD", "true"),
    ("ZEROVANT_FAIL_ON_SEVERITY", "URGENT"),
])
def test_invalid_context_and_inputs_fail_without_network(runner, tmp_path, monkeypatch, key, value):
    monkeypatch.setattr(GitHubClient, "_make_request", lambda *_a, **_kw: pytest.fail("Unexpected API call"))
    out = tmp_path / "reports"
    assert main([str(out)], runner | {key: value}) == 2
    assert not out.exists()


@pytest.mark.parametrize("event", ["push", "pull_request", "workflow_dispatch", "schedule"])
def test_report_matches_exact_caller_commit_and_never_uses_fork_head(runner, tmp_path, monkeypatch, event, capsys):
    out = tmp_path / "reports"
    calls = fixture_api(monkeypatch, runner, {"ci.yml": FINDING.replace("echo checked", runner["GITHUB_TOKEN"])},
                        extension="security/files")
    event_file = tmp_path / "event.json"
    event_file.write_text(json.dumps({
        "pull_request": {"head": {"sha": "e" * 40, "repo": {"full_name": "untrusted/fork"}}},
    }), encoding="utf-8")
    env = runner | {"GITHUB_EVENT_NAME": event, "GITHUB_EVENT_PATH": str(event_file),
                    "ZEROVANT_SCAN_TARGET": "security/files/ci.yml"}
    assert main([str(out)], env) == 0
    assert len(calls) == 5 and calls[0].endswith("/commits/" + COMMIT)
    assert all("untrusted" not in call and "e" * 40 not in call for call in calls)
    report = json.loads((out / "zerovant.json").read_text())
    assert report["provenance"] == {"repository": "example/audit-demo", "commit_sha": COMMIT, "event": event,
                                    "run_id": "1234", "run_attempt": "2"}
    assert report["workflows"] == 1 and len(report["findings"]) == 1
    assert report["findings"][0]["file"] == "security/files/ci.yml"
    assert "evidence" not in report["findings"][0]
    summary = (out / "zerovant.md").read_text(encoding="utf-8")
    assert "**18.00/100**" in summary and "lower is safer" in summary
    assert summary == Path(runner["GITHUB_STEP_SUMMARY"]).read_text(encoding="utf-8")
    sarif = json.loads((out / "zerovant.sarif").read_text())
    assert sarif["version"] == "2.1.0"
    assert sarif["runs"][0]["versionControlProvenance"][0]["revisionId"] == COMMIT
    outputs = Path(runner["GITHUB_OUTPUT"]).read_text(encoding="utf-8")
    assert "json-report=" in outputs and "sarif-report=" in outputs and "status=passed" in outputs
    assert all(runner["GITHUB_TOKEN"] not in path.read_text(encoding="utf-8") for path in out.iterdir())
    assert runner["GITHUB_TOKEN"] not in (capsys.readouterr().err + outputs)


@pytest.mark.parametrize(("risk", "severity", "fail", "code", "state"), [
    ("17.99", "", "true", 1, "threshold_exceeded"), ("18", "", "true", 0, "passed"),
    ("17", "", "false", 0, "threshold_exceeded"), ("", "LOW", "true", 1, "threshold_exceeded"),
    ("", "HIGH", "true", 0, "passed"), ("80", "LOW", "true", 1, "threshold_exceeded"),
])
def test_policy_thresholds_and_exit_codes(runner, tmp_path, monkeypatch, risk, severity, fail, code, state):
    fixture_api(monkeypatch, runner, {"ci.yml": FINDING})
    out = tmp_path / "reports"
    assert main([str(out)], runner | {
        "ZEROVANT_MAX_RISK": risk, "ZEROVANT_FAIL_ON_SEVERITY": severity, "ZEROVANT_FAIL_ON_THRESHOLD": fail,
    }) == code
    data = json.loads((out / "zerovant.json").read_text())
    assert data["policy"]["status"] == state and data["policy"]["enforce"] == (fail == "true")


@pytest.mark.parametrize("files", [{}, {"empty.yml": ""}, {"no-jobs.yml": "on: push\njobs: {}"}, {"bad.yml": "name: ["},
                                   {"ok.yml": SAFE, "bad.yml": "jobs: ["}])
def test_absent_empty_malformed_or_partial_inputs_fail_closed(runner, tmp_path, monkeypatch, files):
    fixture_api(monkeypatch, runner, files)
    out = tmp_path / "reports"
    assert main([str(out)], runner) == 2
    assert not out.exists() and not Path(runner["GITHUB_OUTPUT"]).exists()


@pytest.mark.parametrize("failure", ["symlink", "large", "many", "wrong_sha", "digest", "truncated"])
def test_resource_and_object_integrity_limits(runner, tmp_path, monkeypatch, failure):
    def alter(objects, tree):
        if failure == "symlink":
            tree[0]["mode"] = "120000"
        elif failure == "large":
            tree[0]["size"] = 1024 * 1024 + 1
        elif failure == "many":
            tree.extend(tree[0] | {"path": f"extra-{i}.yaml"} for i in range(50))
        elif failure == "wrong_sha":
            objects[f"commits/{COMMIT}"]["sha"] = "f" * 40
        elif failure == "digest":
            body = SAFE.replace("echo checked", "echo changed").encode()
            objects[f"blobs/{tree[0]['sha']}"]["content"] = base64.b64encode(body).decode()
        else:
            objects["trees/" + "4" * 40]["truncated"] = True

    fixture_api(monkeypatch, runner, {"ci.yml": SAFE}, alter=alter)
    out = tmp_path / "reports"
    assert main([str(out)], runner) == 2 and not out.exists()


@pytest.mark.parametrize("exception", [GitHubNetworkError, GitHubRateLimitError])
def test_upstream_failure_withholds_artifacts_and_private_error(runner, tmp_path, monkeypatch, capsys, exception):
    def fail(_client, _url, _params, _deadline):
        raise exception(runner["GITHUB_TOKEN"])

    monkeypatch.setattr(GitHubClient, "_make_request", fail)
    assert main([str(tmp_path / "reports")], runner) == 2
    assert runner["GITHUB_TOKEN"] not in capsys.readouterr().err and not (tmp_path / "reports").exists()


def test_duplicate_paths_fail_and_existing_report_destination_cannot_be_overwritten(runner, tmp_path, monkeypatch):
    calls = fixture_api(monkeypatch, runner, {"ci.yml": SAFE}, alter=lambda _objects, tree: tree.append(tree[0]))
    with GitHubClient(token=runner["GITHUB_TOKEN"]).session as session:
        client = GitHubClient(token=runner["GITHUB_TOKEN"], session=session)
        with pytest.raises(ActionInputError, match="duplicate"):
            CommitWorkflows(client, ActionConfig.from_env(runner)).read()
    assert len(calls) == 4
    fixture_api(monkeypatch, runner, {"ci.yml": SAFE})
    out = tmp_path / "already-there"
    out.mkdir()
    report = out / "zerovant.json"
    report.write_text("previous result", encoding="utf-8")
    assert main([str(out)], runner) == 2 and report.read_text() == "previous result"


PARITY_CORPUS = sorted(
    path for folder in ("safe", "vulnerable", "extension")
    for path in (ROOT / "tests" / "fixtures" / folder).rglob("*")
    if path.suffix in {".yml", ".yaml"}
)


@pytest.mark.parametrize("fixture", PARITY_CORPUS + enhancement_cases(), ids=lambda value: value.stem if isinstance(value, Path) else value["id"])
def test_cli_web_and_action_share_findings_and_scoring(runner, tmp_path, monkeypatch, capsys, fixture):
    source = fixture.read_text(encoding="utf-8") if isinstance(fixture, Path) else fixture["source"]
    name = fixture.name if isinstance(fixture, Path) else fixture["id"]
    invalid = name in {"edge_empty.yml", "edge_malformed.yml"}
    error_status = 400 if name == "edge_empty.yml" else 422
    path = tmp_path / "workflows"
    path.mkdir()
    (path / "ci.yml").write_text(source, encoding="utf-8")
    assert cli_main(["scan", str(path), "--format", "json", "--chains"]) == (2 if invalid else 0)
    output = capsys.readouterr().out
    cli = None if invalid else json.loads(output)
    if not invalid:
        assert cli_main(["scan", str(path), "--format", "json"]) == 0
        assert isinstance(json.loads(capsys.readouterr().out), list)

    app = create_app("testing", {"DATABASE_PATH": str(tmp_path / "scan.db")})
    with app.test_client() as browser:
        posted = browser.post("/api/scan", json={"yaml": source})
        assert posted.status_code == (error_status if invalid else 201)
        web = None if invalid else browser.get("/api/scans/" + posted.json["scan_id"]).json

    fixture_api(monkeypatch, runner, {"ci.yml": source})
    out = tmp_path / "reports"
    assert main([str(out)], runner) == (2 if invalid else 0)
    action = None if invalid else json.loads((out / "zerovant.json").read_text())
    if invalid:
        assert not (out / "zerovant.json").exists()

    origin = "https://platform.test"
    hosted = create_app("testing", {
        "ZEROVANT_MODE": "hosted", "PUBLIC_ORIGIN": origin,
        "HOSTED_DATA_DIR": str(tmp_path / "hosted"),
        "DATABASE_PATH": str(tmp_path / "unused.db"),
    })
    with hosted.test_client() as browser:
        response = browser.post("/api/guest/scan", base_url=origin,
                                headers={"Origin": origin}, json={"yaml": source})
        assert response.status_code == (error_status if invalid else 200)
        if invalid:
            return
        guest = response.json["scan"]
        assert browser.get("/api/scans/" + guest["id"], base_url=origin).status_code == 401

    # Source identifiers differ by adapter; semantic findings and scores must not.
    expected = sorted((f["rule_id"], f["severity"], f["line"]) for f in action["findings"])
    for item in (cli, web, guest):
        assert sorted((f["rule_id"], f["severity"], f.get("line", f.get("line_number")))
                      for f in item["findings"]) == expected
    assert web["repo_score"] == guest["repo_score"] == action["scoring"]["repo_score"] == cli["scoring"]["repo_score"]
    expected_chains = sorted((c["type"], c["score"]) for c in action["chains"])
    for item in (cli, web, guest):
        assert sorted((c["chain_type"], c["chain_score"]) for c in item["chains"]) == expected_chains
