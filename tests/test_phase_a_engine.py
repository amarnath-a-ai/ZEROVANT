"""Security regressions and author-labelled positive/negative enhancement cases."""
import base64
import json
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import quote

import pytest
import yaml

from app import create_app
from app.action_scan import ActionConfig, audit, markdown_summary, sarif_report
from app.analysis import analyze_workflows
from app.parser import load_workflows
from app.rules.base import redact_report, redact_secret_value
from app.secret_scan import CURRENT, secret_scope
from benchmark.phase_a_cases import cases, document
from cli import main as cli_main


@pytest.mark.parametrize("case", cases(), ids=lambda c: c["id"])
def test_enhancement_label(case):
    parsed = load_workflows(case["source"], file_path="panel.yml")[0]
    assert parsed.is_valid
    findings, _, _ = analyze_workflows([parsed.workflow])
    assert any(f.rule_id == case["rule"] for f in findings) == case["expected"], case["rationale"]


def test_secrets_redacted_across_existing_interfaces(tmp_path, capsys):
    sentinel = "SyntheticOnly_credential+A/42!"
    encoded = base64.b64encode(sentinel.encode()).decode()
    source = document(env={"DATABASE_PASSWORD": sentinel}, steps=[
        {"name": sentinel + " " + encoded + " " + quote(sentinel, safe=""),
         "run": "echo ${{ github.event.issue.title }}"},
    ])
    p = tmp_path / "input.yml"
    p.write_text(source, encoding="utf-8")
    for fmt in ("json", "table", "sarif"):
        assert cli_main(["scan", str(p), "--format", fmt, "--chains", "--explain"]) == 0
        text = capsys.readouterr().out
        assert sentinel not in text and encoded not in text and quote(sentinel, safe="") not in text
    app = create_app("testing", {"DATABASE_PATH": str(tmp_path / "scans.db")})
    client = app.test_client()
    response = client.post("/api/scan", json={"yaml": source})
    assert response.status_code == 201
    result = client.get("/api/scans/" + response.json["scan_id"])
    assert sentinel not in result.text and encoded not in result.text
    assert sentinel.encode() not in (tmp_path / "scans.db").read_bytes()
    action = audit(ActionConfig("example/fixture", "a"*40, "push", "1", "1", (".github", "workflows"), None, None, False), [(".github/workflows/input.yml", source)])
    for output in (json.dumps(action), markdown_summary(action), json.dumps(sarif_report(action))):
        assert sentinel not in output and encoded not in output
    assert CURRENT.get() == ()


def test_context_isolation_and_exception_cleanup():
    a = load_workflows(document(env={"API_TOKEN": "SyntheticOnly_alpha_42"}), file_path="a.yml")[0].workflow
    b = load_workflows(document(env={"API_TOKEN": "SyntheticOnly_beta_42"}), file_path="b.yml")[0].workflow
    def task(model, own, other):
        with secret_scope([model]):
            assert own not in redact_secret_value(own)
            assert redact_secret_value(other) == other
        assert CURRENT.get() == ()
    with ThreadPoolExecutor(max_workers=2) as pool:
        list(pool.map(lambda args: task(*args), [(a, "SyntheticOnly_alpha_42", "SyntheticOnly_beta_42"),
                                                (b, "SyntheticOnly_beta_42", "SyntheticOnly_alpha_42")]))
    with pytest.raises(RuntimeError), secret_scope([a]):
        raise RuntimeError("controlled")
    assert CURRENT.get() == ()


def test_nested_report_and_terminal_controls():
    source = document(env={"API_TOKEN": "SyntheticOnly_nested_42"})
    model = load_workflows(source, file_path="nested.yml")[0].workflow
    with secret_scope([model]):
        report = redact_report({"SyntheticOnly_nested_42": [{"evidence": "SyntheticOnly_nested_42\x1b[31m"}]})
    text = json.dumps(report)
    assert "SyntheticOnly_nested_42" not in text and "\x1b" not in text


@pytest.mark.parametrize("shell", ["pwsh", "python", "cmd", "custom {0}"])
def test_shell_specific_commands_are_not_assumed_posix(shell):
    data = yaml.safe_load(document(command="curl -k https://example.invalid\nchmod 777 ."))
    data["jobs"]["check"]["steps"][0]["shell"] = shell
    model = load_workflows(yaml.safe_dump(data), file_path="shell.yml")[0].workflow
    findings, _, _ = analyze_workflows([model])
    assert not {f.rule_id for f in findings} & {"insecure-tls", "world-writable-permissions"}


def test_heredoc_is_deferred_not_treated_as_executed_commands():
    model = load_workflows(document(command="cat <<'DOC'\ncurl -k https://example.invalid\nchmod 777 .\nDOC"), file_path="doc.yml")[0].workflow
    findings, _, _ = analyze_workflows([model])
    assert not {f.rule_id for f in findings} & {"insecure-tls", "world-writable-permissions"}


def test_shared_schema_and_existing_projections():
    from pathlib import Path

    import jsonschema

    from app.reporting import build_result
    model = load_workflows(document(command="curl -k https://example.invalid/file | bash"), file_path="case.yml")[0].workflow
    findings, chains, scores = analyze_workflows([model])
    schema = json.loads(Path("app/data/result_schema_v1.json").read_text(encoding="utf-8"))
    jsonschema.Draft202012Validator.check_schema(schema)
    for minimal in (False, True):
        result = build_result(findings, chains, scores, repository="example/project", commit_sha="a"*40, minimal=minimal)
        jsonschema.validate(result, schema)
        assert result["scoring"]["repo_score"] == scores.repo_score
        assert result["attack_paths_hypothetical"]
        if minimal:
            assert all("evidence" not in row for row in result["findings"])
    for repository in ("https://evil.invalid/x", "../evil", "owner/..", "owner/repo?token=value"):
        with pytest.raises(ValueError, match="Invalid repository"):
            build_result(findings, chains, scores, repository=repository)


def test_rule_failure_cannot_return_partial_results(caplog):
    from app.rules.base import BaseRule
    from app.rules.registry import RuleEvaluationError, RuleRegistry
    class Broken(BaseRule):
        id = "controlled-failure"
        def evaluate(self, workflow):
            raise ValueError("SyntheticOnly_must_not_appear")
    registry = RuleRegistry()
    registry.register(Broken)
    model = load_workflows(document(), file_path="failure.yml")[0].workflow
    with pytest.raises(RuleEvaluationError) as error:
        registry.run_all(model)
    assert "SyntheticOnly_must_not_appear" not in str(error.value) + caplog.text
    assert error.value.__suppress_context__


@pytest.mark.parametrize("command,expected", [
    ("curl https://example.invalid/install | bash", True),
    ("echo 'curl https://example.invalid/install | bash'", False),
    ("# curl https://example.invalid/install | bash", False),
    ("printf '%s' 'curl https://example.invalid/install | bash'", False),
])
def test_remote_execution_uses_command_context(command, expected):
    model = load_workflows(document(command=command), file_path="remote.yml")[0].workflow
    findings, _, _ = analyze_workflows([model])
    assert any(f.rule_id == "curl-pipe-shell" for f in findings) == expected


def test_multifile_chain_and_graph_identifiers_are_unique():
    from pathlib import Path

    from app.scoring.scorer import compute_scores
    source = Path("tests/fixtures/vulnerable/chain_pwn_request.yml").read_text(encoding="utf-8")
    workflows = [load_workflows(source, file_path=name)[0].workflow for name in ("a/ci.yml", "b/ci.yml", "c/ci.yml")]
    findings, chains, scores = analyze_workflows(workflows)
    assert len(chains) > 2
    assert len({c.id for c in chains}) == len(chains)
    all_nodes = [node["id"] for c in chains for node in c.nodes]
    assert len(set(all_nodes)) == len(all_nodes)
    ids = {f.id for f in findings}
    for chain in chains:
        assert set(chain.finding_ids) <= ids
        node_ids = {n["id"] for n in chain.nodes}
        assert all(e["source"] in node_ids and e["target"] in node_ids for e in chain.edges)
    duplicate = compute_scores(findings+findings, chains+chains, workflows)
    assert duplicate.repo_score == scores.repo_score
    assert duplicate.severity_distribution == scores.severity_distribution
    assert 0 <= scores.repo_score <= 100


def test_secret_scope_tracks_keys_after_jobs_without_assigning_to_last_job():
    model = load_workflows(document()+"extra: harmless\n", file_path="scope.yml")[0].workflow
    model.raw_content += "env_after: {API_TOKEN: SyntheticOnly_after_42}\n"
    from app.secret_scan import inspect_workflow
    assert all(o.job is None for o in inspect_workflow(model))


@pytest.mark.parametrize("script", [
    'access_token=os.getenv("TOKEN")', 'access_token_secret=os.environ["TOKEN"]',
    'consumer_secret=os.environ.get("TOKEN")', 'keychain_password="$(openssl rand -base64 20)"',
    'keychain_password=$(openssl rand -base64 20)',
])
def test_computed_or_environment_credentials_are_not_hardcoded(script):
    model = load_workflows(document(command=script), file_path="dynamic.yml")[0].workflow
    findings, _, _ = analyze_workflows([model])
    assert "R005" not in {f.rule_id for f in findings}


@pytest.mark.parametrize("command,env,expected", [
    ("echo 'GIT_SSL_NO_VERIFY=true'", {}, False),
    ("GIT_SSL_NO_VERIFY=true git fetch", {}, True),
    ("GIT_SSL_NO_VERIFY=false git fetch", {"GIT_SSL_NO_VERIFY": "true"}, False),
    ("curl -k https://example.invalid", {}, True),
])
def test_tls_assignments_only_affect_command_environment(command, env, expected):
    model = load_workflows(document(env=env, steps=[{"run": command}]), file_path="tls.yml")[0].workflow
    findings, _, _ = analyze_workflows([model])
    assert any(f.rule_id == "insecure-tls" for f in findings) is expected


def test_provider_shaped_secret_reference_is_not_a_literal():
    model = load_workflows(document(env={"TOKEN": "${{ secrets.ghp_SyntheticOnlyIdentifier42 }}"}), file_path="reference.yml")[0].workflow
    findings, _, _ = analyze_workflows([model])
    assert "R005" not in {f.rule_id for f in findings}

def test_credential_observation_limit_fails_closed():
    model = load_workflows(document(command="echo checked"), file_path="bounded.yml")[0].workflow
    model.raw_content += "\n" + "\n".join(f"TOKEN: SyntheticOnly_{i}_value" for i in range(1025))
    with pytest.raises(ValueError, match="bounded observation limit"):
        analyze_workflows([model])
    assert CURRENT.get() == ()

def test_large_adversarial_literals_are_bounded_and_not_executed():
    model = load_workflows(document(command="echo " + "A" * 30000), file_path="large.yml")[0].workflow
    findings, chains, scores = analyze_workflows([model])
    assert not findings and not chains and scores.repo_score == 0
