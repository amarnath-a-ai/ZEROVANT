"""Author-labelled development cases. YAML is parsed, never executed."""

import pytest
import yaml

from app.parser import load_workflows
from app.rules import default_registry


def findings(steps, *, extra_jobs=None):
    jobs = {"producer": {"runs-on": "ubuntu-latest", "steps": steps}}
    jobs.update(extra_jobs or {})
    source = yaml.safe_dump({"on": "pull_request", "jobs": jobs}, sort_keys=False)
    parsed = load_workflows(source, file_path="flow.yml")[0]
    assert parsed.is_valid
    return default_registry.get_rule("R004").evaluate(parsed.workflow)


@pytest.mark.parametrize("channel,reference", [
    ("GITHUB_ENV", "env.TEXT"), ("GITHUB_OUTPUT", "steps.first.outputs.TEXT"),
])
@pytest.mark.parametrize("source,expected", [
    ("${{ github.event.issue.title }}", True),
    ("${{ github.event.issue.number }}", False),
    ("literal", False),
])
def test_command_file_provenance(channel, reference, source, expected):
    result = findings([
        {"id": "first", "env": {"INPUT": source}, "run": f'echo "TEXT=$INPUT" >> "${channel}"'},
        {"name": "sink", "run": "echo '${{ " + reference + " }}'"},
    ])
    assert bool(result) is expected


@pytest.mark.parametrize("sink,expected", [
    ('echo "$TEXT"', False), ('eval "$TEXT"', True), ('bash -c "$TEXT"', True),
    ("echo '${TEXT}'", False),
])
def test_data_vs_execution(sink, expected):
    assert bool(findings([{"env": {"TEXT": "${{ github.event.issue.title }}"}, "run": sink}])) is expected


def test_step_override_and_disabled_producer():
    writer = {"env": {"INPUT": "${{ github.event.issue.title }}"}, "run": 'echo "TEXT=$INPUT" >> $GITHUB_ENV'}
    assert not findings([writer, {"env": {"TEXT": "safe"}, "run": "echo '${{ env.TEXT }}'"}])
    assert not findings([writer | {"if": "false"}, {"run": "echo '${{ env.TEXT }}'"}])


def test_outputs_not_visible_to_earlier_steps_or_other_jobs():
    writer = {"id": "first", "env": {"INPUT": "${{ github.event.issue.title }}"}, "run": 'echo "TEXT=$INPUT" >> $GITHUB_OUTPUT'}
    assert not findings([{"run": "echo '${{ steps.first.outputs.TEXT }}'"}, writer])
    assert not findings([writer], extra_jobs={"other": {"runs-on": "ubuntu-latest", "steps": [{"run": "echo '${{ steps.first.outputs.TEXT }}'"}]}})


@pytest.mark.parametrize("action,route,expected", [
    ("octokit/request-action@v3", "GET /repos/{owner}/{repo}/pulls/{number}", True),
    ("unrelated/request-action@v3", "GET /repos/{owner}/{repo}/pulls/{number}", False),
    ("octokit/request-action/subpath@v3", "GET /repos/{owner}/{repo}/pulls/{number}", False),
    ("octokit/request-action@v3", "POST /repos/{owner}/{repo}/pulls", False),
])
def test_action_summary_identity_and_route(action, route, expected):
    result = findings([
        {"id": "request", "uses": action, "with": {"route": route}},
        {"id": "extract", "env": {"DATA": "${{ steps.request.outputs.data }}"},
         "run": '''echo "TEXT=$(echo "$DATA" | jq -r '.head.ref')" >> "$GITHUB_OUTPUT"'''},
        {"run": "echo '${{ steps.extract.outputs.TEXT }}'"},
    ])
    assert bool(result) is expected


def test_numeric_projection_is_not_arbitrary_string():
    assert not findings([
        {"id": "request", "uses": "octokit/request-action@v3", "with": {"route": "GET /repos/o/r/pulls/1"}},
        {"id": "extract", "env": {"DATA": "${{ steps.request.outputs.data }}"},
         "run": '''echo "TEXT=$(echo "$DATA" | jq -r '.number')" >> "$GITHUB_OUTPUT"'''},
        {"run": "echo '${{ steps.extract.outputs.TEXT }}'"},
    ])


def test_file_transfer_is_symbolic_and_literal():
    assert findings([
        {"run": '''gh pr view 1 --json files -q '.files[].path' > changed.txt
FILES=$(cat changed.txt | tr '\\n' ' ')
echo "TEXT=$FILES" >> $GITHUB_ENV'''},
        {"run": "echo '${{ env.TEXT }}'"},
    ])
    assert not findings([
        {"run": 'FILES=$(cat unknown.txt)\necho "TEXT=$FILES" >> $GITHUB_ENV'},
        {"run": "echo '${{ env.TEXT }}'"},
    ])


@pytest.mark.parametrize("needs,expected", [("producer", True), (None, False)])
def test_declared_job_dependency(needs, expected):
    producer = {"runs-on": "ubuntu-latest", "outputs": {"message": "${{ steps.write.outputs.TEXT }}"},
                "steps": [{"id": "write", "env": {"INPUT": "${{ github.event.issue.title }}"},
                           "run": 'echo "TEXT=$INPUT" >> $GITHUB_OUTPUT'}]}
    consumer = {"runs-on": "ubuntu-latest", "steps": [{"run": "echo '${{ needs.producer.outputs.message }}'"}]}
    if needs:
        consumer["needs"] = needs
    source = yaml.safe_dump({"on": "issues", "jobs": {"consumer": consumer, "producer": producer}})
    workflow = load_workflows(source, file_path="jobs.yml")[0].workflow
    assert bool(default_registry.get_rule("R004").evaluate(workflow)) is expected


def test_literal_single_quote_does_not_expand_shell_variable():
    assert not findings([
        {"env": {"INPUT": "${{ github.event.issue.title }}"}, "run": "echo 'TEXT=$INPUT' >> $GITHUB_ENV"},
        {"run": "echo '${{ env.TEXT }}'"},
    ])


def test_event_guard_does_not_erase_possible_flow():
    source = """
on: pull_request_target
jobs:
  check:
    if: github.event_name == 'pull_request_target'
    runs-on: ubuntu-latest
    steps:
      - env:
          INPUT: ${{ github.event.issue.title }}
        run: echo "TEXT=$INPUT" >> $GITHUB_ENV
      - run: echo '${{ env.TEXT }}'
"""
    workflow = load_workflows(source, file_path="guard.yml")[0].workflow
    assert default_registry.get_rule("R004").evaluate(workflow)


def test_nested_projection_is_bounded_without_erasing_direct_detection():
    nested = "env.DATA"
    for _ in range(1200):
        nested = "fromJSON(" + nested + ").title"
    result = findings([
        {"run": "echo '${{ " + nested + " }}'"},
        {"run": "echo '${{ github.event.issue.title }}'"},
    ])
    assert len(result) == 1
