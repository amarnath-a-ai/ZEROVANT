import pytest
import yaml

from app.parser import load_workflows
from app.rules.boundary_evidence import artifact_boundary_evidence, command_record_evidence


def _workflow(name, trigger, steps, permissions=None):
    root = {"name": name, "on": trigger, "jobs": {"test": {"runs-on": "ubuntu-latest", "steps": steps}}}
    if permissions is not None:
        root["permissions"] = permissions
    [parsed] = load_workflows(yaml.safe_dump(root, sort_keys=False), file_path=f"{name}.yml")
    assert parsed.is_valid
    return parsed.workflow


@pytest.mark.parametrize(
    ("channel", "value", "reset", "consumer", "expected"),
    [
        ("GITHUB_ENV", "$INPUT", False, "eval", True),
        ("GITHUB_OUTPUT", "$INPUT", False, "eval", True),
        ("GITHUB_ENV", "$INPUT", True, "eval", False),
        ("GITHUB_OUTPUT", "$INPUT", True, "eval", False),
        ("GITHUB_OUTPUT", "sample", False, "eval", False),
        ("GITHUB_OUTPUT", "$INPUT", False, "echo", False),
    ],
)
def test_sibling_record_evidence(channel, value, reset, consumer, expected):
    writer = f'echo "TARGET=sample" >> "${channel}"\necho "TEXT={value}" | tee -a "${channel}"'
    if reset:
        writer += f'\necho "TARGET=sample" >> "${channel}"'
    source = {"id": "writer", "env": {"INPUT": "${{ github.event.issue.body }}"}, "run": writer}
    sink = {"run": f'{consumer} "$TARGET"'}
    if channel == "GITHUB_OUTPUT":
        sink["env"] = {"TARGET": "${{ steps.writer.outputs.TARGET }}"}
    result = command_record_evidence(_workflow("source", "issues", [source, sink]))
    assert bool(result) is expected
    if expected:
        assert result[0].channel == channel
        assert result[0].source_line < result[0].sink_line


@pytest.mark.parametrize("control", [None, "readonly", "fixed-ref", "different-name", "trusted", "guard", "missing"])
def test_artifact_boundary_requires_matching_link_and_privilege(control):
    upload = {"uses": "actions/upload-artifact@v4", "with": {"name": "metadata", "path": "data.txt"}}
    producer = _workflow("Build", "push" if control == "trusted" else "pull_request", [upload])
    download = {"uses": "actions/download-artifact@v5", "with": {
        "name": "other" if control == "different-name" else "metadata", "path": "download",
        "run-id": "${{ github.event.workflow_run.id }}", "github-token": "${{ github.token }}",
    }}
    read = {"id": "metadata", "run": 'echo "branch=$(cat download/data.txt)" >> "$GITHUB_OUTPUT"'}
    checkout = {"uses": "actions/checkout@v4", "with": {
        "ref": "main" if control == "fixed-ref" else "${{ steps.metadata.outputs.branch }}",
    }}
    if control == "guard":
        checkout["if"] = "github.event.workflow_run.head_repository.full_name == github.repository"
    consumer = _workflow(
        "Deploy", {"workflow_run": {"workflows": ["Build"], "types": ["completed"]}},
        [download, read, checkout], {"contents": "read" if control == "readonly" else "write"},
    )
    result = artifact_boundary_evidence([consumer] if control == "missing" else [producer, consumer])
    assert bool(result) is (control is None)
    if result:
        assert result[0].source_line < result[0].sink_line
