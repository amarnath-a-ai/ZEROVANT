"""Independent context cases for narrowly scoped precision fixes."""

import pytest

from app.parser import load_workflows
from app.rules.r_oidc_write_untrusted import OidcWriteUntrustedRule
from app.rules.r_permissions_overbroad_job import PermissionsOverbroadJobRule
from app.rules.r_workflow_run_untrusted_artifact import WorkflowRunUntrustedArtifactRule


def model(source: str):
    result = load_workflows(source, file_path="holdout.yml")[0]
    assert result.is_valid
    return result.workflow


@pytest.mark.parametrize("condition", [
    "startsWith(github.ref, 'refs/tags/')",
    "needs.check.outputs.result == 'success' && startsWith(github.ref, 'refs/tags/')",
    "github.event_name == 'push'",
])
def test_oidc_push_only_job_excludes_pull_request(condition):
    workflow = model(f"""
name: Release
on: [push, pull_request]
jobs:
  release:
    if: {condition}
    runs-on: ubuntu-latest
    permissions:
      id-token: write
    steps:
      - run: echo publish
""")
    assert OidcWriteUntrustedRule().evaluate(workflow) == []


@pytest.mark.parametrize("condition", [
    "startsWith(github.ref, 'refs/tags/') || github.event_name == 'pull_request'",
    "github.event_name == 'pull_request'",
    "${{ !startsWith(github.ref, 'refs/tags/') }}",
])
def test_oidc_guard_must_not_admit_untrusted_event(condition):
    workflow = model(f"""
name: Release
on: [push, pull_request]
jobs:
  release:
    if: {condition}
    runs-on: ubuntu-latest
    permissions:
      id-token: write
    steps:
      - run: echo publish
""")
    assert len(OidcWriteUntrustedRule().evaluate(workflow)) == 1


@pytest.mark.parametrize("permissions, expected", [
    ("id-token: write", 0),
    ("id-token: write\n      contents: write", 1),
])
def test_oidc_minting_is_not_repository_write_permission(permissions, expected):
    workflow = model(f"""
name: Cloud check
on: push
jobs:
  inspect:
    runs-on: ubuntu-latest
    permissions:
      {permissions}
    steps:
      - run: echo read-only
""")
    assert len(PermissionsOverbroadJobRule().evaluate(workflow)) == expected


@pytest.mark.parametrize("command, expected", [
    (None, 0),
    ("ls out", 0),
    ("bash ./out/apply.sh", 1),
    ("ls out; bash ./out/apply.sh", 1),
])
def test_artifact_download_requires_possible_consumption(command, expected):
    consumer = f"\n      - run: {command}" if command else ""
    workflow = model(f"""
name: Workflow run
on: workflow_run
jobs:
  process:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/download-artifact@0123456789abcdef0123456789abcdef01234567
        with:
          name: out{consumer}
""")
    assert len(WorkflowRunUntrustedArtifactRule().evaluate(workflow)) == expected
