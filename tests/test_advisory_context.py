"""Defensive checks over inert workflow strings based on advisory evidence."""

import pytest

from app.parser import load_workflows
from app.rules import default_registry


@pytest.mark.parametrize(("binding", "run", "expected"), [
    ("${{ toJson(github.event.commits[0].message) }}", 'echo "${{ env.MESSAGE }}"', True),
    ("${{ github.event.issue.title }}", 'echo "$MESSAGE"', False),
    ("${{ github.event.issue.number }}", 'echo "${{ env.MESSAGE }}"', False),
    ("literal", 'echo "${{ env.MESSAGE }}"', False),
    ("${{ github.event.issue.title == 'test' }}", 'echo "${{ env.MESSAGE }}"', False),
    ("literal", 'echo "${{ github.event.workflow_run.head_branch }}"', True),
])
def test_advisory_expression_context(binding, run, expected):
    source = f"""
on: workflow_run
jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - env:
          MESSAGE: {binding}
        run: {run}
"""
    parsed = load_workflows(source, file_path="context.yml")[0]
    assert parsed.is_valid
    assert bool(default_registry.get_rule("R004").evaluate(parsed.workflow)) is expected


@pytest.mark.parametrize(("event", "ref", "expected"), [
    ("pull_request_target", "refs/pull/${{ github.event.pull_request.number }}/merge", True),
    ("pull_request_target", "refs/heads/main", False),
    ("pull_request", "refs/pull/123/head", False),
])
def test_advisory_checkout_context(event, ref, expected):
    source = f"""
on: [pull_request, pull_request_target]
jobs:
  check:
    if: github.event_name == '{event}'
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v6
        with:
          ref: {ref}
"""
    parsed = load_workflows(source, file_path="checkout.yml")[0]
    assert parsed.is_valid
    assert bool(default_registry.get_rule("R003").evaluate(parsed.workflow)) is expected
