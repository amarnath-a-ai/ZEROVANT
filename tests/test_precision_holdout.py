"""Separate author-labelled holdout for the contextual precision changes."""

from pathlib import Path

import pytest

from app.parser import load_workflows
from app.rules import default_registry

HOLDOUT = Path(__file__).parent / "fixtures" / "precision_holdout"


@pytest.mark.parametrize(("filename", "rule_id", "expected"), [
    ("tag_only_release.yml", "oidc-write-untrusted", False),
    ("untrusted_oidc_or.yml", "oidc-write-untrusted", True),
    ("artifact_inspection.yml", "workflow-run-untrusted-artifact", False),
    ("artifact_consumption.yml", "workflow-run-untrusted-artifact", True),
    ("scoped_job_write.yml", "permissions-overbroad-job", True),
    ("tag_only_release.yml", "permissions-overbroad-job", False),
])
def test_context_holdout(filename, rule_id, expected):
    parsed = load_workflows(HOLDOUT / filename)
    assert len(parsed) == 1 and parsed[0].is_valid
    found = {finding.rule_id for finding in default_registry.run_all(parsed[0].workflow)}
    assert (rule_id in found) is expected
