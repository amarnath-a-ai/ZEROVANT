"""Author-written holdouts derived from GitHub's least-privilege guidance.

Opaque code cannot establish permission necessity or publisher trust.
These cases are separate from the unchanged reference corpus.
"""

import pytest

from app.parser import load_workflows
from app.rules.r_excessive_permissions import ExcessivePermissionsRule
from app.rules.r_permissions_overbroad_job import PermissionsOverbroadJobRule


@pytest.mark.parametrize("operation", [
    "run: ./tools/synchronize.py",
    "uses: external-publisher/repository-sync@0123456789abcdef0123456789abcdef01234567",
])
def test_opaque_operations_retain_review_warning_without_claiming_read_only(operation):
    source = f"""
name: Synchronize
on: push
jobs:
  sync:
    runs-on: ubuntu-latest
    permissions:
      contents: write
      issues: write
    steps:
      - {operation}
"""
    parsed = load_workflows(source, file_path="independent-context.yml")[0]
    assert parsed.is_valid
    findings = PermissionsOverbroadJobRule().evaluate(parsed.workflow)
    assert len(findings) == 1
    assert "does not establish" in findings[0].evidence
    broad = ExcessivePermissionsRule().evaluate(parsed.workflow)
    assert len(broad) == 1
    assert "does not prove" in broad[0].evidence
