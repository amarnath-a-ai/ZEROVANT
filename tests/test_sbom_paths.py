import pytest
import yaml

from app.parser import load_workflows
from app.sbom_paths import check_sbom_paths


@pytest.mark.parametrize(
    ("output", "source", "between", "condition", "expected"),
    [
        ("reports/bom.json", "reports/other.json", False, "", True),
        ("reports/bom.json", "./reports/bom.json", False, "", False),
        ("reports/bom.json", "${{ github.workspace }}/reports/bom.json", False, "", False),
        ("reports/bom.json", "${{ steps.other.outputs.path }}", False, "", False),
        ("reports/bom.json", "reports/*.json", False, "", False),
        ("reports/bom.json", "../other.json", False, "", False),
        ("reports/bom.json", "reports/other.json", True, "", False),
        ("reports/bom.json", "reports/other.json", False, "success()", False),
        ("reports/bom.json", "Reports/BOM.json", False, "", False),
    ],
)
def test_sbom_path_advisory(output, source, between, condition, expected):
    producer = {
        "uses": "anchore/sbom-action@v0",
        "with": {"format": "spdx-json", "output-file": output},
    }
    consumer = {"uses": "actions/attest@v3", "with": {"sbom-path": source}}
    if condition:
        consumer["if"] = condition
    steps = [producer] + ([{"run": "echo check"}] if between else []) + [consumer]
    source = yaml.safe_dump({"on": "push", "jobs": {"build": {"runs-on": "ubuntu-latest", "steps": steps}}})
    [parsed] = load_workflows(source, file_path="build.yml")
    assert parsed.is_valid
    result = check_sbom_paths(parsed.workflow)
    assert bool(result) is expected
    if expected:
        assert len(result) == 1
        assert result[0].producer_line < result[0].consumer_line
