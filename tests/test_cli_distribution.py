"""Verify CLI reports and policy through the existing command entry point."""
import json

import pytest

from app.action_scan import ActionConfig, audit
from cli import main, markdown_text

SOURCE = """on: push
permissions: read-all
jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - run: echo checked
"""


def test_catalog_version_and_rule_guidance(capsys):
    with pytest.raises(SystemExit) as result:
        main(["--version"])
    assert result.value.code == 0
    assert capsys.readouterr().out.startswith("ZEROVANT ")
    assert main(["rules"]) == 0
    assert "missing-timeout" in capsys.readouterr().out
    assert main(["explain", "missing-timeout"]) == 0
    assert "timeout-minutes" in capsys.readouterr().out
    assert main(["explain", "unknown-rule"]) == 2


@pytest.mark.parametrize(("argv", "code"), [
    (["--max-risk", "0"], 1),
    (["--max-risk", "100"], 0),
    (["--fail-on-severity", "low"], 1),
    (["--fail-on-severity", "high"], 0),
    (["--exit-code"], 0),
])
def test_cli_thresholds_match_action(tmp_path, capsys, argv, code):
    from app.rules.base import Severity

    target = tmp_path / "ci.yml"
    target.write_text(SOURCE, encoding="utf-8")
    assert main(["scan", str(target), "--format", "json", "--chains", *argv]) == code
    result = json.loads(capsys.readouterr().out)
    risk = float(argv[1]) if argv[0] == "--max-risk" else None
    severity = Severity(argv[1].upper()) if argv[0] == "--fail-on-severity" else None
    if argv[0] == "--exit-code":
        severity = Severity.HIGH
    config = ActionConfig("example/project", "a"*40, "push", "1", "1",
                          (".github", "workflows"), risk, severity, True)
    report = audit(config, [(".github/workflows/ci.yml", SOURCE)])
    assert (report["policy"]["status"] == "threshold_exceeded") == bool(code)
    assert result["scoring"]["repo_score"] == report["scoring"]["repo_score"]


def test_markdown_report_has_guidance_and_disables_markup(tmp_path, capsys):
    target = tmp_path / "ci.yml"
    target.write_text(SOURCE, encoding="utf-8")
    assert main(["scan", str(target), "--format", "markdown", "--explain"]) == 0
    report = capsys.readouterr().out
    assert "# ZEROVANT workflow audit" in report and "Risk score:" in report and "How:" in report
    text = markdown_text("<img src=x>\n# [link](example.invalid)")
    assert "<img" not in text and "\n" not in text and "[link](" not in text


@pytest.mark.parametrize("value", ["nan", "inf", "-1", "101"])
def test_invalid_risk_ceiling(value):
    with pytest.raises(SystemExit) as result:
        main(["scan", "ci.yml", "--max-risk", value])
    assert result.value.code == 2
