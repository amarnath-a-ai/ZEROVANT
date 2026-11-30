"""Re-run the labelled benchmark and evaluate a small structural holdout."""

import argparse
import json
from collections import Counter, defaultdict
from pathlib import Path

from app.analysis import analyze_workflows
from app.parser import load_workflows
from benchmark.metrics import calculate_metrics, canonicalize_rule_id, finding_pairs
from benchmark.run_benchmark import load_ground_truth, run_benchmark

CLEAN = """name: Verify
on: push
permissions: read-all
jobs:
  verify:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - run: echo checked
"""

# These are author labels established from the YAML. Invalid cases evaluate
# parse rejection separately and do not enter the detection denominator.
HOLDOUT = {
    "basic": (CLEAN, set()),
    "missing_timeout": (CLEAN.replace("    timeout-minutes: 10\n", ""), {"missing-timeout"}),
    "matrix": (CLEAN.replace("    runs-on:", "    strategy:\n      matrix:\n        runtime: [22, 24]\n    runs-on:"), set()),
    "reusable": (CLEAN.split("    runs-on:")[0] + "    uses: ./.github/workflows/test.yml\n", set()),
    "expression": (
        CLEAN.replace("      - run: echo checked", "      - if: ${{ success() }}\n        run: echo checked"),
        set(),
    ),
    "ambiguous_version": (CLEAN.replace("      - run: echo checked", "      - uses: actions/checkout@release"), {"R001", "persist-credentials"}),
    "empty_jobs": ("on: push\npermissions: read-all\njobs: {}\n", None),
    "malformed": ("on: push\njobs: [\n", None),
    "partial_job": (CLEAN + "  skipped: unavailable\n", None),
    "duplicate_key": (CLEAN.replace("    runs-on:", "    runs-on: ubuntu-22.04\n    runs-on:"), None),
}


def evaluate(output):
    run_benchmark(results_dir=str(output))
    cases = load_ground_truth("benchmark/ground_truth.json")["fixtures"]
    rule_counts = defaultdict(Counter)
    for path, item in cases.items():
        parsed = load_workflows(Path(path))
        valid = [result.workflow for result in parsed if result.is_valid]
        findings = [item.to_dict() for item in analyze_workflows(valid)[0]]
        labels = item["expected_findings"]
        pairs = finding_pairs(labels, findings)
        matched_labels = {label for label, _ in pairs}
        matched_predictions = {prediction for _, prediction in pairs}
        for index, label in enumerate(labels):
            rule_counts[canonicalize_rule_id(label["rule_id"])]["tp" if index in matched_labels else "fn"] += 1
        for index, prediction in enumerate(findings):
            if index not in matched_predictions:
                rule_counts[canonicalize_rule_id(prediction["rule_id"])]["fp"] += 1

    measured = {}
    binary = Counter()
    for name, (source, expected) in HOLDOUT.items():
        parsed = load_workflows(source, file_path=f"{name}.yml")[0]
        actual = {item.rule_id for item in analyze_workflows([parsed.workflow])[0]} if parsed.is_valid else None
        measured[name] = {"accepted": parsed.is_valid, "expected": sorted(expected) if expected is not None else None,
                          "observed": sorted(actual) if actual is not None else None}
        if expected is not None and actual is not None:
            binary[("t" if bool(expected) == bool(actual) else "f") + ("p" if actual else "n")] += 1
    result = {
        "per_rule": {key: calculate_metrics(c["tp"], c["fp"], c["fn"]) for key, c in sorted(rule_counts.items())},
        "structural_cases": measured,
        "structural_workflow_binary": dict(binary),
    }
    (output / "accuracy_details.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(f"Measured {len(cases)} reference workflows, {len(rule_counts)} observed rule IDs, and {len(HOLDOUT)} structural cases.")
    print(json.dumps(measured))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    evaluate(parser.parse_args().output)


if __name__ == "__main__":
    main()
