"""Measure frozen reference accuracy and warmed parsing/analysis time."""

import argparse
import json
import platform
import statistics
import time
from pathlib import Path

from app.analysis import analyze_workflows
from app.parser import load_workflows
from benchmark.metrics import calculate_metrics, finding_pairs
from benchmark.run_benchmark import load_ground_truth


def measure():
    labels = load_ground_truth("benchmark/ground_truth.json")["fixtures"]
    corpus = [(path, Path(path).read_text(encoding="utf-8-sig"), label["expected_findings"])
              for path, label in labels.items()]
    totals = []
    timings = []
    for repetition in range(6):
        tp = fp = fn = 0
        elapsed = []
        for path, source, expected in corpus:
            start = time.perf_counter_ns()
            workflows = [result.workflow for result in load_workflows(source, file_path=path)
                         if result.is_valid]
            findings, _, _ = analyze_workflows(workflows)
            elapsed.append((time.perf_counter_ns() - start) / 1_000_000)
            pairs = finding_pairs(expected, [finding.to_dict() for finding in findings])
            tp += len(pairs)
            fp += len(findings) - len(pairs)
            fn += len(expected) - len(pairs)
        if repetition:
            totals.append(sum(elapsed))
            timings.extend(elapsed)
    return {"workflows": len(corpus), "python": platform.python_version(),
            "metrics": calculate_metrics(tp, fp, fn), "total_ms_each_run": totals,
            "median_total_ms": statistics.median(totals),
            "median_workflow_ms": statistics.median(timings)}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    result = json.dumps(measure(), indent=2) + "\n"
    args.output.write_text(result, encoding="utf-8", newline="\n")
    print(result)
