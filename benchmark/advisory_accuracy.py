"""Measure advisory-level decisions on pinned, locally supplied workflow snapshots."""

import argparse
import hashlib
import json
import subprocess
from collections import Counter
from pathlib import Path

from app.analysis import analyze_workflows
from app.parser import load_workflows
from benchmark.metrics import calculate_metrics


def json_results(command, accepted):
    process = subprocess.run(command, capture_output=True, encoding="utf-8", timeout=35)
    if process.returncode not in accepted:
        raise RuntimeError(f"Comparison scanner returned {process.returncode}")
    return json.loads(process.stdout) if process.stdout.strip() else []


def contains_line(line, interval):
    return interval is None or (isinstance(line, int) and interval[0] <= line <= interval[1])


def observe(case, variant, inputs, zizmor=None, actionlint=None):
    label = case[variant]
    path = inputs / f"{case['id']}-{variant}.yml"
    data = path.read_bytes()
    if hashlib.sha256(data).hexdigest() != label["sha256"]:
        raise ValueError(f"Snapshot digest mismatch for {path.name}")
    parsed = load_workflows(data.decode("utf-8-sig"), file_path=case["path"])
    if len(parsed) != 1 or not parsed[0].is_valid:
        raise ValueError(f"Could not parse the full workflow {path.name}")
    findings, _, _ = analyze_workflows([parsed[0].workflow])
    row = {"id": case["id"], "split": case["split"], "variant": variant,
           "expected": variant == "before", "zerovant": any(
               f.rule_id == case["rule"] and contains_line(f.line, label["lines"]) for f in findings
           ), "zerovant_rule_counts": dict(sorted(Counter(f.rule_id for f in findings).items()))}
    if zizmor:
        alerts = json_results([zizmor, "--offline", "--no-config", "--format", "json",
                               "--no-progress", str(path)], {0, 10, 11, 12, 13, 14})
        row["zizmor"] = any(
            alert["ident"] == "template-injection"
            and any(contains_line(loc["concrete"]["location"]["start_point"]["row"] + 1, label["lines"])
                    for loc in alert["locations"])
            for alert in alerts
        )
        row["zizmor_rule_counts"] = dict(sorted(Counter(a["ident"] for a in alerts).items()))
    if actionlint:
        alerts = json_results([actionlint, "-shellcheck=", "-pyflakes=", "-format={{json .}}",
                               str(path)], {0, 1}) or []
        row["actionlint"] = any(
            "untrusted" in alert["message"].lower() and contains_line(alert["line"], label["lines"])
            for alert in alerts
        )
        row["actionlint_rule_counts"] = dict(sorted(Counter(a["kind"] for a in alerts).items()))
    return row


def score(rows, tool):
    tp = sum(row["expected"] and row[tool] for row in rows)
    fp = sum(not row["expected"] and row[tool] for row in rows)
    fn = sum(row["expected"] and not row[tool] for row in rows)
    tn = len(rows) - tp - fp - fn
    metrics = calculate_metrics(tp, fp, fn)
    if not (tp + fp):
        metrics["precision"] = None
    return {"tn": tn, **metrics}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, default=Path("benchmark/advisory_corpus.json"))
    parser.add_argument("--inputs", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--zizmor", type=Path)
    parser.add_argument("--actionlint", type=Path)
    args = parser.parse_args()
    cases = json.loads(args.manifest.read_text(encoding="utf-8"))
    rows = [observe(case, variant, args.inputs, args.zizmor, args.actionlint)
            for case in cases for variant in ("before", "after")]
    tools = ["zerovant"] + [tool for tool in ("zizmor", "actionlint") if getattr(args, tool)]
    report = {split: {tool: score([r for r in rows if r["split"] == split], tool) for tool in tools}
              for split in ("development", "evaluation")}
    args.output.write_text(json.dumps({"metrics": report, "cases": rows}, indent=2) + "\n",
                           encoding="utf-8", newline="\n")
    print(json.dumps(report))


if __name__ == "__main__":
    main()
