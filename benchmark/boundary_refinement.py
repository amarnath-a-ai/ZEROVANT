"""Measure opt-in boundary evidence on inert, hash-locked development inputs."""

import argparse
import hashlib
import json
import math
import platform
import statistics
import time
from dataclasses import asdict
from pathlib import Path

from app.analysis import analyze_workflows
from app.parser import load_workflows
from app.rules.boundary_evidence import artifact_boundary_evidence, command_record_evidence
from benchmark.advisory_accuracy import json_results


def _parse(data, path):
    [parsed] = load_workflows(data.decode("utf-8-sig"), file_path=path)
    if not parsed.is_valid:
        raise ValueError(f"Rejected workflow: {path}")
    return parsed.workflow


def _extra(workflows):
    command = [asdict(item) for workflow in workflows for item in command_record_evidence(workflow)]
    artifact = [asdict(item) for item in artifact_boundary_evidence(workflows)]
    return {"command_records": command, "artifacts": artifact}


def development(folder, zizmor, actionlint):
    manifest = json.loads((folder / "manifest.json").read_text(encoding="utf-8-sig"))
    rows = []
    for case in manifest:
        for variant, metadata in case["files"].items():
            path = folder / f"{case['id']}-{variant}.yml"
            data = path.read_bytes()
            if hashlib.sha256(data).hexdigest() != metadata["sha256"]:
                raise ValueError(f"Snapshot digest mismatch: {path.name}")
            workflow = _parse(data, case["path"])
            workflows = [workflow]
            producer_lock = folder / f"{case['id']}-producer.json"
            if producer_lock.is_file():
                producer_data = (folder / f"{case['id']}-{variant}-producer.yml").read_bytes()
                producer = json.loads(producer_lock.read_text(encoding="utf-8-sig"))[variant]
                if hashlib.sha256(producer_data).hexdigest() != producer["sha256"]:
                    raise ValueError("Producer snapshot digest mismatch")
                workflows.append(_parse(producer_data, producer["path"]))
            row = {"id": case["id"], "variant": variant, "workflows": len(workflows), **_extra(workflows)}
            alerts = json_results([zizmor, "--offline", "--no-config", "--format", "json",
                                   "--no-progress", str(path)], {0, 10, 11, 12, 13, 14}) if zizmor else []
            row["zizmor_categories"] = sorted({alert["ident"] for alert in alerts})
            lint = json_results([actionlint, "-shellcheck=", "-pyflakes=", "-format={{json .}}",
                                 str(path)], {0, 1}) if actionlint else []
            row["actionlint_categories"] = sorted({alert["kind"] for alert in lint or []})
            rows.append(row)
    return rows


def performance():
    labels = json.loads(Path("benchmark/ground_truth.json").read_text(encoding="utf-8"))["fixtures"]
    inputs = [(Path(path).read_bytes(), path) for path in labels]
    samples = {key: [] for key in ("default", "opt_in")}
    counts = {}
    for index in range(21):
        order = ("default", "opt_in") if index % 2 else ("opt_in", "default")
        for mode in order:
            start = time.perf_counter_ns()
            workflows = [
                parsed.workflow
                for data, path in inputs
                for parsed in load_workflows(data.decode("utf-8-sig"), file_path=path)
                if parsed.is_valid
            ]
            findings, _, _ = analyze_workflows(workflows)
            counts[mode] = len(findings)
            if mode == "opt_in":
                counts.update({key: len(value) for key, value in _extra(workflows).items()})
            if index:
                samples[mode].append((time.perf_counter_ns() - start) / 1e6)
    return {
        "python": platform.python_version(), "inputs": len(inputs), "findings": counts,
        "timing": {mode: {"median_ms": statistics.median(values),
                          "p95_ms": sorted(values)[math.ceil(.95 * len(values)) - 1], "samples_ms": values}
                   for mode, values in samples.items()},
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path)
    parser.add_argument("--zizmor", type=Path)
    parser.add_argument("--actionlint", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    report = development(args.input, args.zizmor, args.actionlint) if args.input else performance()
    args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8", newline="\n")
    print(json.dumps(report if args.input else {
        **report, "timing": {mode: {k: v for k, v in metrics.items() if k != "samples_ms"}
                             for mode, metrics in report["timing"].items()},
    }))


if __name__ == "__main__":
    main()
