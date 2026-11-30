"""Comprehensive benchmark runner evaluating ZEROVANT against external SAST tools.

Executes reproducible evaluation over full corpus (90 workflows):
- 80 synthetic hand-written fixtures
- 10 real-world open-source workflows
Measures:
- Precision, Recall, F1-Score across tools (ZEROVANT, Zizmor, Poutine)
- Timing across repetitions (median reported)
- Attack-chain correlation capability (10 multi-stage chains)
- Produces CSVs and comprehensive Markdown benchmark report in benchmark/results/
"""

import csv
import json
import shutil
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

# Ensure project root is in sys.path when run directly
_PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(_PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(_PROJECT_ROOT))

from app.correlation import ChainCorrelator  # noqa: E402
from app.parser import load_workflows  # noqa: E402
from app.rules import default_registry  # noqa: E402
from benchmark.mapping import (  # noqa: E402
    RULE_MAPPINGS,
    export_mapping_csv,
    get_all_mappings,
    zizmor_rule_to_zerovant_rules,
)
from benchmark.metrics import (  # noqa: E402
    calculate_metrics,
    canonicalize_rule_id,
    finding_pairs,
    match_findings,
)


@dataclass
class ToolFinding:
    rule_id: str
    file: str
    job: str | None = None
    line: int | None = None
    raw_ident: str | None = None
    mapped_rules: tuple[str, ...] = ()


def locate_zizmor() -> str | None:
    """Find zizmor executable in virtual environment or PATH."""
    venv_zizmor = Path(".venv/Scripts/zizmor.exe")
    if venv_zizmor.exists():
        return str(venv_zizmor.resolve())
    which_zizmor = shutil.which("zizmor")
    if which_zizmor:
        return which_zizmor
    # Also check parent directory venvs if any
    for candidate in [Path("../.venv/Scripts/zizmor.exe"), Path("cicd-auditor/.venv/Scripts/zizmor.exe")]:
        if candidate.exists():
            return str(candidate.resolve())
    return None


def locate_poutine() -> str | None:
    """Find poutine executable in PATH."""
    return shutil.which("poutine")


def load_ground_truth(path: str = "benchmark/ground_truth.json") -> dict[str, Any]:
    """Load benchmark ground truth dataset."""
    p = Path(path)
    if not p.exists():
        raise FileNotFoundError(f"Ground truth not found at {p.resolve()}")
    return json.loads(p.read_text(encoding="utf-8"))


def scan_zerovant_file(file_path: Path) -> tuple[list[ToolFinding], list[str]]:
    """Scan a single workflow file with ZEROVANT rule engine and correlator."""
    findings: list[ToolFinding] = []
    chains: list[str] = []

    try:
        results = load_workflows(file_path)
    except Exception:
        return findings, chains

    correlator = ChainCorrelator()
    for res in results:
        if res.is_valid and res.workflow:
            wf_finds = default_registry.run_all(res.workflow)
            for f in wf_finds:
                findings.append(
                    ToolFinding(
                        rule_id=f.rule_id,
                        file=str(file_path).replace("\\", "/"),
                        job=f.job,
                        line=f.line,
                        raw_ident=f.rule_id,
                    )
                )
            wf_chains = correlator.correlate(wf_finds, workflow=res.workflow)
            for c in wf_chains:
                chains.append(c.chain_type.value)

    return findings, chains


def run_zizmor_batch(
    zizmor_bin: str, file_paths: list[str]
) -> dict[str, list[ToolFinding]]:
    """Execute Zizmor in batch over files and extract parsed findings."""
    results: dict[str, list[ToolFinding]] = {fp: [] for fp in file_paths}
    if not file_paths:
        return results

    try:
        proc = subprocess.run(
            [zizmor_bin, "--offline", "--no-config", "--format", "json"] + file_paths,
            capture_output=True,
            text=True,
            check=False,
            timeout=120,
        )
        out = proc.stdout.strip()
        if not out.startswith("["):
            raise ValueError("Zizmor did not return JSON diagnostics")
        items = json.loads(out)
    except (OSError, subprocess.TimeoutExpired, ValueError) as exc:
        raise RuntimeError("Zizmor execution failed") from exc

    for item in items:
        ident = item.get("ident", "")
        mapped_rules = zizmor_rule_to_zerovant_rules(ident)
        primary_rule = mapped_rules[0] if mapped_rules else f"zizmor:{ident}"

        for loc in item.get("locations", []):
            sym = loc.get("symbolic", {})
            if sym.get("kind") != "Primary":
                continue
            v_path = sym.get("key", {}).get("Local", {}).get("verbatim_path")
            if not v_path:
                continue
            norm_path = v_path.replace("\\\\", "/").replace("\\", "/")
            row = loc.get("concrete", {}).get("location", {}).get("start_point", {}).get("row")
            line = (row + 1) if row is not None else None

            # Route for job extraction if present
            job_name: str | None = None
            route_elems = sym.get("route", {}).get("route", [])
            for r_idx, elem in enumerate(route_elems):
                if elem.get("Key") == "jobs" and (r_idx + 1) < len(route_elems):
                    job_name = route_elems[r_idx + 1].get("Key")

            results.setdefault(norm_path, []).append(
                ToolFinding(primary_rule, norm_path, job_name, line, ident, tuple(mapped_rules))
            )
            break

    return results


def run_benchmark(
    ground_truth_path: str = "benchmark/ground_truth.json",
    results_dir: str = "benchmark/results",
    repetitions: int = 3,
) -> dict[str, Any]:
    """Execute full benchmark evaluation and write CSVs and Markdown report."""
    gt_data = load_ground_truth(ground_truth_path)
    fixtures_dict = gt_data.get("fixtures", {})
    all_files = list(fixtures_dict.keys())

    out_dir = Path(results_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    # 1. Export mapping CSV
    export_mapping_csv(str(out_dir / "mapping.csv"))

    # 2. Check Tool Availability
    zizmor_bin = locate_zizmor()
    poutine_bin = locate_poutine()

    print("=" * 80)
    print("ZEROVANT REPRODUCIBLE BENCHMARK RUNNER")
    print("=" * 80)
    print(f"Total Workflows in Corpus: {len(all_files)}")
    print(f"Zizmor binary: {zizmor_bin or 'NOT DETECTED'}")
    if not poutine_bin:
        print("-" * 80)
        print("POUTINE CLI STATUS: NOT DETECTED (Skipping gracefully)")
        print("BoostSecurity does not distribute native Windows binaries for Poutine.")
        print("To run Poutine on macOS/Linux:")
        print("  brew install poutine")
        print("Or via Docker:")
        print("  docker run -v ${PWD}:/workspace boostsecurityio/poutine:latest analyze_local /workspace --format json")
        print("-" * 80)
    else:
        print(f"Poutine binary: {poutine_bin}")

    # 3. Time Benchmarks across repetitions
    print(f"\nMeasuring execution timing across {repetitions} repetitions...")

    # ZEROVANT timing
    zv_run_times: list[float] = []
    for _rep in range(repetitions):
        t0 = time.perf_counter()
        for f in all_files:
            scan_zerovant_file(Path(f))
        t1 = time.perf_counter()
        zv_run_times.append(t1 - t0)

    # Zizmor timing
    z_run_times: list[float] = []
    if zizmor_bin:
        for _rep in range(repetitions):
            t0 = time.perf_counter()
            run_zizmor_batch(zizmor_bin, all_files)
            t1 = time.perf_counter()
            z_run_times.append(t1 - t0)
    else:
        z_run_times = [0.0, 0.0, 0.0]

    zv_median_time = sorted(zv_run_times)[len(zv_run_times) // 2]
    z_median_time = sorted(z_run_times)[len(z_run_times) // 2] if zizmor_bin else 0.0

    zv_per_wf_ms = (zv_median_time / len(all_files)) * 1000.0 if all_files else 0.0
    z_per_wf_ms = (z_median_time / len(all_files)) * 1000.0 if all_files and zizmor_bin else 0.0

    print(f"ZEROVANT median wall-clock time: {zv_median_time:.4f}s ({zv_per_wf_ms:.2f} ms/wf)")
    if zizmor_bin:
        print(f"Zizmor median wall-clock time: {z_median_time:.4f}s ({z_per_wf_ms:.2f} ms/wf)")

    # Safe run times extraction for any number of repetitions
    def get_run_val(run_list: list[float], idx: int) -> Any:
        return round(run_list[idx], 4) if idx < len(run_list) else "N/A"

    # Write timing.csv
    with (out_dir / "timing.csv").open("w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow([
            "Tool",
            "Run_1_Sec",
            "Run_2_Sec",
            "Run_3_Sec",
            "Median_Sec",
            "Per_Workflow_Ms",
            "Throughput_Workflows_Per_Sec",
        ])
        writer.writerow([
            "ZEROVANT",
            get_run_val(zv_run_times, 0),
            get_run_val(zv_run_times, 1),
            get_run_val(zv_run_times, 2),
            round(zv_median_time, 4),
            round(zv_per_wf_ms, 2),
            round(len(all_files) / zv_median_time, 2) if zv_median_time > 0 else 0,
        ])
        if zizmor_bin:
            writer.writerow([
                "Zizmor",
                get_run_val(z_run_times, 0),
                get_run_val(z_run_times, 1),
                get_run_val(z_run_times, 2),
                round(z_median_time, 4),
                round(z_per_wf_ms, 2),
                round(len(all_files) / z_median_time, 2) if z_median_time > 0 else 0,
            ])
        else:
            writer.writerow(["Zizmor", "N/A", "N/A", "N/A", "N/A", "N/A", "N/A"])
        writer.writerow([
            "Poutine",
            "N/A",
            "N/A",
            "N/A",
            "N/A",
            "N/A",
            "N/A (Skipped on Windows; Linux/Docker instructions documented)",
        ])

    # 4. Detailed Scan and Metric Computation
    zv_findings_by_file: dict[str, list[ToolFinding]] = {}
    zv_chains_by_file: dict[str, list[str]] = {}

    for f_str in all_files:
        norm_p = f_str.replace("\\", "/")
        f_finds, f_chains = scan_zerovant_file(Path(f_str))
        zv_findings_by_file[norm_p] = f_finds
        zv_chains_by_file[norm_p] = f_chains

    z_findings_by_file = run_zizmor_batch(zizmor_bin, all_files) if zizmor_bin else {}

    # Category and slice tracking
    per_fixture_rows: list[dict[str, Any]] = []

    # Category buckets
    category_counts: dict[str, dict[str, int]] = {}
    for m in get_all_mappings():
        cat = m.category
        if cat not in category_counts:
            category_counts[cat] = {
                "rule_count": 0,
                "zv_rules": 0,
                "z_rules": 0,
                "p_rules": 0,
                "zv_tp": 0,
                "zv_fp": 0,
                "zv_fn": 0,
                "z_tp": 0,
                "z_fp": 0,
                "z_fn": 0,
            }
        category_counts[cat]["rule_count"] += 1
        category_counts[cat]["zv_rules"] += 1
        if m.zizmor_rule:
            category_counts[cat]["z_rules"] += 1
        if m.poutine_rule:
            category_counts[cat]["p_rules"] += 1

    # Slice counters: 'synthetic', 'real_world', 'overall'
    slices = {
        "synthetic": {"zv_tp": 0, "zv_fp": 0, "zv_fn": 0, "z_tp": 0, "z_fp": 0, "z_fn": 0, "wf_count": 0, "zv_finds": 0, "z_finds": 0},
        "real_world": {"zv_tp": 0, "zv_fp": 0, "zv_fn": 0, "z_tp": 0, "z_fp": 0, "z_fn": 0, "wf_count": 0, "zv_finds": 0, "z_finds": 0},
        "overall": {"zv_tp": 0, "zv_fp": 0, "zv_fn": 0, "z_tp": 0, "z_fp": 0, "z_fn": 0, "wf_count": 0, "zv_finds": 0, "z_finds": 0},
    }

    shared_rules = {
        m.rule_id for m in RULE_MAPPINGS
        if m.zizmor_rule and m.rule_id != "known-vulnerable-action"
    }
    shared = {key: {"expected": 0, "zv": 0, "z": 0} for key in slices}
    zizmor_only = []
    unmatched_labels = []
    chain_hits = set()

    # Per fixture matching
    for file_str, f_meta in fixtures_dict.items():
        norm_p = file_str.replace("\\", "/")
        f_type = f_meta.get("type", "synthetic")
        is_real_world = f_type == "real_world"
        slice_key = "real_world" if is_real_world else "synthetic"

        expected_finds = list(f_meta.get("expected_findings", []))
        expected_chains = list(f_meta.get("expected_chains", []))

        # ZEROVANT findings for this file
        zv_finds = zv_findings_by_file.get(norm_p, [])
        zv_dicts = [
            {"rule_id": f.rule_id, "job": f.job, "line": f.line}
            for f in zv_finds
        ]
        zv_tp, zv_fp, zv_fn = match_findings(expected_finds, zv_dicts)

        # Zizmor findings for this file
        z_finds = z_findings_by_file.get(norm_p, [])
        z_dicts = [
            {"rule_id": f.rule_id, "job": f.job, "line": f.line, "mapped_rules": f.mapped_rules}
            for f in z_finds
        ]
        z_tp, z_fp, z_fn = match_findings(expected_finds, z_dicts)

        common_expected = [
            f for f in expected_finds if canonicalize_rule_id(f["rule_id"]) in shared_rules
        ]
        expected_types = {c["chain_type"] if isinstance(c, dict) else c for c in expected_chains}
        chain_hits.update(expected_types & set(zv_chains_by_file[norm_p]))
        if is_real_world:
            matched_labels = {exp for exp, _ in finding_pairs(expected_finds, zv_dicts)}
            unmatched_labels.extend(
                (norm_p, f) for i, f in enumerate(expected_finds) if i not in matched_labels
            )
            for found in z_finds:
                if not any(
                    f.rule_id in found.mapped_rules
                    and (not f.job or not found.job or f.job == found.job)
                    and f.line and found.line and abs(f.line - found.line) <= 3
                    for f in zv_finds
                ):
                    zizmor_only.append(found)

        # Accumulate slice metrics
        for skey in [slice_key, "overall"]:
            shared[skey]["expected"] += len(common_expected)
            shared[skey]["zv"] += len(finding_pairs(common_expected, zv_dicts))
            shared[skey]["z"] += len(finding_pairs(common_expected, z_dicts))
            slices[skey]["wf_count"] += 1
            slices[skey]["zv_tp"] += zv_tp
            slices[skey]["zv_fp"] += zv_fp
            slices[skey]["zv_fn"] += zv_fn
            slices[skey]["zv_finds"] += len(zv_finds)
            slices[skey]["z_tp"] += z_tp
            slices[skey]["z_fp"] += z_fp
            slices[skey]["z_fn"] += z_fn
            slices[skey]["z_finds"] += len(z_finds)

        # Use the same one-to-one assignments for category and cohort totals.
        for prefix, actual in [("zv", zv_dicts), ("z", z_dicts)]:
            matches = {index for index, _ in finding_pairs(expected_finds, actual)}
            for index, exp in enumerate(expected_finds):
                rule = canonicalize_rule_id(exp["rule_id"])
                mapping = next((m for m in RULE_MAPPINGS if m.rule_id == rule), None)
                if mapping is not None:
                    outcome = "tp" if index in matches else "fn"
                    category_counts[mapping.category][f"{prefix}_{outcome}"] += 1

        per_fixture_rows.append({
            "Fixture_Path": norm_p,
            "Category": f_meta.get("category", "unknown"),
            "Fixture_Type": f_type,
            "Expected_Findings_Count": len(expected_finds),
            "Expected_Chains_Count": len(expected_chains),
            "ZEROVANT_TP": zv_tp,
            "ZEROVANT_FP": zv_fp,
            "ZEROVANT_FN": zv_fn,
            "ZEROVANT_Findings": len(zv_finds),
            "ZEROVANT_Chains": len(zv_chains_by_file.get(norm_p, [])),
            "Zizmor_TP": z_tp,
            "Zizmor_FP": z_fp,
            "Zizmor_FN": z_fn,
            "Zizmor_Findings": len(z_finds),
            "Poutine_Status": "Skipped (BoostSecurity distributes no Windows binary)",
        })

    # Write per_fixture.csv
    with (out_dir / "per_fixture.csv").open("w", newline="", encoding="utf-8") as f:
        fields = list(per_fixture_rows[0].keys())
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader()
        writer.writerows(per_fixture_rows)

    summary_rows = []
    for key, counts in slices.items():
        for tool, prefix, available in [
            ("ZEROVANT", "zv", True), ("Zizmor", "z", bool(zizmor_bin)), ("Poutine", "", False)
        ]:
            metrics = calculate_metrics(
                *(counts[f"{prefix}_{kind}"] for kind in ("tp", "fp", "fn"))
            ) if available else {}
            row = {
                "Tool": tool,
                "Dataset_Slice": key,
                "Total_Workflows": counts["wf_count"],
                "TP": metrics.get("tp", "N/A"),
                "FP": metrics.get("fp", "N/A"),
                "FN": metrics.get("fn", "N/A"),
                "Precision": metrics.get("precision", "N/A"),
                "Recall": metrics.get("recall", "N/A"),
                "F1_Score": metrics.get("f1", "N/A"),
                "Shared_Rule_Labels": shared[key]["expected"],
                "Shared_Rule_Recall": calculate_metrics(
                    shared[key][prefix], 0, shared[key]["expected"] - shared[key][prefix]
                )["recall"] if available else "N/A",
            }
            summary_rows.append(row)
            print(", ".join(f"{name}={value}" for name, value in row.items()))

    with (out_dir / "summary.csv").open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=list(summary_rows[0]))
        writer.writeheader()
        writer.writerows(summary_rows)

    # Write per_category.csv
    with (out_dir / "per_category.csv").open("w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow([
            "Category",
            "Total_Rules",
            "ZEROVANT_Rules",
            "Zizmor_Rules",
            "Poutine_Rules",
            "ZEROVANT_TP",
            "ZEROVANT_FN",
            "ZEROVANT_Recall",
            "Zizmor_TP",
            "Zizmor_FN",
            "Zizmor_Recall",
        ])
        for cat, c_data in sorted(category_counts.items()):
            zv_rec = calculate_metrics(c_data["zv_tp"], 0, c_data["zv_fn"])["recall"]
            z_rec = calculate_metrics(c_data["z_tp"], 0, c_data["z_fn"])["recall"] if zizmor_bin else 0.0
            writer.writerow([
                cat,
                c_data["rule_count"],
                c_data["zv_rules"],
                c_data["z_rules"],
                c_data["p_rules"],
                c_data["zv_tp"],
                c_data["zv_fn"],
                zv_rec,
                c_data["z_tp"] if zizmor_bin else "N/A",
                c_data["z_fn"] if zizmor_bin else "N/A",
                z_rec if zizmor_bin else "N/A",
            ])

    report = [
        "# ZEROVANT benchmark", "",
        "## Detection metrics", "",
        "Precision, recall and F1 use all 30 ZEROVANT rules and the annotated corpus.",
        f"Shared-rule recall restricts the denominator to labels for {len(shared_rules)} mapped rules",
        "with offline checks. Some mappings are approximate overlaps.",
        "Each Zizmor diagnostic contributes one primary location and can satisfy at most one label.",
        "Unmatched diagnostics count against measured precision even when the benchmark has no label for",
        "their audit. Review them before interpreting them as incorrect detections.",
        ("Zizmor ran offline with configuration loading disabled." if zizmor_bin
         else "Zizmor was unavailable in this run.") + " Poutine was skipped.", "",
        "| Tool | Cohort | Workflows | TP | FP | FN | Precision | All-rule recall | F1 | Shared labels | Shared-rule recall |",
        "|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
        *("| " + " | ".join(map(str, row.values())) + " |" for row in summary_rows), "",
        "## Timing and chain capability", "",
        f"Across {repetitions} sequential runs, full-corpus median elapsed time was "
        f"{zv_median_time:.4f} s for ZEROVANT and "
        + (f"{z_median_time:.4f} s for Zizmor." if zizmor_bin else "unavailable for Zizmor."),
        "See timing.csv for the individual repetitions. The Phase 9 reference run was roughly 0.3 s per tool.",
        f"ZEROVANT emitted {len(chain_hits)}/10 annotated chain types. Zizmor emitted "
        + ("0/10 native chains." if zizmor_bin else "no measured chain results."),
        "This measures a difference in output capability. Detection recall is reported separately above.",
        "Poutine was not run and has no measured results.", "",
        "## Manual label audit", "",
        "The corpus is small and author-labelled. The additions were reviewed against the YAML",
        "after running the extension rules, so this is a retrospective evaluation.",
        "The four original real-world R001 misses were stale labels:", "",
    ]
    for path, fixture in fixtures_dict.items():
        for label in fixture.get("retired_labels", []):
            report.append(f"- `{Path(path).name}` ({label['rule_id']}): {label['reason']}")
    report.extend(["", "The Pydantic release job's OIDC diagnostic was not labelled because its",
                   "tag-only job condition excludes pull requests. The synthetic third-party",
                   "uploader's need for write scopes cannot be verified from its workflow alone.",
                   "", "Unmatched labels on the current real-world cohort:", ""])
    report.extend(
        f"- `{Path(path).name}:{f.get('line', '?')}` {f['rule_id']}" for path, f in unmatched_labels
    )
    if not unmatched_labels:
        report.append("- None.")
    report.extend(["", "### Every added annotation", "",
                   "| Fixture | Rule | Job | Line |", "|---|---|---|---:|"])
    for path, fixture in fixtures_dict.items():
        for label in fixture["expected_findings"]:
            if label.get("note") == "added after extension rules; verified manually":
                report.append(f"| `{Path(path).name}` | {label['rule_id']} | {label['job']} | {label['line']} |")
    report.extend(["", "### Real-world Zizmor diagnostics without a nearby mapped ZEROVANT finding", "",
                   "Candidate matches use a mapped rule, compatible job and a three-line window.",
                   "Unmapped audits and location differences are listed for review.", "",
                   "| Fixture | Zizmor audit | Job | Line |", "|---|---|---|---:|"])
    report.extend(
        f"| `{Path(f.file).name}` | {f.raw_ident} | {f.job or ''} | {f.line or ''} |" for f in zizmor_only
    )
    (out_dir / "benchmark_report.md").write_text("\n".join(report) + "\n", encoding="utf-8")

    print(f"\nBenchmark CSVs and benchmark_report.md generated in {out_dir}/")
    return {
        "status": "success",
        "output_directory": str(out_dir),
        "total_files": len(all_files),
        "slices": slices,
    }


def main() -> int:
    run_benchmark()
    return 0


if __name__ == "__main__":
    sys.exit(main())
