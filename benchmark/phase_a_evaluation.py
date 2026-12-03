"""Local paired accuracy/performance evidence; never executes input workflows."""
import argparse
import json
import math
import platform
import statistics
import time
import tracemalloc
from collections import Counter
from pathlib import Path

from app.analysis import analyze_workflows
from app.correlation import ChainCorrelator
from app.parser import load_workflows
from app.rules import default_registry
from benchmark.phase_a_cases import cases, document


def metrics(rows):
    c = Counter()
    for row in rows:
        c["tp" if row["expected"] and row["observed"] else
          "fn" if row["expected"] else "fp" if row["observed"] else "tn"] += 1
    tp, fp, fn = c["tp"], c["fp"], c["fn"]
    p = tp / (tp + fp) if tp + fp else None
    r = tp / (tp + fn) if tp + fn else None
    return {**{key: c[key] for key in ("tp", "fp", "fn", "tn")}, "precision": p, "recall": r,
            "f1": 2*tp/(2*tp+fp+fn) if 2*tp+fp+fn else None}


def run(output):
    output.mkdir(parents=True, exist_ok=True)
    rows = []
    for case in cases():
        parsed = load_workflows(case["source"], file_path=case["id"]+".yml")[0]
        assert parsed.is_valid
        findings, _, _ = analyze_workflows([parsed.workflow])
        rows.append({k: v for k, v in case.items() if k != "source"} |
                    {"observed": any(f.rule_id == case["rule"] for f in findings)})
    accuracy = {"all": metrics(rows), "per_rule": {rule: metrics([r for r in rows if r["rule"] == rule])
                for rule in sorted({r["rule"] for r in rows})},
                "reserved": metrics([r for r in rows if r["holdout"]]), "cases": rows}
    (output/"enhancement-accuracy.json").write_text(json.dumps(accuracy, indent=2), encoding="utf-8")
    perf = {"python": platform.python_version(), "platform": platform.system(), "samples": 30, "workloads": {}}
    sources = {"small": [document()], "medium": [document(command="echo checked\n"*100)],
               "large": [document(command="echo checked\n"*2000)],
               "snapshot": [document() for _ in range(20)],
               "many-findings": [document(steps=[{"uses": "example/action@main"} for _ in range(100)])],
               "bounded-adversarial": [document(command="echo '"+"x"*30000+"'")]}
    for name, source in sources.items():
        stages = {key: [] for key in ("parse", "detect", "correlate", "serialize", "total")}
        def sample(record=True, source=source, stages=stages):
            t = time.perf_counter()
            a = t
            workflows = [load_workflows(s, file_path=f"case-{i}.yml")[0].workflow for i,s in enumerate(source)]
            b = time.perf_counter()
            found = [default_registry.run_all(w) for w in workflows]
            c = time.perf_counter()
            chains = [ChainCorrelator().correlate(f, workflow=w) for w,f in zip(workflows, found, strict=True)]
            d = time.perf_counter()
            json.dumps({"findings": [[f.to_dict() for f in fs] for fs in found],
                        "chains": [[c.to_dict() for c in cs] for cs in chains]})
            e = time.perf_counter()
            if record:
                for key,value in zip(stages, (b-a,c-b,d-c,e-d,e-t), strict=True):
                    stages[key].append(value*1000)
        sample(False)
        for _ in range(30):
            sample()
        tracemalloc.start()
        sample(False)
        _,peak=tracemalloc.get_traced_memory()
        tracemalloc.stop()
        perf["workloads"][name] = {key: {"median_ms": round(statistics.median(v),3),
            "p95_ms": round(sorted(v)[math.ceil(.95*len(v))-1],3)} for key,v in stages.items()}
        perf["workloads"][name]["peak_python_allocated_bytes"] = peak
    (output/"performance.json").write_text(json.dumps(perf,indent=2),encoding="utf-8")
    print(json.dumps({"cases": len(rows), "metrics": accuracy["all"], "per_rule": accuracy["per_rule"]}))
    print(json.dumps(perf))

if __name__ == "__main__":
    p=argparse.ArgumentParser()
    p.add_argument("--output",type=Path,required=True)
    run(p.parse_args().output)
