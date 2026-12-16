"""Alternate exact-source baseline and research checkout, with warm in-process timing."""
import argparse
import json
import math
import statistics
import subprocess
import sys
from pathlib import Path

WORKER = """
import ctypes
import json
import time
from pathlib import Path
from app.analysis import analyze_workflows
from app.parser import load_workflows

labels = json.loads(Path('benchmark/ground_truth.json').read_text(encoding='utf-8'))['fixtures']
inputs = [(path, Path(path).read_text(encoding='utf-8-sig')) for path in labels]
def scan():
    return sum(len(analyze_workflows([item.workflow for item in load_workflows(source, file_path=path)
                                      if item.is_valid])[0]) for path, source in inputs)

scan()
start = time.perf_counter_ns()
count = scan()
duration = (time.perf_counter_ns() - start) / 1e6
size = ctypes.c_size_t
class Counters(ctypes.Structure):
    _fields_ = [('cb', ctypes.c_ulong), ('faults', ctypes.c_ulong)] + [(name, size) for name in (
        'peak_working_set', 'working_set', 'quota_peak_paged', 'quota_paged',
        'quota_peak_nonpaged', 'quota_nonpaged', 'pagefile', 'peak_pagefile')]

info = Counters()
info.cb = ctypes.sizeof(info)
query = ctypes.windll.psapi.GetProcessMemoryInfo
query.argtypes = (ctypes.c_void_p, ctypes.POINTER(Counters), ctypes.c_ulong)
current_process = ctypes.windll.kernel32.GetCurrentProcess
current_process.restype = ctypes.c_void_p
if not query(current_process(), ctypes.byref(info), info.cb):
    raise OSError('Cannot read peak process working set')
print(json.dumps({'ms': duration, 'findings': count, 'peak_working_set_bytes': info.peak_working_set}))
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("baseline", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    sources = {"baseline": args.baseline, "research": Path.cwd()}
    report = {key: {"samples": []} for key in sources}
    for iteration in range(20):
        order = list(sources) if iteration % 2 == 0 else reversed(sources)
        for name in order:
            output = subprocess.check_output([sys.executable, "-c", WORKER], cwd=sources[name], text=True)
            report[name]["samples"].append(json.loads(output))
    for run in report.values():
        samples = run["samples"]
        times = sorted(row["ms"] for row in samples)
        run["median_ms"] = statistics.median(times)
        run["p95_ms"] = times[math.ceil(0.95 * len(times)) - 1]
        run["median_peak_working_set_bytes"] = statistics.median(row["peak_working_set_bytes"] for row in samples)
    args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({key: {k: v for k, v in run.items() if k != "samples"} for key, run in report.items()}))


if __name__ == "__main__":
    main()
