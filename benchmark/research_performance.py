"""Offline paired ablation; measures Python allocations, not process RSS."""
import json
import math
import platform
import statistics
import time
import tracemalloc
from pathlib import Path
from unittest.mock import patch

from app.analysis import analyze_workflows
from app.parser import load_workflows
from app.rules.dataflow import flow_interpolations


def main():
    labels = json.loads(Path('benchmark/ground_truth.json').read_text())['fixtures']
    corpus = [(name, Path(name).read_text(encoding='utf-8-sig')) for name in labels]
    modes = {
        'provenance_disabled': lambda *a, **k: {},
        'action_summaries_disabled': lambda *a, **k: flow_interpolations(*a, **k, action_sources=False),
        'full': flow_interpolations,
    }
    results = {mode: [] for mode in modes}

    def run():
        count = 0
        for name, source in corpus:
            workflows = [r.workflow for r in load_workflows(source, file_path=name) if r.is_valid]
            count += len(analyze_workflows(workflows)[0])
        return count

    for iteration in range(21):
        order = list(modes) if iteration % 2 else list(reversed(modes))
        for mode in order:
            with patch('app.rules.r_script_injection.flow_interpolations', modes[mode]):
                start = time.perf_counter_ns()
                count = run()
                elapsed = (time.perf_counter_ns() - start) / 1e6
            if iteration:
                results[mode].append(elapsed)
    report = {'python': platform.python_version(), 'platform': platform.platform(),
              'workflows': len(corpus), 'repetitions': 20,
              'scope': 'warm parse+analysis of frozen corpus; paired feature ablation, not exact baseline checkout',
              'results': {}}
    for mode, samples in results.items():
        with patch('app.rules.r_script_injection.flow_interpolations', modes[mode]):
            tracemalloc.start()
            count = run()
            _, peak = tracemalloc.get_traced_memory()
            tracemalloc.stop()
        report['results'][mode] = {'median_ms': statistics.median(samples),
            'p95_ms': sorted(samples)[math.ceil(.95 * len(samples)) - 1],
            'python_allocation_peak_bytes': peak, 'findings': count, 'samples_ms': samples}
    Path('docs/research/performance-ablation.json').write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps({k: {n: v for n, v in values.items() if n != 'samples_ms'}
                      for k, values in report['results'].items()}, indent=2))


if __name__ == '__main__':
    main()
