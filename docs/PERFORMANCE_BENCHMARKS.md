# Local performance benchmarks

Measured on Windows build 26300 with CPython 3.11.9, an Intel Core i5-13450HX with 16 logical processors, and 25.46 GB of reported RAM. Synthetic sources contained 8, 50 or 120 ordinary jobs. The 120-job workload produced 120 findings and nine stored scans of the target in the history workload. Flask's in-process client exercised admission, views and database operations. Chromium used real loopback HTTP for the standalone browser workload. GitHub fetches were stubbed for the four eligible monitor ticks. No public endpoints received load traffic.

Run `python -m benchmark.phase10_performance --output .pytest_cache/phase10/performance.json --browser`. Install Playwright with Chromium for browser timing and optionally psutil for process measurements. Use an exported Phase 9 checkout with `--source` to compare at the same interpreter and workload. Each latency begins when a benchmark worker calls the task and excludes executor scheduling. Batch throughput includes scheduling overhead. The script reports nearest-rank p95 and p99. A six- or eight-sample tail describes this run only.

| Workload and sample count | Phase 9 median ms | Phase 10 median ms | Phase 10 p95 / p99 ms | Phase 10 attempts/s |
| --- | ---: | ---: | ---: | ---: |
| App factory, 20 | 3.713 | 3.764 | 8.043 / 11.406 | 227.47 |
| Parse 120 jobs, 20 | 19.231 | 19.568 | 27.429 / 29.523 | 47.79 |
| Scan and store 120 jobs, 8 | 62.030 | 65.682 | 69.436 / 69.436 | 15.23 |
| Read 120 findings from SQLite, 20 | 2.420 | 5.440 | 5.770 / 6.209 | 184.80 |
| JSON export, 20 | 4.045 | 7.055 | 8.464 / 16.899 | 131.68 |
| Nine-scan history, 8 concurrent, 20 | 9.506 | 6.561 | 10.148 / 10.678 | 976.75 |
| Authenticated stats, 4 accounts and 4 concurrent, 16 | 7.041 | 7.025 | 9.816 / 9.816 | 530.19 |
| Monitor tick, 4 | 20.024 | 26.233 | 30.492 / 30.492 | 38.23 |
| Browser findings then overview, 6 | 48.702 | 42.988 | 169.555 / 169.555 | 15.72 |

The serial guest batch accepted 12 of 12 at 4.726 ms median, 5.351 ms p95 and 210.44 attempts/s. With two or four simultaneous requests, both batches accepted 1 of 12 and returned eleven HTTP 429s (91.7%) by design. Their all-response p95s were 8.037 ms and 8.922 ms. Attempts/s at those levels is mostly rejection throughput. It says little about useful scan capacity. The authenticated stats and history batches had no HTTP failures. Chromium rendered 50 of 120 rows on each measured page, consistent with the existing pagination limit. [Phase 9 raw measures](../benchmark/results/phase10/performance-phase9.json) · [Phase 10 raw measures](../benchmark/results/phase10/performance-phase10.json)

A separate real PostgreSQL test took 30 authenticated reads of one finding in a disposable workspace. Median was 9.778 ms, p95 was 13.313 ms and all returned HTTP 200. The same workspace's scan and monitor were restored into a second database. The full local launcher shutdown took 4.57 s and restart to verified HTTPS readiness took 11.15 s with dependencies already installed.

Phase 10's benchmark process consumed 6.094 CPU-seconds over 6.661 wall-seconds, about 91.5% of one core averaged over the run. Peak Windows working set was 94.70 MiB, compared with 93.93 MiB in the Phase 9 run. These figures exclude Chromium, PostgreSQL, WSL and other child processes. They are not a production memory budget. Foreground activity and local caches can alter single-run differences.

Scanning and exporting grow with findings and explanation size. Defense-in-depth redaction increased the median export time. Hoisting secret retrieval to one pass per report and avoiding regex evaluation when no recognized prefix appears reduced the first hardened sample's export median from 24.738 ms to 7.055 ms in the final sample. Measurements across separate runs are directional. With a one-scan latch and an ingestion deadline of 30 seconds, a conservative slow-input planning estimate is about two useful scans per minute while continually saturated, before network variability and shared budgets. Fewer may succeed once rate limits, cold starts or upstream failures apply. No cloud throughput was measured or promised. Begin with one controlled pilot workspace and remeasure the real container, database network, edge admission and quota headroom. [Deployment conditions](DEPLOYMENT_READINESS.md)
