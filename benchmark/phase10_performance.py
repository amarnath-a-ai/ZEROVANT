"""Bounded, synthetic loopback benchmark. External API calls are mocked."""

import argparse
import json
import math
import platform
import statistics
import sys
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Thread
from time import perf_counter
from unittest.mock import patch

from werkzeug.serving import WSGIRequestHandler, make_server


def workflow(jobs):
    return "name: Verification\non: push\npermissions: read-all\njobs:\n" + "".join(
        f"  verify-{index}:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo checked\n"
        for index in range(jobs)
    )


def measure(task, count=20, concurrency=1):
    def timed(index):
        began = perf_counter()
        status = task(index)
        return (perf_counter() - began) * 1000, status

    began = perf_counter()
    if concurrency == 1:
        results = [timed(index) for index in range(count)]
    else:
        with ThreadPoolExecutor(max_workers=concurrency) as workers:
            results = list(workers.map(timed, range(count)))
    elapsed = perf_counter() - began
    timings = sorted(item[0] for item in results)
    return {
        "requests": count, "concurrency": concurrency, "median_ms": round(statistics.median(timings), 3),
        "p95_ms": round(timings[math.ceil(.95 * count) - 1], 3),
        "p99_ms": round(timings[math.ceil(.99 * count) - 1], 3),
        "attempts_per_s": round(count / elapsed, 2),
        "status": dict(Counter(status for _, status in results)),
    }


class QuietRequests(WSGIRequestHandler):
    def log_request(self, *_args, **_kwargs):
        pass


def browser_check(server, scan_id):
    from playwright.sync_api import expect, sync_playwright

    with sync_playwright() as playwright:
        browser = playwright.chromium.launch()
        try:
            page = browser.new_page(viewport={"width": 1440, "height": 900}, reduced_motion="reduce")
            address = f"http://127.0.0.1:{server.server_port}/"
            page.goto(address)

            def open_findings(_):
                page.goto(address + "#findings?scan_id=" + scan_id)
                page.locator(".finding-row").first.wait_for()
                count = page.locator(".finding-row").count()
                page.goto(address + "#overview")
                expect(page.locator("#overview-summary")).to_contain_text("findings")
                return f"{count} rows"

            return measure(open_findings, count=6)
        finally:
            browser.close()


def run(root, include_browser):
    sys.path.insert(0, str(root))
    from app import create_app
    from app.ingest.github_client import GitHubClient
    from app.monitoring import run_due_monitors
    from app.parser import load_workflows
    from app.pipeline import run_scan
    from app.storage.repository import ScanRepository

    with TemporaryDirectory(dir=".pytest_cache") as directory:
        data = Path(directory).resolve()
        db = str(data / "standalone.db")
        configs = {"DATABASE_PATH": db, "RATELIMIT_ENABLED": False}
        hosted_config = {
            "ZEROVANT_MODE": "hosted", "HOSTED_STORAGE": "sqlite", "HOSTED_DATABASE_URL": "",
            "PUBLIC_ORIGIN": "https://platform.test", "HOSTED_DATA_DIR": str(data / "hosted"),
        }
        report = {"python": platform.python_version(), "os": platform.platform(), "workloads": {}}
        rows = report["workloads"]
        rows["standalone_factory"] = measure(lambda _: "ready" if create_app("testing", configs) else "failed")

        app = create_app("testing", configs)
        repository = ScanRepository(db)
        for size in (8, 50, 120):
            source = workflow(size)
            rows[f"parse_{size}_jobs"] = measure(
                lambda _, source=source: "parsed" if load_workflows(source, file_path="check.yml")[0].is_valid else "failed",
            )
            rows[f"scan_{size}_jobs"] = measure(
                lambda _, source=source: "stored" if run_scan(source, "pasted_yaml", repository=repository) else "failed",
                count=8,
            )
        scan_id = run_scan(workflow(120), "pasted_yaml", repository=repository)
        stored = repository.get_scan(scan_id)
        report["findings"] = len(stored["findings"])
        report["scene_history"] = len(repository.get_history(stored["repo_id"]))

        for concurrency in (1, 2, 4, 8):
            rows[f"history_c{concurrency}"] = measure(
                lambda _: str(app.test_client().get(f"/api/repos/{stored['repo_id']}/history").status_code),
                concurrency=concurrency,
            )
        rows["sqlite_scan_read"] = measure(lambda _: "found" if repository.get_scan(scan_id) else "failed")
        rows["json_export"] = measure(
            lambda _: str(app.test_client().get(f"/api/scans/{scan_id}/export/json").status_code),
        )

        hosted = create_app("testing", hosted_config)
        accounts = hosted.extensions["hosted_accounts"]
        clients = []
        for index in range(4):
            name = f"bench-user-{index}"
            accounts.add(name, "disposable benchmark passphrase")
            client = hosted.test_client()
            response = client.post("/login", base_url=hosted_config["PUBLIC_ORIGIN"],
                                   headers={"Origin": hosted_config["PUBLIC_ORIGIN"]},
                                   data={"username": name, "password": "disposable benchmark passphrase"})
            assert response.status_code == 303
            clients.append(client)

        def hosted_request(index, path, payload=None):
            origin = hosted_config["PUBLIC_ORIGIN"]
            client = hosted.test_client()
            if payload is None:
                token = clients[index % 4].get_cookie("__Host-zerovant_session", domain="platform.test")
                assert token is not None
                client.set_cookie(token.key, token.value, domain="platform.test", secure=True)
                return str(client.get(path, base_url=origin).status_code)
            return str(client.post(path, base_url=origin, headers={"Origin": origin}, json=payload,
                                   environ_overrides={"REMOTE_ADDR": f"192.0.2.{index + 1}"}).status_code)

        for concurrency in (1, 2, 4):
            from app.api.limiter import limiter

            limiter.reset()
            rows[f"guest_scan_c{concurrency}"] = measure(
                lambda index, group=concurrency: hosted_request(index + 16 * group, "/api/guest/scan", {"yaml": workflow(8)}),
                count=12, concurrency=concurrency,
            )
            rows[f"authenticated_stats_c{concurrency}"] = measure(
                lambda index: hosted_request(index, "/api/stats"),
                count=16, concurrency=concurrency,
            )
        store = hosted.extensions["hosted_monitors"]
        for index, client in enumerate(clients):
            cookie = client.get_cookie("__Host-zerovant_session", domain="platform.test")
            account = accounts.account_for_session(cookie.value)
            store.add(account, f"example/repo-{index}", 6)
        with patch.object(GitHubClient, "fetch_default_branch_commit", return_value="a" * 40), patch.object(
            GitHubClient, "fetch_workflows", return_value=[(".github/workflows/check.yml", workflow(8))],
        ):
            rows["monitor_tick"] = measure(
                lambda _: str(dict(run_due_monitors(accounts, store, limit=1))), count=4,
            )
        if include_browser:
            server = make_server("127.0.0.1", 0, app, threaded=True, request_handler=QuietRequests)
            thread = Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                rows["browser_findings_and_overview"] = browser_check(server, scan_id)
            finally:
                server.shutdown()
                thread.join()
                server.server_close()
        return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, default=Path.cwd())
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--browser", action="store_true")
    args = parser.parse_args()
    Path(".pytest_cache").mkdir(exist_ok=True)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    try:
        import psutil
    except ImportError:
        process = None
    else:
        process = psutil.Process()
    began = perf_counter()
    cpu_before = sum(process.cpu_times()[:2]) if process else 0
    result = run(args.source.resolve(), args.browser)
    if process:
        memory = process.memory_info()
        result["process"] = {
            "cpu_seconds": round(sum(process.cpu_times()[:2]) - cpu_before, 3),
            "elapsed_seconds": round(perf_counter() - began, 3),
            "rss_end_mib": round(memory.rss / 2**20, 2),
            "peak_rss_mib": round(memory.peak_wset / 2**20, 2) if hasattr(memory, "peak_wset") else None,
        }
    args.output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(f"Wrote {len(result['workloads'])} measured workloads to {args.output}")


if __name__ == "__main__":
    main()
