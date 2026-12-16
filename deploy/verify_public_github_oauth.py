"""Operator-only, masked quota verification for the dedicated public scanner app."""

import getpass
import re
import sys
from urllib.parse import urlsplit

from requests.auth import HTTPBasicAuth

from app.ingest.github_client import GitHubClient, GitHubClientError

REPOSITORY = "https://github.com/amarnath-a-ai/ZEROVANT"
COMMIT = "1accf01a4de819240917908c9258fea383cc4601"
WORKFLOW = "zerovant-audit.yml"


def main() -> int:
    if not (sys.stdin.isatty() and sys.stderr.isatty()):
        print("Run from an interactive terminal for protected credential entry.", file=sys.stderr)
        return 1

    try:
        client_id = getpass.getpass("Dedicated public scanner client ID: ")
        secret = getpass.getpass("Dedicated public scanner secret: ")
    except (EOFError, KeyboardInterrupt):
        return 1
    if not all(re.fullmatch(r"[A-Za-z0-9_-]{10,128}", value) for value in (client_id, secret)):
        print("Invalid credential format. No request was sent.")
        return 1

    calls = 0
    quota = []

    def reserve():
        nonlocal calls
        if calls >= 4:
            raise GitHubClientError("Probe request budget exhausted.")
        calls += 1

    def observe(response, **kwargs):
        if response.status_code == 200 and urlsplit(response.url).hostname == "api.github.com":
            counters = []
            for key in ("X-RateLimit-Limit", "X-RateLimit-Remaining", "X-RateLimit-Used", "X-RateLimit-Reset"):
                value = response.headers.get(key, "")
                counters.append(int(value) if re.fullmatch(r"[0-9]{1,12}", value) else None)
            quota.append(counters)

    client = GitHubClient.hosted_public(
        "direct", guest_budget=reserve, public_oauth=HTTPBasicAuth(client_id, secret),
    )
    client.session.hooks["response"].append(observe)
    try:
        client.verify_public_repository(REPOSITORY)
        if client.fetch_commit(REPOSITORY, COMMIT) != COMMIT:
            raise GitHubClientError("Commit verification failed.")
        client.fetch_selected_workflow(REPOSITORY, WORKFLOW, COMMIT)
    except (GitHubClientError, ValueError):
        print("Public scanner quota verification failed. No credential or response body was logged.")
        return 1
    finally:
        client.session.close()

    if calls != 4 or len(quota) != 3 or any(
        limit != 5000 or any(value is None for value in (remaining, used, reset))
        for limit, remaining, used, reset in quota
    ):
        print("Expected public OAuth quota evidence was incomplete.")
        return 1
    for limit, remaining, used, reset in quota:
        print(f"Verified REST quota: limit={limit} remaining={remaining} used={used} reset={reset}")
    print("Verified a public pinned workflow using three REST calls and one raw download.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
