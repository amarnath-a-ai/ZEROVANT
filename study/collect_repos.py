"""Collect a reproducible, private snapshot of public workflow configuration files."""

import argparse
import hashlib
import json
import os
import random
import re
import time
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import urlsplit

import requests

from app.config import SECRET_PATTERNS
from app.ingest.github_client import (
    GitHubClientError,
    GitHubSession,
    read_bounded_response,
    validate_download_url,
)
from app.parser import WorkflowLoader
from app.rules.base import SECRET_TOKEN_PATTERN
from app.rules.r_plaintext_secret import PlaintextSecretRule

CACHE = Path("study/cache")
API = "https://api.github.com"
API_VERSION = "2026-03-10"
SEED = 20261129
LANGUAGES = ("Python", "JavaScript", "Go", "Rust", "TypeScript")
PER_LANGUAGE = 24
POOL_SIZE = 50
SLUG = re.compile(r"[A-Za-z0-9-]{1,39}/[A-Za-z0-9_.-]{1,100}")
CREDENTIAL_VALUE = re.compile(
    r"(?im)^\s*[\w.-]*(?:token|password|private[_-]?key|secret[_-]?key|api[_-]?key)"
    r"(?:\s*[:=]\s*|\s+)(?!['\"]?\s*\$\{\{)(?:['\"][^'\"\r\n]{8,}['\"]|[\w/+=-]{12,})"
)
MAX_WORKFLOW_BYTES = 1024 * 1024


def credential_signal(text):
    """Withhold whole files with recognizable credentials so no value reaches disk."""
    configured = os.environ.get("GITHUB_TOKEN")
    recognizable = bool(
        (configured and configured in text) or SECRET_TOKEN_PATTERN.search(text)
        or CREDENTIAL_VALUE.search(text) or any(pattern.search(text) for pattern, _ in SECRET_PATTERNS)
    )


    if recognizable:
        return True
    parsed = WorkflowLoader().load_string(text)
    return parsed.workflow is not None and bool(PlaintextSecretRule().evaluate(parsed.workflow))


def store_workflow(path, body, blob):
    """Verify the content hash before writing an anonymously named cache file."""
    actual = hashlib.sha1(f"blob {len(body)}\0".encode() + body, usedforsecurity=False).hexdigest()
    if actual != blob:
        return "changed"
    try:
        text = body.decode("utf-8")
    except UnicodeError:
        return "invalid_encoding"
    if credential_signal(text):
        return "credential_withheld"
    path.write_bytes(body)
    return "cached"


class FetchError(Exception):
    """A public endpoint did not return a usable result."""

    def __init__(self, status):
        self.status = status
        super().__init__(f"Public fetch failed ({status}).")


class Collector:
    def __init__(self, session, token):
        self.session = session
        self.headers = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": API_VERSION}
        if token:
            self.headers["Authorization"] = "Bearer " + token

    def fetch(self, url, *, params=None, raw=False):
        if raw:
            try:
                validate_download_url(url)
            except GitHubClientError:
                raise FetchError("unexpected_raw_url") from None
            if urlsplit(url).query:
                raise FetchError("unexpected_raw_url")
        elif not url.startswith(API + "/"):
            raise FetchError("unexpected_api_url")
        for attempt in range(3):
            try:
                with self.session.get(
                    url, params=params, headers={} if raw else self.headers,
                    timeout=(4, 10), allow_redirects=False, stream=True,
                ) as response:
                    status = response.status_code
                    if status == 200:
                        body = read_bounded_response(response, MAX_WORKFLOW_BYTES if raw else 2 * MAX_WORKFLOW_BYTES)
                        return body if raw else json.loads(body)
                    limited = status == 429 or (status == 403 and (
                        response.headers.get("X-RateLimit-Remaining") == "0"
                        or "Retry-After" in response.headers
                    ))
                    if not limited and status not in (500, 502, 503, 504):
                        raise FetchError(status)
                    wait = 2 ** attempt
                    if limited:
                        retry = response.headers.get("Retry-After", "")
                        reset = response.headers.get("X-RateLimit-Reset", "")
                        if retry.isdigit():
                            wait = max(wait, int(retry))
                        elif reset.isdigit():
                            wait = max(wait, int(reset) - int(time.time()) + 1)
                        else:
                            wait = 60
                        if wait > 60 or attempt == 2:
                            raise FetchError("rate_limited")
            except (requests.RequestException, ValueError, GitHubClientError):
                raise FetchError("invalid_or_unavailable_response") from None
            if attempt < 2:
                time.sleep(wait)
        raise FetchError("retry_exhausted")


def select_repositories(collector):
    rng = random.Random(SEED)
    selected, queries = [], []
    seen = set()
    for language in LANGUAGES:
        query = f"language:{language} stars:>=1000 is:public fork:false archived:false"
        params = {"q": query, "sort": "stars", "order": "desc", "per_page": POOL_SIZE, "page": 1}
        record = dict(params)
        queries.append(record)
        try:
            payload = collector.fetch(API + "/search/repositories", params=params)
            if not isinstance(payload, dict) or not isinstance(payload.get("items"), list):
                raise FetchError("invalid_search")
        except FetchError as exc:
            record["status"] = exc.status
            continue
        pool = sorted({
            item["full_name"] for item in payload["items"] if isinstance(item, dict)
            and item.get("private") is False and isinstance(item.get("full_name"), str)
            and SLUG.fullmatch(item["full_name"]) and item["full_name"].lower() not in seen
        }, key=str.lower)
        cohort = rng.sample(pool, min(PER_LANGUAGE, len(pool)))
        seen.update(slug.lower() for slug in cohort)
        selected.append(cohort)
        record.update({"pool_size": len(pool), "selected": len(cohort), "incomplete": bool(payload.get("incomplete_results"))})
    # Alternate language strata so a truncated run samples across all buckets.
    return [cohort[i] for i in range(PER_LANGUAGE) for cohort in selected if i < len(cohort)], queries


def collect_repository(client, slug, repo_id, cache):
    try:
        entries = client.fetch(f"{API}/repos/{slug}/contents/.github/workflows")
    except FetchError as exc:
        return {"repo": repo_id, "status": "no_workflows" if exc.status == 404 else str(exc.status), "files": []}
    if not isinstance(entries, list):
        return {"repo": repo_id, "status": "invalid_listing", "files": []}
    files = []
    for item in entries:
        if not isinstance(item, dict) or item.get("type") != "file":
            continue
        filename = item.get("name")
        if not isinstance(filename, str) or not filename.endswith((".yml", ".yaml")):
            continue
        private_path = cache / f"{repo_id}-w{len(files) + 1:03d}.yml"
        record = {"status": "invalid_metadata"}
        files.append(record)
        url, sha = item.get("download_url"), item.get("sha")
        if not isinstance(url, str) or not isinstance(sha, str) or not re.fullmatch(r"[0-9a-f]{40}", sha):
            continue
        try:
            body = client.fetch(url, raw=True)
            record["status"] = store_workflow(private_path, body, sha)
        except FetchError as exc:
            record["status"] = str(exc.status)
        if record["status"] == "cached":
            record["file"] = private_path.name
        elif record["status"] == "credential_withheld":
            record["indicator"] = {"rule": "credential-pattern", "marker": "****"}
    return {"repo": repo_id, "status": "listed", "files": files}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cache", type=Path, default=CACHE)
    args = parser.parse_args()
    args.cache.mkdir(parents=True, exist_ok=False)
    token = os.environ.get("GITHUB_TOKEN", "").strip()
    repositories = []
    with GitHubSession() as session:
        client = Collector(session, token)
        capacity = client.fetch(API + "/rate_limit")
        available = capacity["resources"]["core"]["remaining"]
        selection, queries = select_repositories(client)
        candidate_count = min(available, len(selection))
        for index, slug in enumerate(selection[:candidate_count], 1):
            result = collect_repository(client, slug, f"r{index:03d}", args.cache)
            repositories.append(result)
            if result["status"] == "rate_limited":
                break
            if index % 10 == 0:
                print(f"Attempted {index} repository workflow listings", flush=True)
    snapshot = {
        "method": {
            "date_utc": datetime.now(UTC).date().isoformat(), "api_version": API_VERSION,
            "seed": SEED, "queries": queries, "selected": len(selection),
            "authenticated": bool(token), "initial_core_remaining": available,
            "unattempted": len(selection) - len(repositories),
            "bias": "Uniform within top-star slices by language. Highly popular projects are overrepresented.",
        },
        "repositories": repositories,
    }
    (args.cache / "snapshot.json").write_text(json.dumps(snapshot, indent=2) + "\n", encoding="utf-8")
    print(f"Selected {len(selection)} repositories, attempted {len(repositories)} listings", flush=True)


if __name__ == "__main__":
    main()
