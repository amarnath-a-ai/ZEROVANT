"""Process bounded due jobs without running returned workflow code."""

import hashlib
import time
from collections import Counter
from typing import TYPE_CHECKING

import click
from flask import current_app
from flask.cli import with_appcontext

from app.ingest.github_client import GitHubClient, GitHubClientError, GitHubRateLimitError
from app.pipeline import IncompleteWorkflowScan, run_scan
from app.storage.accounts import AccountStore
from app.storage.errors import DatabaseIntegrityError, StorageError
from app.storage.monitors import MonitorClaim, MonitorResult, MonitorStore

if TYPE_CHECKING:
    from app.storage.postgres_hosted import PostgresAccounts
    from app.storage.postgres_monitors import PostgresMonitorStore


def _check_repository(accounts, claim: MonitorClaim, client: GitHubClient) -> MonitorResult:
    commit = client.fetch_default_branch_commit(claim.repository)
    if commit == claim.commit_sha:
        return MonitorResult("unchanged")

    fingerprint = hashlib.sha256(f"{claim.id}:{commit}".encode("ascii")).hexdigest()
    scan_id = "scan-" + fingerprint[:32]
    repository = accounts.repository_for(claim.account_id)
    if repository.get_scan(scan_id) is None:
        try:
            run_scan(
                source=claim.repository, source_type="github_repo", ref=commit, commit_sha=commit,
                repository=repository, github_client=client, require_complete_source=True, scan_id=scan_id,
            )
        except DatabaseIntegrityError:
            # A worker can finish after its lease expired. Accept only the committed duplicate.
            if repository.get_scan(scan_id) is None:
                raise
    saved_scan = repository.get_scan(scan_id)
    if saved_scan is None or saved_scan["commit_sha"] != commit:
        raise StorageError("Monitored scan was not stored at the requested commit.")
    return MonitorResult("scanned", commit, saved_scan["repo_id"], scan_id)


def run_due_monitors(
    accounts: "AccountStore | PostgresAccounts", monitors: "MonitorStore | PostgresMonitorStore",
    limit: int, *, egress: str = "direct",
) -> Counter:
    """Claim at most limit jobs and stop the batch when GitHub throttles the client."""
    results = Counter()
    client = GitHubClient.hosted_public(egress)
    try:
        for _ in range(limit):
            claim = monitors.claim(int(time.time()))
            if claim is None:
                break

            reset_at = 0
            try:
                allowed, delay = accounts.admit_scan(claim.account_id, manual=False) if hasattr(
                    accounts, "admit_scan",
                ) else (True, 0)
                if allowed:
                    result = _check_repository(accounts, claim, client)
                else:
                    result = MonitorResult("quota_exhausted")
                    reset_at = int(time.time()) + delay
            except GitHubRateLimitError as exc:
                result = MonitorResult("rate_limited")
                reset_at = min(exc.reset_timestamp or 0, int(time.time()) + 86400)
            except GitHubClientError:
                result = MonitorResult("unavailable")
            except IncompleteWorkflowScan:
                result = MonitorResult("incomplete")
            except StorageError:
                result = MonitorResult("storage_error")

            try:
                recorded = monitors.finish(claim, result, int(time.time()), not_before=reset_at)
            except StorageError:
                results["storage_error"] += 1
                break
            results[result.status if recorded else "lease_expired"] += 1
            if result.status == "rate_limited":
                break
    finally:
        client.session.close()
    return results


@click.command("monitor-due")
@click.option("--limit", type=click.IntRange(1, 20), default=3, show_default=True)
@with_appcontext
def monitor_due(limit: int):
    """Process the next due hosted repository checks and exit."""
    try:
        results = run_due_monitors(
            current_app.extensions["hosted_accounts"], current_app.extensions["hosted_monitors"], limit,
            egress=current_app.config["HOSTED_GITHUB_EGRESS"],
        )
    except StorageError:
        raise click.ClickException("Repository monitoring storage is unavailable.") from None
    if not results:
        click.echo("No due repository checks.")
        return
    click.echo(", ".join(f"{status}: {count}" for status, count in sorted(results.items())))
    if results["storage_error"]:
        raise click.ClickException("A repository check could not store its scan.")
