"""Process bounded due jobs without running returned workflow code."""

import hashlib
import time
from collections import Counter

import click
from flask import current_app
from flask.cli import with_appcontext

from app.ingest.github_client import GitHubClient, GitHubClientError, GitHubRateLimitError
from app.pipeline import IncompleteWorkflowScan, run_scan
from app.storage.accounts import AccountStore
from app.storage.errors import DatabaseIntegrityError, StorageError
from app.storage.monitors import MonitorClaim, MonitorResult, MonitorStore
from app.storage.repository import ScanRepository


def _check_repository(accounts: AccountStore, claim: MonitorClaim, client: GitHubClient) -> MonitorResult:
    commit = client.fetch_default_branch_commit(claim.repository)
    if commit == claim.commit_sha:
        return MonitorResult("unchanged")

    fingerprint = hashlib.sha256(f"{claim.id}:{commit}".encode("ascii")).hexdigest()
    scan_id = "scan-" + fingerprint[:32]
    repository = ScanRepository(accounts.workspace_path(claim.account_id), hosted_workspace=True)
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


def run_due_monitors(accounts: AccountStore, monitors: MonitorStore, limit: int, *, egress: str = "direct") -> Counter:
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
                result = _check_repository(accounts, claim, client)
            except GitHubRateLimitError as exc:
                result = MonitorResult("rate_limited")
                reset_at = min(exc.reset_timestamp or 0, int(time.time()) + 86400)
            except GitHubClientError:
                result = MonitorResult("unavailable")
            except IncompleteWorkflowScan:
                result = MonitorResult("incomplete")
            except StorageError:
                result = MonitorResult("storage_error")

            recorded = monitors.finish(claim, result, int(time.time()), not_before=reset_at)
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
    results = run_due_monitors(
        current_app.extensions["hosted_accounts"], current_app.extensions["hosted_monitors"], limit,
        egress=current_app.config["HOSTED_GITHUB_EGRESS"],
    )
    if not results:
        click.echo("No due repository checks.")
        return
    click.echo(", ".join(f"{status}: {count}" for status, count in sorted(results.items())))
    if results["storage_error"]:
        raise click.ClickException("A repository check could not store its scan.")
