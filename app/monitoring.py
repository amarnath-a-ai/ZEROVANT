"""Process bounded due jobs without running returned workflow code."""

import hashlib
import json
import secrets
import time
from collections import Counter
from contextlib import closing
from typing import TYPE_CHECKING

import click
from flask import current_app
from flask.cli import with_appcontext

from app.ingest.github_client import (
    GitHubClient,
    GitHubClientError,
    GitHubInstallationClient,
    GitHubRateLimitError,
)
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
    if claim.track_workflows:
        return _check_snapshot(accounts, claim, client, claim.repository, commit)
    return _save_scan(accounts, claim, client, claim.repository, commit)


def _save_scan(accounts, claim, client, slug, commit, *, name=None, snapshot=None, digest=None, historical=False):
    scope = (f"{claim.account_id.workspace_id}:github-app:{claim.github_repo_id}"
             if claim.github_repo_id else claim.id)
    fingerprint = hashlib.sha256(f"{scope}:{commit}".encode("ascii")).hexdigest()
    scan_id = "scan-" + fingerprint[:32]
    repository = accounts.repository_for(claim.account_id)
    if repository.get_scan(scan_id) is None:
        try:
            run_scan(
                source=slug, source_type="github_repo", ref=commit, commit_sha=commit, repo_name=name,
                repo_url=f"https://github.com/{slug}" if name else None, workflow_snapshot=snapshot,
                repository=repository, github_client=client, require_complete_source=True, scan_id=scan_id,
            )
        except DatabaseIntegrityError:
            # A worker can finish after its lease expired. Accept only the committed duplicate.
            if repository.get_scan(scan_id) is None:
                raise
    saved_scan = repository.get_scan(scan_id)
    if saved_scan is None or saved_scan["commit_sha"] != commit:
        raise StorageError("Monitored scan was not stored at the requested commit.")
    return MonitorResult("scanned", commit, saved_scan["repo_id"], scan_id, digest, historical)


def _check_snapshot(accounts, claim, client, slug, commit, *, name=None, historical=False):
    snapshot = client.fetch_monitor_snapshot(slug, commit)
    encoded = json.dumps(sorted(snapshot), ensure_ascii=True, separators=(",", ":")).encode("ascii")
    digest = hashlib.sha256(encoded).hexdigest()
    if digest == claim.workflow_digest:
        return MonitorResult("unchanged", commit, workflow_digest=digest, historical=historical)
    return _save_scan(accounts, claim, client, slug, commit, name=name, snapshot=snapshot, digest=digest,
                      historical=historical)


def _check_app_repository(accounts, claim, app_access):
    if app_access is None:
        return MonitorResult("unconfigured"), int(time.time()) + claim.interval_hours * 3600
    from app.integrations.github_app import (
        AppDenied,
        AppThrottled,
        AppUnavailable,
        authorize_repository,
    )

    app, store = app_access
    try:
        repository, token = authorize_repository(app, store, claim.account_id, claim.github_repo_id)
    except AppDenied:
        return MonitorResult("revoked"), 0
    except AppThrottled as error:
        return MonitorResult("rate_limited"), int(time.time()) + error.retry_after
    except AppUnavailable:
        return MonitorResult("unavailable"), 0
    client = GitHubInstallationClient(token=token)
    with closing(client.session):
        head = client.fetch_default_branch_commit(repository.name)
        commit = claim.target_sha or head
        historical = commit != head
        if commit == claim.commit_sha:
            return MonitorResult("unchanged", historical=historical), 0
        result = _check_snapshot(
            accounts, claim, client, repository.name, commit, name=repository.key,
            historical=historical,
        )
    return result, 0


def run_due_monitors(
    accounts: "AccountStore | PostgresAccounts", monitors: "MonitorStore | PostgresMonitorStore",
    limit: int, *, egress: str = "direct", app_access=None,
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
                allowed, delay = accounts.admit_scan(claim.account_id, manual=False) if (
                    claim.attempts <= 4 and hasattr(accounts, "admit_scan")
                ) else (True, 0)
                if claim.attempts > 4:
                    result = MonitorResult("retry_exhausted")
                elif allowed and claim.github_repo_id:
                    result, reset_at = _check_app_repository(accounts, claim, app_access)
                elif allowed:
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

            if claim.track_workflows and result.status in {"rate_limited", "unavailable", "storage_error"}:
                previous = claim.attempts - 1 if claim.target_sha else claim.failures
                delay = 60 * 2 ** min(previous, 3)
                reset_at = max(reset_at, int(time.time()) + delay + secrets.randbelow(delay // 2 + 1))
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


def run_requested_monitor(accounts, monitors, principal, monitor_id, *, client, app_access=None):
    """Run one authorized on-demand job through the existing scanner and lease completion."""
    claim = monitors.claim_requested(principal, monitor_id, int(time.time()))
    if claim is None:
        return "unavailable"
    reset_at = 0
    try:
        allowed, delay = accounts.admit_scan(principal, manual=False)
        if not allowed:
            result = MonitorResult("quota_exhausted")
            reset_at = int(time.time()) + delay
        elif claim.github_repo_id:
            result, reset_at = _check_app_repository(accounts, claim, app_access)
        else:
            client.verify_public_repository(claim.repository)
            result = _check_repository(accounts, claim, client)
    except GitHubRateLimitError as error:
        result = MonitorResult("rate_limited")
        reset_at = max(int(time.time()) + (error.retry_after or 60), error.reset_timestamp or 0)
    except GitHubClientError:
        result = MonitorResult("unavailable")
        reset_at = int(time.time()) + 60
    except IncompleteWorkflowScan:
        result = MonitorResult("incomplete")
    except StorageError:
        result = MonitorResult("storage_error")
        reset_at = int(time.time()) + 60
    return result.status if monitors.finish(claim, result, int(time.time()), not_before=reset_at) else "lease_expired"


def configured_app_access(extensions):
    app = extensions.get("github_app")
    return (app, extensions["github_app_store"]) if app is not None else None


@click.command("monitor-due")
@click.option("--limit", type=click.IntRange(1, 20), default=3, show_default=True)
@with_appcontext
def monitor_due(limit: int):
    """Process the next due hosted repository checks and exit."""
    try:
        results = run_due_monitors(
            current_app.extensions["hosted_accounts"], current_app.extensions["hosted_monitors"], limit,
            egress=current_app.config["HOSTED_GITHUB_EGRESS"],
            app_access=configured_app_access(current_app.extensions),
        )
    except StorageError:
        raise click.ClickException("Repository monitoring storage is unavailable.") from None
    if not results:
        click.echo("No due repository checks.")
        return
    click.echo(", ".join(f"{status}: {count}" for status, count in sorted(results.items())))
    if results["storage_error"]:
        raise click.ClickException("A repository check could not store its scan.")
