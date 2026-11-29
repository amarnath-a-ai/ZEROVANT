"""Server-configured GitHub integration and authenticated webhook handling."""

import hashlib
import hmac
import os
import re
from threading import Lock
from typing import Any

import requests

from app.ingest.github_client import (
    GitHubAuthError,
    GitHubClientError,
    GitHubNetworkError,
    GitHubResourceNotFoundError,
    GitHubSession,
    GitHubSSRFError,
    parse_and_validate_github_url,
    read_bounded_response,
)
from app.pipeline import run_scan
from app.storage.repository import ScanRepository

WEBHOOK_MAX_BYTES = 1024 * 1024
WEBHOOK_SCAN_LOCK = Lock()


class WebhookRepositoryDenied(PermissionError):
    """The webhook repository is outside the configured scan allowlist."""


def get_active_token() -> str:
    return os.environ.get("GITHUB_TOKEN", "").strip()


def get_webhook_secret() -> str:
    return os.environ.get("GITHUB_WEBHOOK_SECRET", "")


def _github_json(path: str, params: dict[str, Any] | None = None) -> Any:
    """Read bounded JSON from the GitHub API without redirects."""
    token = get_active_token()
    headers = {"Accept": "application/vnd.github+json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    try:
        with GitHubSession() as session:
            response = session.get(
                f"https://api.github.com/{path}", headers=headers, params=params,
                timeout=(3.05, 10), stream=True, allow_redirects=False,
            )
            try:
                if response.status_code == 401:
                    raise GitHubAuthError("GitHub rejected the configured token.")
                if response.status_code == 404:
                    raise GitHubResourceNotFoundError("GitHub resource not found.")
                if response.status_code != 200:
                    raise GitHubClientError("Unexpected GitHub API status.")
                response._content = read_bounded_response(response)
                return response.json()
            finally:
                response.close()
    except requests.RequestException:
        raise GitHubNetworkError("GitHub API request failed.") from None
    except ValueError:
        raise GitHubClientError("Invalid GitHub API response.") from None


def _public_fields(record: dict, fields: tuple[str, ...]) -> dict:
    token = get_active_token()
    return {
        key: value.replace(token, "[REDACTED]") if token and isinstance(value, str) else value
        for key in fields
        if isinstance(value := record.get(key), (int, str, bool)) or value is None
    }


def verify_github_token() -> dict:
    if not get_active_token():
        raise GitHubAuthError("Configure GITHUB_TOKEN on the server.")
    data = _github_json("user")
    if not isinstance(data, dict) or not isinstance(data.get("login"), str):
        raise GitHubClientError("Invalid GitHub user response.")
    return _public_fields(data, ("login", "id", "name", "type"))


def list_user_repositories(limit: int = 30) -> list[dict]:
    if not get_active_token():
        raise GitHubAuthError("Configure GITHUB_TOKEN on the server.")
    repos = _github_json("user/repos", {"per_page": limit, "sort": "updated", "direction": "desc"})
    if not isinstance(repos, list):
        raise GitHubClientError("Invalid GitHub repository response.")
    fields = ("id", "name", "full_name", "html_url", "default_branch", "private", "updated_at")
    return [_public_fields(repo, fields) for repo in repos[:limit] if isinstance(repo, dict)]


def _repository_slug(owner: Any, repo: Any) -> str:
    if not all(isinstance(part, str) and re.fullmatch(r"[a-zA-Z0-9_.-]{1,100}", part)
               and part not in (".", "..") for part in (owner, repo)):
        raise GitHubSSRFError("Invalid GitHub identifier.")
    return f"{owner}/{repo}"


def list_repository_branches(owner: str, repo: str) -> list[str]:
    slug = _repository_slug(owner, repo)
    branches = _github_json(f"repos/{slug}/branches", {"per_page": 50})
    if not isinstance(branches, list):
        raise GitHubClientError("Invalid GitHub branch response.")
    names = [_public_fields(branch, ("name",)).get("name") for branch in branches[:50]
             if isinstance(branch, dict)]
    return [name for name in names if isinstance(name, str)]


def verify_webhook_signature(payload_bytes: bytes, signature_header: str | None, secret: str) -> bool:
    if not secret or not signature_header or not re.fullmatch(r"sha256=[0-9a-f]{64}", signature_header):
        return False
    computed = hmac.new(secret.encode("utf-8"), payload_bytes, hashlib.sha256).hexdigest()
    return hmac.compare_digest(computed, signature_header[7:])


def _webhook_slug(owner: Any, name: Any) -> str:
    slug = _repository_slug(owner, name)
    if not re.fullmatch(r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,37}[a-zA-Z0-9])?", owner):
        raise ValueError("Invalid GitHub repository owner.")
    # Use the same canonical path as the scanner. Reject aliases such as a .git suffix.
    actual_owner, actual_name, _ = parse_and_validate_github_url(f"https://github.com/{slug}")
    if (actual_owner, actual_name) != (owner, name) or name.lower().endswith(".git"):
        raise ValueError("Invalid GitHub repository name.")
    return slug


def authorize_webhook_repository(payload: dict[str, Any]) -> str:
    """Resolve a validated slug and enforce the server's exact repository allowlist."""
    repo = payload.get("repository")
    if not isinstance(repo, dict) or not isinstance(repo.get("owner"), dict):
        raise ValueError("Missing webhook repository.")
    slug = _webhook_slug(repo["owner"].get("login"), repo.get("name"))
    configured = os.environ.get("ZEROVANT_ALLOWED_REPOS", "").strip()
    if not configured:
        raise WebhookRepositoryDenied("Webhook scan refused. Set ZEROVANT_ALLOWED_REPOS on the server.")
    try:
        allowed = {
            _webhook_slug(*entry.strip().split("/", maxsplit=1)).lower()
            for entry in configured.split(",") if entry.strip()
        }
    except (TypeError, ValueError):
        raise WebhookRepositoryDenied(
            "Webhook scan refused. ZEROVANT_ALLOWED_REPOS must contain comma-separated owner/name entries."
        ) from None
    if slug.lower() not in allowed:
        raise WebhookRepositoryDenied("Webhook scan refused. Repository is not in ZEROVANT_ALLOWED_REPOS.")
    return slug


def process_webhook_event(
    event_type: str,
    payload: dict[str, Any],
    repository_storage: ScanRepository,
    *,
    slug: str,
) -> dict[str, Any]:
    if event_type not in ("push", "pull_request"):
        return {"status": "ignored"}
    if event_type == "push":
        if payload.get("deleted") is True:
            return {"status": "ignored"}
        sha = payload.get("after")
    else:
        pull_request = payload.get("pull_request")
        if not isinstance(pull_request, dict) or not isinstance(pull_request.get("head"), dict):
            raise ValueError("Missing pull request head.")
        if payload.get("action") not in ("opened", "reopened", "synchronize"):
            return {"status": "ignored"}
        sha = pull_request["head"].get("sha")
    if not isinstance(sha, str) or not re.fullmatch(r"[0-9a-f]{40}", sha):
        raise ValueError("Missing or invalid webhook commit SHA.")
    if sha == "0" * 40:
        return {"status": "ignored"}
    url = f"https://github.com/{slug}"
    scan_id = run_scan(
        source=url, source_type="github_repo", repo_name=slug, repo_url=url, ref=sha,
        commit_sha=sha, repository=repository_storage,
    )
    scan = repository_storage.get_scan(scan_id)
    return {
        "status": "completed",
        "scan_id": scan_id,
        "repository": slug,
        "ref": sha,
        "risk_score": scan.get("repo_score") if scan else 0,
        "findings_count": scan.get("finding_count") if scan else 0,
        "chains_count": len(scan.get("chains", [])) if scan else 0,
    }
