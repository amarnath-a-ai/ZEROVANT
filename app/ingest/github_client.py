"""Read-only GitHub REST API client for fetching workflow definitions."""

import base64
import json
import os
import re
import time
from collections.abc import Callable
from typing import Any
from urllib.parse import unquote, urlparse

import requests
from requests.auth import HTTPBasicAuth

# Strict identifier regex for GitHub owner and repository names
GITHUB_IDENTIFIER_PATTERN = re.compile(r"^[a-zA-Z0-9_.-]+$")
DEFAULT_MAX_FILE_SIZE = 1 * 1024 * 1024  # 1 MB
DEFAULT_MAX_DIR_SIZE = 2 * 1024 * 1024   # 2 MB
MAX_WORKFLOW_FILES = 50
GUEST_WORKFLOW_FILES = 12
GUEST_WORKFLOW_BYTES = 128 * 1024
GUEST_REPOSITORY_BYTES = 512 * 1024
PUBLIC_OAUTH_REST_LIMIT = 5000
HOSTED_GITHUB_PROXIES = {"direct": None, "pythonanywhere": "http://proxy.server:3128"}


def is_workflow_filename(name: object) -> bool:
    return (isinstance(name, str) and ".." not in name
            and re.fullmatch(r"[A-Za-z0-9_-][A-Za-z0-9_.-]{0,119}\.ya?ml", name) is not None)


class GitHubSession(requests.Session):
    """Disable redirect preparation and environment-provided credentials or proxies."""

    def __init__(self):
        super().__init__()
        self.trust_env = False

    def resolve_redirects(self, *args, **kwargs):
        # Requests may read the redirect body to construct Response.next even with redirects disabled.
        return iter(())


class GitHubClientError(Exception):
    """Base exception for all GitHub API client errors."""
    pass


class GitHubSSRFError(GitHubClientError, ValueError):
    """Raised when a repository URL violates SSRF security boundaries."""
    pass


class GitHubResourceNotFoundError(GitHubClientError):
    """Raised when repository or .github/workflows directory is not found (HTTP 404)."""
    pass


class GitHubRateLimitError(GitHubClientError):
    """Raised when GitHub API rate limits are exceeded (HTTP 403/429)."""

    def __init__(
        self, message: str, reset_timestamp: int | None = None, remaining: int | None = None,
        retry_after: int | None = None, status_code: int | None = None, *, source: str | None = None,
        limit_kind: str | None = None, limit: int | None = None, used: int | None = None,
    ):
        super().__init__(message)
        self.reset_timestamp = reset_timestamp
        self.remaining = remaining
        self.retry_after = retry_after
        self.status_code = status_code
        self.source = source
        self.limit_kind = limit_kind
        self.limit = limit
        self.used = used


class GitHubAuthError(GitHubClientError):
    """Raised when authentication credentials are invalid or missing permissions (HTTP 401)."""
    pass


class GitHubNetworkError(GitHubClientError):
    """Raised on network connection errors or timeouts."""
    pass


class GitHubPayloadTooLargeError(GitHubClientError):
    """Raised when an API response exceeds allowed size limits."""
    pass


def read_bounded_response(
    response: requests.Response, limit: int = DEFAULT_MAX_DIR_SIZE, deadline: float | None = None,
) -> bytes:
    """Bound decompressed bytes and elapsed time while streaming an upstream response."""
    deadline = deadline if deadline is not None else time.monotonic() + 15
    body = bytearray()
    for chunk in response.iter_content(chunk_size=8192):
        if time.monotonic() > deadline:
            raise GitHubNetworkError("GitHub response timed out.")
        if len(body) + len(chunk) > limit:
            raise GitHubPayloadTooLargeError("GitHub response exceeded size limit.")
        body.extend(chunk)
    return bytes(body)


def _numeric_header(response: requests.Response, name: str) -> int | None:
    value = response.headers.get(name, "")
    return int(value) if len(value) <= 12 and value.isascii() and value.isdecimal() else None


def _reports_secondary_limit(response: requests.Response, deadline: float) -> bool:
    """Read only a small JSON error to recognize GitHub's documented secondary-limit message."""
    if "application/json" not in response.headers.get("Content-Type", "").lower():
        return False
    try:
        body = json.loads(read_bounded_response(response, 4096, deadline))
    except (ValueError, RecursionError, requests.RequestException, GitHubClientError):
        return False
    message = body.get("message") if isinstance(body, dict) else None
    return isinstance(message, str) and "secondary rate limit" in message.lower()


def parse_and_validate_github_url(repo_input: str) -> tuple[str, str, str | None]:
    """Validate and parse a GitHub repository URL or slug into (owner, repo, ref).

    Enforces strict SSRF protection:
      - Protocol must be HTTPS
      - Host must strictly be github.com (case-insensitive)
      - No credentials allowed in URL
      - No custom/odd ports allowed (only standard 443)
      - Path traversal (.. or %2e%2e) is strictly prohibited
      - Validates owner and repository names against safe alphanumeric patterns
    """
    if not repo_input or not isinstance(repo_input, str):
        raise ValueError("Repository input must be a non-empty string")

    raw = repo_input.strip()
    if len(raw) > 2048 or re.search(r"[\x00-\x20\x7f\\]", raw):
        raise GitHubSSRFError("Invalid characters in GitHub repository reference.")

    # Reject plain unencrypted HTTP immediately
    if raw.lower().startswith("http://"):
        raise GitHubSSRFError(
            "Insecure HTTP protocol is forbidden. Only encrypted HTTPS (https://github.com) is permitted."
        )

    ref: str | None = None

    if "://" in raw:
        try:
            parsed = urlparse(raw)
            port = parsed.port
        except ValueError:
            raise GitHubSSRFError("Invalid GitHub URL authority.") from None

        if parsed.scheme.lower() != "https":
            raise GitHubSSRFError(f"Unsupported URL scheme '{parsed.scheme}'. Only HTTPS is permitted.")

        if parsed.username is not None or parsed.password is not None:
            raise GitHubSSRFError("Credentials in GitHub URLs are forbidden.")

        hostname = (parsed.hostname or "").lower()
        if hostname != "github.com":
            raise GitHubSSRFError(
                f"Forbidden host '{hostname}'. Only 'github.com' is allowed (SSRF prevention)."
            )

        if port is not None and port != 443:
            raise GitHubSSRFError("Non-standard port is forbidden.")

        if parsed.params or parsed.query or parsed.fragment or "%" in parsed.path:
            raise GitHubSSRFError("Encoded paths, parameters and fragments are forbidden.")
        decoded_path = unquote(parsed.path)
        if ".." in decoded_path or "/." in decoded_path:
            raise GitHubSSRFError("Path traversal sequences are strictly forbidden.")

        path_clean = decoded_path.strip("/")
        parts = [p for p in path_clean.split("/") if p]

        if len(parts) < 2 or "//" in decoded_path:
            raise ValueError("URL does not specify a valid repository path.")

        owner = parts[0]
        repo_name = parts[1]

        # Support URLs like https://github.com/owner/repo/tree/branch-name
        if len(parts) >= 4 and parts[2] in ("tree", "blob"):
            ref = "/".join(parts[3:])
        elif len(parts) != 2:
            raise ValueError("Unsupported GitHub repository path.")

    else:
        # Format: owner/repo or owner/repo@ref
        if ".." in raw or "/" not in raw:
            raise GitHubSSRFError("Path traversal or invalid repository format is forbidden.")

        if "@" in raw:
            slug, ref_candidate = raw.split("@", 1)
            ref = ref_candidate.strip() or None
        else:
            slug = raw

        parts = slug.strip("/").split("/")
        if len(parts) != 2:
            raise ValueError("Expected repository slug in 'owner/repo' format.")

        owner, repo_name = parts[0], parts[1]

    # Clean .git suffix if present
    if repo_name.endswith(".git"):
        repo_name = repo_name[:-4]

    if not all(
        GITHUB_IDENTIFIER_PATTERN.fullmatch(part) and part not in (".", "..") and len(part) <= 100
        for part in (owner, repo_name)
    ):
        raise ValueError("Invalid GitHub repository identifier.")

    return owner, repo_name, ref


def validate_download_url(download_url: str) -> None:
    """Validate that download_url is strictly from raw.githubusercontent.com via HTTPS.

    Prevents SSRF attacks where a malicious or compromised API response directs the client
    to download arbitrary internal/external resources, lookalike domains, or redirects
    to unauthorized endpoints.
    """
    if not download_url or not isinstance(download_url, str):
        raise GitHubSSRFError("download_url must be a non-empty string.")

    raw = download_url.strip()
    if raw.lower().startswith("http://"):
        raise GitHubSSRFError(
            "Insecure HTTP protocol is forbidden in download_url. Only HTTPS is permitted."
        )

    try:
        parsed = urlparse(raw)
        port = parsed.port
    except ValueError:
        raise GitHubSSRFError("Invalid workflow download URL.") from None
    if parsed.scheme.lower() != "https":
        raise GitHubSSRFError(
            f"Unsupported scheme '{parsed.scheme}' in download_url. Only HTTPS is permitted."
        )

    if parsed.username is not None or parsed.password is not None:
        raise GitHubSSRFError("Credentials in download_url are strictly forbidden.")

    hostname = (parsed.hostname or "").lower()
    if hostname != "raw.githubusercontent.com":
        raise GitHubSSRFError(
            f"Forbidden host '{hostname}' in download_url. Only 'raw.githubusercontent.com' is allowed."
        )

    if port is not None and port != 443:
        raise GitHubSSRFError("Non-standard port in download_url is forbidden.")
    decoded = unquote(parsed.path)
    if parsed.fragment or parsed.params or re.search(r"[\x00-\x20\x7f\\%]", decoded):
        raise GitHubSSRFError("Invalid workflow download path.")
    if any(part in (".", "..") for part in decoded.split("/")):
        raise GitHubSSRFError("Path traversal in workflow download URL.")


class GitHubClient:
    """Read-only GitHub REST API client for fetching workflow definitions."""

    def __init__(
        self,
        token: str | None = None,
        base_url: str = "https://api.github.com",
        timeout: float = 10.0,
        max_file_size: int = DEFAULT_MAX_FILE_SIZE,
        session: requests.Session | None = None,
        max_workflow_files: int = MAX_WORKFLOW_FILES,
        max_directory_size: int = DEFAULT_MAX_DIR_SIZE,
        reserve_request: Callable[[], None] | None = None,
    ):
        self._token = os.environ.get("GITHUB_TOKEN", "") if token is None else token
        self.base_url = base_url.rstrip("/")
        if self.base_url != "https://api.github.com":
            raise GitHubSSRFError("Forbidden GitHub API host.")
        self.timeout = timeout
        self.max_file_size = max_file_size
        self.max_workflow_files = max_workflow_files
        self.max_directory_size = max_directory_size
        self._reserve_request = reserve_request
        self._public_oauth: HTTPBasicAuth | None = None
        self._verified_public_repository: str | None = None
        self.session = session or GitHubSession()
        self.session.trust_env = False

        # Set default headers
        self.session.headers.update({
            "Accept": "application/vnd.github.v3+json",
            "User-Agent": "cicd-auditor-static-scanner",
        })
        if self._token:
            self.session.headers["Authorization"] = f"Bearer {self._token}"

    def __repr__(self) -> str:
        # Never expose authentication tokens in string representation
        has_token = bool(self._token)
        return f"<GitHubClient base_url='{self.base_url}' authenticated={has_token}>"

    @classmethod
    def hosted_public(
        cls, egress: str, *, guest_budget: Callable[[], None] | None = None,
        public_oauth: HTTPBasicAuth | None = None,
    ) -> "GitHubClient":
        """Select either anonymous transport or direct app-only REST for a bounded guest."""
        if public_oauth is not None and (guest_budget is None or egress != "direct"):
            raise ValueError("Public GitHub OAuth requires direct, budgeted guest transport.")
        proxy = HOSTED_GITHUB_PROXIES[egress]
        client = cls(token="") if guest_budget is None else cls(
            token="", max_file_size=GUEST_WORKFLOW_BYTES, max_workflow_files=GUEST_WORKFLOW_FILES,
            max_directory_size=GUEST_REPOSITORY_BYTES, reserve_request=guest_budget,
        )
        if proxy:
            client.session.proxies["https"] = proxy
        client._public_oauth = public_oauth
        return client

    def verify_public_repository(self, repo_input: str) -> None:
        """Verify GitHub's public visibility and the requested identity before reading content."""
        if self._public_oauth is None:
            return
        self._verified_public_repository = None
        owner, repo, _ = parse_and_validate_github_url(repo_input)
        slug = f"{owner}/{repo}"
        url = f"{self.base_url}/repos/{slug}"
        response = self._make_request(url, {}, time.monotonic() + self.timeout, public_metadata=True)
        if response.status_code == 404:
            raise GitHubResourceNotFoundError("Public GitHub repository not found.")
        self._check_response_status(response)
        try:
            entry = response.json()
        except ValueError:
            entry = None
        if (not isinstance(entry, dict) or entry.get("private") is not False or entry.get("visibility") != "public"
                or not isinstance(entry.get("full_name"), str) or entry["full_name"].lower() != slug.lower()):
            raise GitHubResourceNotFoundError("Public GitHub repository not found.")
        self._verified_public_repository = url

    def _private_workflow(self, api_url: str, name: str, ref: str, limit: int, deadline: float) -> bytes:
        """Read authenticated content on the fixed REST host, never a supplied download URL."""
        from urllib.parse import quote

        response = self._make_request(f"{api_url}/{quote(name, safe='')}", {"ref": ref}, deadline)
        self._check_response_status(response)
        try:
            obj = response.json()
            if (obj.get("type") != "file" or obj.get("path") != f".github/workflows/{name}"
                    or obj.get("encoding") != "base64"):
                raise ValueError
            body = base64.b64decode("".join(obj["content"].splitlines()), validate=True)
        except (AttributeError, KeyError, TypeError, ValueError):
            raise GitHubClientError("Invalid GitHub workflow content.") from None
        if len(body) > limit:
            raise GitHubPayloadTooLargeError("GitHub workflow exceeded size limit.")
        return body

    def fetch_selected_workflow(self, repo_input: str, name: str, commit: str) -> tuple[str, str]:
        """Fetch one regular workflow from the anonymous commit-pinned listing."""
        if self._token or not is_workflow_filename(name):
            raise GitHubClientError("Invalid public workflow selection.")
        workflows = self._fetch_workflows(
            repo_input, commit, require_pinned=True, private_api=False, selected=name,
        )
        if not workflows:
            raise GitHubResourceNotFoundError("Selected workflow not found at the scanned commit.")
        return workflows[0]

    def fetch_default_branch_commit(self, repo_input: str) -> str:
        """Resolve the newest default-branch commit for an immutable monitoring scan."""
        return self.fetch_commit(repo_input)

    def fetch_commit(self, repo_input: str, ref: str | None = None) -> str:
        """Resolve a GitHub ref through the fixed REST host."""
        owner, repo, _ = parse_and_validate_github_url(repo_input)
        params = {"per_page": 1}
        if ref:
            params["sha"] = ref
        response = self._make_request(
            f"{self.base_url}/repos/{owner}/{repo}/commits",
            params=params, deadline=time.monotonic() + self.timeout,
        )
        if response.status_code == 404:
            raise GitHubResourceNotFoundError("GitHub repository not found.")
        self._check_response_status(response)
        try:
            sha = response.json()[0]["sha"]
            if isinstance(sha, str) and re.fullmatch(r"[0-9a-f]{40}", sha):
                return sha
        except (IndexError, KeyError, TypeError, ValueError):
            pass
        raise GitHubClientError("Invalid GitHub commit listing response.")

    def fetch_workflows(
        self, repo_input: str, ref: str | None = None, *, require_pinned: bool = False
    ) -> list[tuple[str, str]]:
        """Fetch all workflow YAML files from .github/workflows directory of a repository.

        Args:
            repo_input: Full GitHub URL or 'owner/repo' slug.
            ref: Optional git branch or tag reference (overrides ref in URL).
            require_pinned: Refuse incomplete listings and downloads outside the exact commit.

        Returns:
            List of (file_path, raw_yaml_content) tuples.

        Raises:
            GitHubSSRFError: If the repository URL violates SSRF constraints.
            GitHubResourceNotFoundError: If repository or workflows directory does not exist.
            GitHubRateLimitError: If GitHub API rate limit is exceeded.
            GitHubAuthError: If authentication fails.
            GitHubNetworkError: If connection times out or fails.
            GitHubPayloadTooLargeError: If response exceeds maximum byte limits.
        """
        return self._fetch_workflows(repo_input, ref, require_pinned=require_pinned, private_api=False)

    def _fetch_workflows(self, repo_input, ref, *, require_pinned, private_api, selected=None):
        owner, repo, url_ref = parse_and_validate_github_url(repo_input)
        target_ref = ref or url_ref
        if require_pinned and not re.fullmatch(r"[0-9a-f]{40}", target_ref or ""):
            raise GitHubClientError("Monitoring requires a full GitHub commit SHA.")

        api_url = f"{self.base_url}/repos/{owner}/{repo}/contents/.github/workflows"
        params = {"ref": target_ref} if target_ref else {}

        deadline = time.monotonic() + 30
        resp = self._make_request(api_url, params=params, deadline=deadline)

        if resp.status_code == 404:
            raise GitHubResourceNotFoundError(
                f"Repository '{owner}/{repo}' or directory '.github/workflows' not found (HTTP 404)."
            )

        self._check_response_status(resp)

        try:
            items = resp.json()
        except ValueError:
            raise GitHubClientError("Invalid GitHub workflow listing response.") from None

        if not isinstance(items, list):
            if require_pinned:
                raise GitHubClientError("Invalid pinned GitHub workflow listing.")
            raise GitHubResourceNotFoundError(
                f"Path '.github/workflows' in '{owner}/{repo}' is not a directory."
            )
        if len(items) >= 1000:
            raise GitHubPayloadTooLargeError("GitHub workflow listing may be incomplete.")

        candidates = []
        for item in items:
            if not isinstance(item, dict):
                raise GitHubClientError("Invalid GitHub workflow listing item.")
            name = item.get("name", "")
            if not isinstance(name, str) or "/" in name or "\\" in name or not name.endswith((".yml", ".yaml")):
                continue
            if selected is not None and name != selected:
                continue
            candidates.append((name, item))
            if len(candidates) > self.max_workflow_files:
                raise GitHubPayloadTooLargeError("GitHub workflow listing exceeds scan limits.")

        workflows: list[tuple[str, str]] = []
        workflow_paths = set()
        remaining = self.max_directory_size
        for name, item in candidates:
            if remaining <= 0:
                raise GitHubPayloadTooLargeError("GitHub workflow listing exceeds scan limits.")

            file_path = f".github/workflows/{name}"
            if file_path in workflow_paths or item.get("type", None if require_pinned else "file") != "file":
                raise GitHubClientError("Workflow listing must contain unique regular files.")
            if (selected is not None or self._public_oauth is not None) and (
                item.get("path") != file_path or item.get("submodule_git_url")
            ):
                raise GitHubClientError("Invalid workflow path or type in GitHub listing.")
            workflow_paths.add(file_path)

            if private_api:
                if item.get("path") != file_path:
                    raise GitHubClientError("Invalid GitHub workflow listing path.")
                body = self._private_workflow(api_url, name, target_ref, min(remaining, self.max_file_size), deadline)
                try:
                    source = body.decode("utf-8")
                except UnicodeDecodeError:
                    raise GitHubClientError("GitHub workflow was not valid UTF-8.") from None
                remaining -= len(body)
                workflows.append((file_path, source))
                continue

            # If content is present directly in the API response (base64 encoded)
            if item.get("encoding") == "base64" and item.get("content"):
                try:
                    body = base64.b64decode("".join(item["content"].split()), validate=True)
                except (AttributeError, TypeError, ValueError):
                    raise GitHubClientError("Invalid GitHub workflow content.") from None
                if len(body) > min(remaining, self.max_file_size):
                    raise GitHubPayloadTooLargeError("GitHub workflow exceeded size limit.")
                remaining -= len(body)
                workflows.append((file_path, body.decode("utf-8", errors="replace")))
                continue

            # Fall back to download_url
            download_url = item.get("download_url")
            if not download_url:
                raise GitHubClientError("GitHub did not provide all listed workflow content.")
            if require_pinned:
                validate_download_url(download_url)
                download = urlparse(download_url)
                prefix = f"/{owner.lower()}/{repo.lower()}"
                path = unquote(download.path)
                if (
                    path[:len(prefix)].lower() != prefix
                    or path[len(prefix):] != f"/{target_ref}/{file_path}"
                    or download.query
                ):
                    raise GitHubClientError("GitHub workflow download did not match the monitored commit.")
            body = self._download_file_content(download_url, min(remaining, self.max_file_size), deadline)
            remaining -= len(body)
            workflows.append((file_path, body.decode("utf-8", errors="replace")))

        return workflows

    def _make_request(
        self, url: str, params: dict[str, Any], deadline: float, *, public_metadata: bool = False,
    ) -> requests.Response:
        """Execute a bounded GET and attach app authentication only to approved public REST paths."""
        auth = {}
        if self._public_oauth is not None:
            repository = self._verified_public_repository
            metadata_allowed = public_metadata and re.fullmatch(
                r"https://api\.github\.com/repos/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", url,
            )
            content_allowed = repository is not None and url in {
                repository + "/commits", repository + "/contents/.github/workflows",
            }
            if not (metadata_allowed or content_allowed):
                raise GitHubSSRFError("Public OAuth request outside the approved REST paths.")
            auth["auth"] = self._public_oauth
        try:
            timeout = min(self.timeout, deadline - time.monotonic())
            if timeout <= 0:
                raise GitHubNetworkError("GitHub scan request timed out.")
            if self._reserve_request is not None:
                self._reserve_request()
            resp = self.session.get(url, params=params, timeout=timeout, stream=True, allow_redirects=False, **auth)
            try:
                if 300 <= resp.status_code < 400:
                    raise GitHubSSRFError("Redirect detected from GitHub API.")
                if resp.status_code == 200:
                    if self._public_oauth is not None and (
                        _numeric_header(resp, "X-RateLimit-Limit") != PUBLIC_OAUTH_REST_LIMIT
                        or resp.headers.get("X-RateLimit-Resource") != "core"
                    ):
                        raise GitHubAuthError("GitHub did not confirm the public OAuth quota.")
                    resp._content = read_bounded_response(resp, deadline=deadline)
                elif self._reserve_request is not None and resp.status_code in (403, 429):
                    self._check_response_status(resp, diagnostic_deadline=deadline)
                return resp
            finally:
                resp.close()
        except requests.Timeout:
            raise GitHubNetworkError("GitHub API request timed out.") from None
        except requests.RequestException:
            raise GitHubNetworkError("GitHub API network connection error.") from None

    def _download_file_content(self, download_url: str, limit: int, deadline: float) -> bytes:
        """Download raw file content with streaming size-limit enforcement and SSRF protection."""
        validate_download_url(download_url)
        timeout = min(self.timeout, deadline - time.monotonic())
        if timeout <= 0:
            raise GitHubNetworkError("GitHub scan request timed out.")
        if self._reserve_request is not None:
            self._reserve_request()
        try:
            with self.session.get(
                download_url, headers={"Authorization": None},
                stream=True, timeout=timeout, allow_redirects=False,
            ) as resp:
                if (resp.is_redirect is True) or (300 <= resp.status_code < 400):
                    raise GitHubSSRFError("Redirect detected from GitHub workflow download.")
                self._check_response_status(resp, source="raw")

                return read_bounded_response(resp, limit, deadline)
        except requests.Timeout:
            raise GitHubNetworkError("GitHub workflow download timed out.") from None
        except requests.RequestException:
            raise GitHubNetworkError("GitHub workflow download failed.") from None

    def _check_response_status(
        self, resp: requests.Response, *, source: str = "rest", diagnostic_deadline: float | None = None,
    ) -> None:
        """Check HTTP status codes and raise specific structured exceptions."""
        if resp.status_code == 401:
            raise GitHubAuthError("GitHub authentication failed (HTTP 401). Verify GITHUB_TOKEN.")

        if resp.status_code in (403, 429):
            remaining = _numeric_header(resp, "X-RateLimit-Remaining")
            reset = _numeric_header(resp, "X-RateLimit-Reset")
            kind = None
            if diagnostic_deadline is not None and _reports_secondary_limit(resp, diagnostic_deadline):
                kind = "secondary"
            elif source == "rest" and remaining == 0:
                kind = "primary"
            msg = f"GitHub API rate limit exceeded (HTTP {resp.status_code}). Reset timestamp: {reset}"
            raise GitHubRateLimitError(
                msg, reset_timestamp=reset, remaining=remaining, retry_after=_numeric_header(resp, "Retry-After"),
                status_code=resp.status_code, source=source, limit_kind=kind,
                limit=_numeric_header(resp, "X-RateLimit-Limit"), used=_numeric_header(resp, "X-RateLimit-Used"),
            )

        if resp.status_code >= 400:
            raise GitHubClientError(
                f"GitHub API returned error status {resp.status_code}."
            )


    def fetch_monitor_snapshot(self, repo_input: str, ref: str) -> list[tuple[str, str]]:
        """Distinguish disappearance of the workflow directory from loss of the target."""
        if not re.fullmatch(r"[0-9a-f]{40}", ref):
            raise GitHubClientError("Monitoring requires a full GitHub commit SHA.")
        try:
            return self.fetch_workflows(repo_input, ref, require_pinned=True)
        except GitHubResourceNotFoundError:
            # A 404 for the directory can also mean an inaccessible repository or ref.
            owner, repo, _ = parse_and_validate_github_url(repo_input)
            commit = self._make_request(
                f"{self.base_url}/repos/{owner}/{repo}/commits/{ref}",
                params={}, deadline=time.monotonic() + self.timeout,
            )
            self._check_response_status(commit)
            try:
                if commit.json()["sha"] == ref:
                    return []
            except (ValueError, TypeError, KeyError):
                pass
            raise GitHubClientError("Could not verify exact workflow snapshot.") from None


class GitHubInstallationClient(GitHubClient):
    """Pinned workflow reads with an installation credential scoped to one repository."""

    def fetch_workflows(self, repo_input, ref=None, *, require_pinned=True):
        return self._fetch_workflows(repo_input, ref, require_pinned=True, private_api=True)
