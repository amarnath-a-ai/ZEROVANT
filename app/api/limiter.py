"""In-memory client IP rate limiter."""

import threading
import time
from collections import defaultdict
from math import ceil

from flask import current_app, g, jsonify

from app.ingest.github_client import GitHubRateLimitError


class InMemoryRateLimiter:
    """Thread-safe sliding-window rate limiter per client IP."""

    def __init__(self, requests_per_minute: int = 60, max_clients: int = 4096):
        self.requests_per_minute = requests_per_minute
        self.max_clients = max_clients
        self._lock = threading.Lock()
        self._requests: dict[str, list[float]] = defaultdict(list)

    def is_allowed(
        self,
        ip: str,
        limit: int | None = None,
        window_seconds: int = 60,
    ) -> tuple[bool, int]:
        """Check if an IP has exceeded the allowed request count within the window.

        Args:
            ip: Client IP address identifier.
            limit: Maximum requests allowed in the time window (defaults to self.requests_per_minute).
            window_seconds: Duration of the sliding window in seconds (default 60s).

        Returns:
            A tuple (allowed, retry_after_seconds).
        """
        max_requests = limit if limit is not None else self.requests_per_minute
        now = time.monotonic()
        cutoff = now - window_seconds

        with self._lock:
            if ip not in self._requests and len(self._requests) >= self.max_clients:
                expired = [key for key, hits in self._requests.items() if hits[-1] <= cutoff]
                for key in expired:
                    del self._requests[key]
                if len(self._requests) >= self.max_clients:
                    return False, window_seconds
            timestamps = self._requests[ip]
            # Prune timestamps older than window
            valid_timestamps = [t for t in timestamps if t > cutoff]
            self._requests[ip] = valid_timestamps

            if len(valid_timestamps) >= max_requests:
                oldest = valid_timestamps[0]
                retry_after = max(1, int(oldest + window_seconds - now))
                return False, retry_after

            self._requests[ip].append(now)
            return True, 0

    def reset(self) -> None:
        """Clear all rate limit tracking records."""
        with self._lock:
            self._requests.clear()


# Global in-memory rate limiter instance
limiter = InMemoryRateLimiter()


class GuestGitHubCapacityError(GitHubRateLimitError):
    """The application has exhausted its outbound request budget."""


class GuestGitHubCooldownError(GitHubRateLimitError):
    """A previous GitHub response is still inside its cooldown window."""


def defer_guest_github_requests(delay: int):
    """Hold new guest GitHub requests until the observed upstream cooldown ends."""
    current_app.extensions["hosted_guest_github_retry_at"] = time.monotonic() + delay


def reserve_guest_github_request():
    """Share a conservative anonymous GitHub budget within the single web worker."""
    remaining = current_app.extensions.get("hosted_guest_github_retry_at", 0) - time.monotonic()
    if remaining > 0:
        raise GuestGitHubCooldownError("Guest GitHub egress is cooling down.", retry_after=ceil(remaining))
    budget = current_app.extensions["hosted_guest_github_limiter"]
    limit = 28 if current_app.config.get("RENDER_REPOSITORY_GLOBAL") else 40
    allowed, retry_after = budget.is_allowed("global", limit=limit, window_seconds=3600)
    if not allowed:
        raise GuestGitHubCapacityError("Guest GitHub egress budget exhausted.", retry_after=retry_after)


def reserve_hosted_scan_slot():
    """Keep only one scan execution in the hosted web process."""
    if not current_app.extensions["hosted_scan_slots"].acquire(blocking=False):
        return jsonify({"error": {"code": "SCAN_BUSY", "message": "A scan is already processing."}}), 429, {
            "Retry-After": "5",
        }
    g.owns_hosted_scan_slot = True
    return None
