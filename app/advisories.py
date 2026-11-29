"""Optional, read-only advisory enrichment for GitHub Actions references."""

import hashlib
import json
import re
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

import requests

from app.ingest.github_client import GitHubClientError, GitHubSession, read_bounded_response
from app.parser.model import ParsedUses, RefType
from app.rules.base import redact_secret_value

OSV_QUERY = "https://api.osv.dev/v1/query"
DEFAULT_CACHE = Path("instance/advisories")
CACHE_TTL = 86400
IDENTIFIER = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}")


@dataclass(frozen=True)
class AdvisoryResult:
    status: str
    ids: tuple[str, ...] = ()

    def as_dict(self):
        return {"status": self.status, "source": "OSV", "ids": list(self.ids)}


class AdvisoryProvider(Protocol):
    def lookup(self, action: ParsedUses) -> AdvisoryResult: ...


def _advisory_ids(values):
    if not isinstance(values, list) or any(
        not isinstance(value, str) or not IDENTIFIER.fullmatch(value) for value in values
    ):
        raise ValueError("Invalid advisory identifiers.")
    return tuple(sorted(set(values)))


class OsvAdvisoryProvider:
    def __init__(self, *, online=False, cache=DEFAULT_CACHE, session=None):
        self.online = online
        self.cache = cache
        self.session = session

    def lookup(self, action):
        if not self.online or not re.fullmatch(
            r"[A-Za-z0-9-]{1,39}/[A-Za-z0-9_.-]{1,100}", f"{action.owner}/{action.repository}"
        ):
            return AdvisoryResult("not checked")
        payload = {"package": {"name": f"{action.owner}/{action.repository}", "ecosystem": "GitHub Actions"}}
        if action.ref_type == RefType.SHA and re.fullmatch(r"[a-fA-F0-9]{40}", action.ref or ""):
            payload["commit"] = action.ref.lower()
        elif action.ref_type == RefType.TAG and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._+-]{0,127}", action.ref or ""):
            payload["version"] = action.ref
        else:
            return AdvisoryResult("not checked")

        key = hashlib.sha256(json.dumps(payload, sort_keys=True).encode()).hexdigest()
        cache_path = self.cache / (key + ".json")
        try:
            with cache_path.open(encoding="utf-8") as source:
                stored = json.loads(source.read(500_000))
            if isinstance(stored, dict) and 0 <= time.time() - stored["time"] < CACHE_TTL:
                ids = _advisory_ids(stored["ids"])
                return AdvisoryResult("found" if ids else "none", ids)
        except (OSError, ValueError, KeyError, TypeError):
            pass

        try:
            if self.session is None:
                with GitHubSession() as session:
                    ids = self._query(session, payload)
            else:
                ids = self._query(self.session, payload)
        except (requests.RequestException, GitHubClientError, ValueError):
            return AdvisoryResult("unavailable")

        try:
            self.cache.mkdir(parents=True, exist_ok=True)
            cache_path.write_text(json.dumps({"time": time.time(), "ids": ids}), encoding="utf-8")
        except OSError:
            pass
        return AdvisoryResult("found" if ids else "none", ids)

    @staticmethod
    def _query(session, payload):
        found = set()
        query = dict(payload)
        for _page in range(4):
            for attempt in range(2):
                with session.post(
                    OSV_QUERY, json=query, timeout=(3, 8), allow_redirects=False, stream=True,
                ) as response:
                    if response.status_code == 200:
                        data = json.loads(read_bounded_response(response, 1024 * 1024))
                        break
                    retry = response.headers.get("Retry-After", "")
                    wait = int(retry) if retry.isdigit() else 1
                    if response.status_code != 429 or attempt or wait > 5:
                        raise ValueError("Advisory provider unavailable.")
                time.sleep(wait)
            if not isinstance(data, dict) or set(data) - {"vulns", "next_page_token"}:
                raise ValueError("Invalid advisory response.")
            entries = data.get("vulns", [])
            if not isinstance(entries, list) or any(not isinstance(entry, dict) for entry in entries):
                raise ValueError("Invalid advisory entries.")
            found.update(_advisory_ids([entry.get("id") for entry in entries if not entry.get("withdrawn")]))
            token = data.get("next_page_token")
            if token in (None, ""):
                return tuple(sorted(found))
            if not isinstance(token, str) or len(token) > 2048 or token == query.get("page_token"):
                raise ValueError("Invalid advisory pagination.")
            query["page_token"] = token
        raise ValueError("Advisory pagination limit exceeded.")


def enrich_findings(findings, workflows, provider: AdvisoryProvider):
    """Check distinct external action references and attach results to matching findings."""
    workflow_by_file = {workflow.file_path: workflow for workflow in workflows}
    results = {}
    for workflow in workflows:
        for job in workflow.jobs.values():
            for action in [job.action_ref, *(step.action_ref for step in job.steps)]:
                if action is None or not action.owner or not action.repository:
                    continue
                key = (action.owner, action.repository, action.ref_type, action.ref)
                label = f"{action.owner}/{action.repository}@{action.ref or ''}"
                if key not in results and label == redact_secret_value(label):
                    results[key] = provider.lookup(action)
    for finding in findings:
        workflow = workflow_by_file.get(finding.file)
        job = workflow.jobs.get(finding.job) if workflow else None
        if job is None:
            continue
        candidates = [
            step for step in job.steps if step.action_ref and (
                finding.line in (step.line, step.uses_line)
                or (finding.step and finding.step in (step.name, step.uses))
            )
        ]
        line_matches = [step for step in candidates if finding.line in (step.line, step.uses_line)]
        candidates = line_matches or candidates
        action = candidates[0].action_ref if len(candidates) == 1 else None
        if not candidates and finding.line in (job.line, job.uses_line):
            action = job.action_ref
        if action is None or not action.owner or not action.repository:
            continue
        key = (action.owner, action.repository, action.ref_type, action.ref)
        if key in results:
            finding.advisories = results[key].as_dict()
    return [
        {"action": f"{owner}/{repo}", "ref": ref, **result.as_dict()}
        for (owner, repo, _, ref), result in results.items()
    ]
