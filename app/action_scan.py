"""Read the caller's immutable GitHub workflow blobs and report without executing them."""

import base64
import hashlib
import json
import os
import re
import sys
import time
from contextlib import closing
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import quote

from app.analysis import analyze_workflows
from app.ingest.github_client import (
    DEFAULT_MAX_DIR_SIZE,
    DEFAULT_MAX_FILE_SIZE,
    MAX_WORKFLOW_FILES,
    GitHubClient,
    GitHubClientError,
)
from app.parser import load_workflows
from app.reporting import build_result
from app.rules.base import Severity
from app.rules.registry import RuleEvaluationError
from app.secret_scan import secret_scope

EVENTS = {"push", "pull_request", "workflow_dispatch", "schedule"}
SHA = re.compile(r"[a-f0-9]{40}")
SLUG = re.compile(r"[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9_.-]{1,100}")
COMPONENT = re.compile(r"[A-Za-z0-9_.-]{1,120}")
SEVERITIES = list(Severity)


class ActionInputError(ValueError):
    """A bounded, user-facing action failure with no upstream payload details."""


@dataclass(frozen=True)
class ActionConfig:
    repository: str
    commit: str
    event: str
    run_id: str
    run_attempt: str
    target: tuple[str, ...]
    max_risk: float | None
    min_severity: Severity | None
    fail: bool

    @classmethod
    def from_env(cls, env):
        event = env.get("GITHUB_EVENT_NAME", "")
        if event not in EVENTS:
            raise ActionInputError("Use push, pull_request, workflow_dispatch or schedule.")
        repository = env.get("GITHUB_REPOSITORY", "")
        commit = env.get("GITHUB_SHA", "")
        run_id, attempt = env.get("GITHUB_RUN_ID", ""), env.get("GITHUB_RUN_ATTEMPT", "")
        if (not SLUG.fullmatch(repository) or repository.split("/")[1] in {".", ".."}
                or not SHA.fullmatch(commit) or commit == "0" * 40
                or not all(re.fullmatch(r"[1-9][0-9]{0,19}", value) for value in (run_id, attempt))
                or env.get("GITHUB_SERVER_URL") != "https://github.com"):
            raise ActionInputError("The GitHub event context is missing or invalid.")
        path = env.get("ZEROVANT_SCAN_TARGET", ".github/workflows")
        parts = tuple(path.split("/"))
        if (not 1 <= len(parts) <= 8 or len(path) > 240
                or any(not COMPONENT.fullmatch(part) or part in {".", ".."} for part in parts)):
            raise ActionInputError("Use a relative repository workflow path without traversal or special characters.")
        risk = env.get("ZEROVANT_MAX_RISK", "")
        if risk and (not re.fullmatch(r"[0-9]{1,3}(?:\.[0-9]{1,2})?", risk) or float(risk) > 100):
            raise ActionInputError("The maximum risk must be a number from 0 to 100.")
        severity = env.get("ZEROVANT_FAIL_ON_SEVERITY", "").upper()
        if severity and severity not in Severity.__members__:
            raise ActionInputError("Choose INFO, LOW, MEDIUM, HIGH or CRITICAL as the severity threshold.")
        gate = env.get("ZEROVANT_FAIL_ON_THRESHOLD", "false")
        if gate not in {"true", "false"} or (gate == "true" and not (risk or severity)):
            raise ActionInputError("An enabled gate requires a risk or severity threshold and a boolean fail setting.")
        return cls(repository, commit, event, run_id, attempt, parts, float(risk) if risk else None,
                   Severity(severity) if severity else None, gate == "true")

    def context(self) -> dict:
        return {"repository": self.repository, "commit_sha": self.commit, "event": self.event,
                "run_id": self.run_id, "run_attempt": self.run_attempt}


class CommitWorkflows:
    """Read the tree of one trusted commit and verify every returned YAML blob."""

    def __init__(self, client: GitHubClient, config: ActionConfig):
        self.client = client
        self.config = config
        self.api = f"{client.base_url}/repos/{config.repository}/git"
        self.deadline = time.monotonic() + 45

    def _object(self, kind: str, sha: str) -> dict:
        if not isinstance(sha, str) or not SHA.fullmatch(sha):
            raise ActionInputError("GitHub returned an invalid object identifier.")
        response = self.client._make_request(f"{self.api}/{kind}/{sha}", {}, self.deadline)
        self.client._check_response_status(response)
        payload = response.json()
        if not isinstance(payload, dict) or payload.get("sha") != sha:
            raise ActionInputError("GitHub did not return the requested object.")
        return payload

    def _tree(self, sha: str) -> dict:
        tree = self._object("trees", sha)
        entries = tree.get("tree")
        if (tree.get("truncated") is not False or not isinstance(entries, list) or len(entries) > 1000
                or any(not isinstance(row, dict) or not isinstance(row.get("path"), str) for row in entries)):
            raise ActionInputError("GitHub returned an incomplete or oversized workflow tree.")
        by_path = {row["path"]: row for row in entries}
        if len(by_path) != len(entries):
            raise ActionInputError("GitHub returned duplicate tree paths.")
        return by_path

    def read(self) -> list[tuple[str, str]]:
        root = self._object("commits", self.config.commit).get("tree")
        if not isinstance(root, dict):
            raise ActionInputError("GitHub returned no tree for the exact commit.")
        tree = self._tree(root.get("sha"))
        parts = self.config.target
        selected_file = parts[-1].endswith((".yml", ".yaml"))
        directories = parts[:-1] if selected_file else parts
        for name in directories:
            entry = tree.get(name)
            if not entry:
                raise ActionInputError("The selected workflow path does not exist at this commit.")
            if entry.get("type") != "tree" or entry.get("mode") != "040000":
                raise ActionInputError("The workflow directory must be a real Git tree.")
            tree = self._tree(entry.get("sha"))
        candidates = [parts[-1]] if selected_file else sorted(
            name for name in tree if name.endswith((".yml", ".yaml"))
        )
        if not 1 <= len(candidates) <= MAX_WORKFLOW_FILES:
            raise ActionInputError("The target must contain between 1 and 50 workflow files.")
        workflows = []
        remaining = DEFAULT_MAX_DIR_SIZE
        for name in candidates:
            entry = tree.get(name, {})
            if (not COMPONENT.fullmatch(name) or entry.get("type") != "blob"
                    or entry.get("mode") not in {"100644", "100755"}):
                raise ActionInputError("Workflow entries must be regular files with supported names.")
            size = entry.get("size")
            if type(size) is not int or not 0 <= size <= min(DEFAULT_MAX_FILE_SIZE, remaining):
                raise ActionInputError("Workflow data exceeded the byte budget.")
            payload = self._object("blobs", entry.get("sha"))
            if payload.get("encoding") != "base64" or not isinstance(payload.get("content"), str):
                raise ActionInputError("GitHub returned invalid workflow blobs.")
            body = base64.b64decode("".join(payload["content"].splitlines()), validate=True)
            if len(body) != size or payload.get("size") != size:
                raise ActionInputError("GitHub returned a partial workflow blob.")
            object_sha = hashlib.sha1(f"blob {size}\0".encode() + body, usedforsecurity=False).hexdigest()
            if object_sha != entry["sha"]:
                raise ActionInputError("Workflow blob did not match the Git object identifier.")
            remaining -= size
            workflows.append(("/".join((*directories, name)), body.decode("utf-8")))
        return workflows


def audit(config: ActionConfig, snapshot: list[tuple[str, str]]) -> dict:
    workflows = []
    for path, source in snapshot:
        parsed = load_workflows(source, file_path=path)
        if len(parsed) != 1 or not parsed[0].is_valid or not parsed[0].workflow or not parsed[0].workflow.jobs:
            raise ActionInputError("A workflow definition was empty, malformed or outside parser limits.")
        workflows.append(parsed[0].workflow)
    if not workflows:
        raise ActionInputError("There were no workflow definitions to audit.")
    with secret_scope(workflows):
        findings, chains, scores = analyze_workflows(workflows)
        exceeded = (
            (config.max_risk is not None and scores.repo_score > config.max_risk)
            or (config.min_severity is not None
                and any(SEVERITIES.index(f.severity) <= SEVERITIES.index(config.min_severity) for f in findings))
        )
        shared = build_result(findings, chains, scores, repository=config.repository, commit_sha=config.commit, minimal=True)
        # Repository-controlled evidence, names, commands and remediation never enter the reports.
        return {
            "schema_version": 1,
            "provenance": config.context(),
            "workflows": len(workflows),
            "scoring": {"repo_score": scores.repo_score, "severity_distribution": scores.severity_distribution},
            "findings": [
                {"rule_id": f["rule_id"], "severity": f["severity"], "file": f["file"],
                 "line": f["line"], "score": scores.finding_scores[f["id"]]}
                for f in shared["findings"]
            ],
            "chains": [{"type": c.chain_type.value, "score": scores.chain_scores[c.id]} for c in chains],
            "policy": {"status": "threshold_exceeded" if exceeded else "passed",
                       "enforce": config.fail, "max_risk": config.max_risk,
                       "min_severity": config.min_severity.value if config.min_severity else None},
        }


def markdown_summary(report: dict) -> str:
    info = report["provenance"]
    distribution = report["scoring"]["severity_distribution"]
    severity = " · ".join(f"{label.value.title()} {distribution.get(label.value, 0)}" for label in SEVERITIES)
    return (
        "## ZEROVANT workflow audit\n\n"
        f"- Repository and commit: `{info['repository']}` at `{info['commit_sha']}`\n"
        f"- Event and run: `{info['event']}` · `{info['run_id']}` (attempt {info['run_attempt']})\n"
        f"- Repository risk: **{report['scoring']['repo_score']:.2f}/100** (lower is safer)\n"
        f"- Workflows: {report['workflows']} · Findings: {len(report['findings'])} · Chains: {len(report['chains'])}\n"
        f"- Severity counts: {severity}\n"
        f"- Policy: **{report['policy']['status'].replace('_', ' ')}**\n"
    )


def sarif_report(report: dict) -> dict:
    info = report.get("provenance")
    provenance = {"versionControlProvenance": [{
        "repositoryUri": "https://github.com/" + info["repository"], "revisionId": info["commit_sha"],
    }]} if info else {}
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "ZEROVANT"}},
            **provenance,
            "results": [{
                "ruleId": f["rule_id"],
                "level": "error" if f["severity"] in {"HIGH", "CRITICAL"} else "warning",
                "message": {"text": f"{f['severity']} workflow finding ({f['rule_id']})"},
                "locations": [{"physicalLocation": {
                    "artifactLocation": {"uri": quote(f["file"])},
                    "region": {"startLine": max(1, f["line"] or 1)},
                }}],
            } for f in report["findings"]],
        }],
    }


def write_reports(directory: Path, report: dict, env) -> None:
    directory.mkdir(mode=0o700)
    summary = markdown_summary(report)
    files = {"json": ("zerovant.json", json.dumps(report, indent=2) + "\n"),
             "markdown": ("zerovant.md", summary),
             "sarif": ("zerovant.sarif", json.dumps(sarif_report(report), indent=2) + "\n")}
    for name, content in files.values():
        with (directory / name).open("x", encoding="utf-8", newline="\n") as stream:
            stream.write(content)
    with Path(env["GITHUB_STEP_SUMMARY"]).open("a", encoding="utf-8") as stream:
        stream.write(summary)
    with Path(env["GITHUB_OUTPUT"]).open("a", encoding="utf-8", newline="\n") as stream:
        for kind, (name, _) in files.items():
            stream.write(f"{kind}-report={directory / name}\n")
        stream.write(f"risk-score={report['scoring']['repo_score']}\nstatus={report['policy']['status']}\n")


def main(argv=None, env=None) -> int:
    args = sys.argv[1:] if argv is None else argv
    env = os.environ if env is None else env
    try:
        config = ActionConfig.from_env(env)
        token = env.get("GITHUB_TOKEN", "")
        if not token or not env.get("GITHUB_STEP_SUMMARY") or not env.get("GITHUB_OUTPUT"):
            raise ActionInputError("The action needs a GitHub runner and its repository read token.")
        if len(args) != 1 or "\n" in args[0] or "\r" in args[0] or not Path(args[0]).is_absolute():
            raise ActionInputError("The runner report directory is invalid.")
        client = GitHubClient(token=token, timeout=5.0)
        with closing(client.session):
            snapshot = CommitWorkflows(client, config).read()
        result = audit(config, snapshot)
        write_reports(Path(args[0]), result, env)
    except ActionInputError as exc:
        print(f"ZEROVANT: {exc}", file=sys.stderr)
        return 2
    except (GitHubClientError, OSError, ValueError, RecursionError, RuleEvaluationError):
        print("ZEROVANT: commit retrieval or report generation failed.", file=sys.stderr)
        return 2
    return int(config.fail and result["policy"]["status"] == "threshold_exceeded")


if __name__ == "__main__":
    sys.exit(main())
