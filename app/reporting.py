"""Versioned shared result contract and compatible legacy projections.

This module introduces no endpoint or storage format. Existing adapters project
only their existing fields; future clients can consume the complete envelope.
"""
import re
from dataclasses import asdict

from app.rules.base import redact_report

SCANNER_VERSION = "1.3.0-rc.1"
RESULT_SCHEMA_VERSION = "1.0"
LIMITATIONS = [
    "Static configuration analysis does not establish exploitation or credential validity.",
    "External IAM, repository settings, action implementations and runtime state are not verified.",
    "Dynamic expressions, unsupported shells and cross-workflow data flow may remain unresolved.",
    "Suggested changes require review; only explicitly validated fixes carry validation evidence.",
]


def serialize_scoring(scores):
    return redact_report(asdict(scores))


def build_result(findings, chains, scores, *, repository=None, commit_sha=None, explanations=None, minimal=False):
    if repository is not None and (not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9_.-]{1,100}", repository)
                                   or repository.split("/")[1] in {".", ".."}):
        raise ValueError("Invalid repository provenance.")
    if commit_sha is not None and not re.fullmatch(r"[a-fA-F0-9]{40}", commit_sha):
        raise ValueError("Invalid commit provenance.")
    rows = [f.to_dict() for f in findings]
    chain_rows = [c.to_dict() for c in chains]
    if minimal:
        rows = [{key: f[key] for key in ("id", "rule_id", "severity", "file", "line", "base_score", "fingerprint")} for f in rows]
        chain_rows = [{key: c[key] for key in ("id", "chain_type", "finding_ids", "chain_score")} for c in chain_rows]
    return redact_report({
        "schema_version": RESULT_SCHEMA_VERSION, "scanner_version": SCANNER_VERSION,
        "analysis_type": "static", "attack_paths_hypothetical": True,
        "provenance": {"repository": repository, "commit_sha": commit_sha},
        "findings": rows, "chains": chain_rows, "scoring": serialize_scoring(scores),
        "remediation": {} if minimal else (explanations or {}),
        "limitations": list(LIMITATIONS), "disclosure": "minimal" if minimal else "full",
    })
