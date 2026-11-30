"""Shared deterministic analysis for the CLI, web pipeline and GitHub Action."""

from pathlib import Path

from app.correlation import Chain, ChainCorrelator
from app.parser.model import Workflow
from app.rules import default_registry
from app.rules.base import Finding
from app.scoring.scorer import ScoringResult, compute_scores


def analyze_workflows(workflows: list[Workflow]) -> tuple[list[Finding], list[Chain], ScoringResult]:
    findings = []
    chains = []
    used_ids = set()
    correlator = ChainCorrelator()
    for workflow in workflows:
        current = default_registry.run_all(workflow)
        for finding in current:
            if finding.id in used_ids:
                stem = Path(workflow.file_path).stem if workflow.file_path else "wf"
                stem_id = f"{finding.id}-{stem}"
                finding.id = stem_id
                occurrence = 2
                while finding.id in used_ids:
                    finding.id = f"{stem_id}-{occurrence}"
                    occurrence += 1
            used_ids.add(finding.id)
        findings.extend(current)
        chains.extend(correlator.correlate(current, workflow=workflow))
    return findings, chains, compute_scores(findings, chains, workflows)
