"""Shared deterministic analysis for the CLI, web pipeline and GitHub Action."""

from pathlib import Path

from app.correlation import Chain, ChainCorrelator
from app.parser.model import Workflow
from app.rules import default_registry
from app.rules.base import Finding, redact_report, redact_secret_value
from app.scoring.scorer import ScoringResult, compute_scores
from app.secret_scan import secret_scope


def analyze_workflows(workflows: list[Workflow]) -> tuple[list[Finding], list[Chain], ScoringResult]:
    with secret_scope(workflows):
        findings = []
        chains = []
        used_ids = set()
        used_chain_ids = set()
        correlator = ChainCorrelator()
        for workflow in workflows:
            current = default_registry.run_all(workflow)
            for finding in current:
                if finding.id in used_ids:
                    stem = redact_secret_value(Path(workflow.file_path).stem) if workflow.file_path else "wf"
                    stem_id = f"{finding.id}-{stem}"
                    finding.id = stem_id
                    occurrence = 2
                    while finding.id in used_ids:
                        finding.id = f"{stem_id}-{occurrence}"
                        occurrence += 1
                used_ids.add(finding.id)
            findings.extend(current)
            for chain in correlator.correlate(current, workflow=workflow):
                if chain.id in used_chain_ids:
                    old_id = chain.id
                    stem = redact_secret_value(Path(workflow.file_path).stem) if workflow.file_path else "wf"
                    new_id = f"{old_id}-{stem}"
                    occurrence = 2
                    while new_id in used_chain_ids:
                        new_id = f"{old_id}-{stem}-{occurrence}"
                        occurrence += 1
                    chain.id = new_id
                    for node in chain.nodes:
                        node["id"] = new_id + node["id"][len(old_id):]
                    for edge in chain.edges:
                        for key in ("id", "source", "target"):
                            edge[key] = new_id + edge[key][len(old_id):]
                used_chain_ids.add(chain.id)
                chain.nodes = redact_report(chain.nodes)
                chain.edges = redact_report(chain.edges)
                chain.narrative = redact_secret_value(chain.narrative)
                chain.job_id = redact_secret_value(chain.job_id) if chain.job_id else None
                chain.jobs = redact_report(chain.jobs)
                chains.append(chain)
        return findings, chains, compute_scores(findings, chains, workflows)
