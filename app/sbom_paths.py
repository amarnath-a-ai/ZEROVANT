"""Report literal SBOM path discrepancies as static configuration evidence."""

import re
from dataclasses import dataclass
from itertools import pairwise

from app.parser.model import Step, Workflow

_COMPONENT = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]*")
_WORKSPACE = "${{ github.workspace }}/"


@dataclass(frozen=True)
class SbomPathDiscrepancy:
    producer_line: int
    consumer_line: int


def _workspace_path(value: object) -> tuple[str, ...] | None:
    if not isinstance(value, str):
        return None
    if value.startswith(_WORKSPACE):
        value = value[len(_WORKSPACE):]
    components = value.split("/")
    parts = tuple(part for part in components if part != ".")
    if parts and all(_COMPONENT.fullmatch(part) for part in parts) and parts[-1].endswith(".json"):
        return parts
    return None


def _action(step: Step) -> tuple[str, str] | None:
    ref = step.action_ref
    if ref and not ref.path and not step.if_condition and step.continue_on_error in (None, False):
        return ref.owner.casefold(), ref.repository.casefold()
    return None


def check_sbom_paths(workflow: Workflow) -> list[SbomPathDiscrepancy]:
    """Compare adjacent explicit producer/consumer settings within a job.

    Different paths indicate a discrepancy to review. Another file could
    legitimately exist at the consumer path, so the result does not imply
    missing artifacts, invalid attestations, or a scored vulnerability.
    """
    discrepancies = []
    for job in workflow.jobs.values():
        for producer, consumer in pairwise(job.steps):
            if _action(producer) != ("anchore", "sbom-action"):
                continue
            if _action(consumer) not in {("actions", "attest"), ("actions", "attest-sbom")}:
                continue
            if producer.with_params.get("format") not in ("spdx-json", "cyclonedx-json"):
                continue
            output = _workspace_path(producer.with_params.get("output-file"))
            input_path = _workspace_path(consumer.with_params.get("sbom-path"))
            # Ignore case-only differences across case-insensitive runners.
            if output and input_path and tuple(p.lower() for p in output) != tuple(p.lower() for p in input_path):
                discrepancies.append(SbomPathDiscrepancy(producer.uses_line or producer.line,
                                                         consumer.uses_line or consumer.line))
    return discrepancies
