"""Base definitions for static security rules and findings."""

import hashlib
import os
import re
from abc import ABC, abstractmethod
from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any

from app.parser.model import Workflow
from app.secret_scan import CURRENT, redact_literals

SECRET_TOKEN_PATTERN = re.compile(
    r"\b((?:gh[pousr]_[A-Za-z0-9_]{10,})|(?:github_pat_[A-Za-z0-9_]{10,})|(?:AKIA[0-9A-Z]{16})|(?:sk-ant-[A-Za-z0-9_-]{10,})|(?:sk-[A-Za-z0-9_-]{10,})|(?:glpat-[A-Za-z0-9_-]{10,}))\b"
)
PEM_BLOCK_PATTERN = re.compile(
    r"-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----[\s\S]*?(?:-----END (?:[A-Z]+ )?PRIVATE KEY-----|\Z)"
)
SECRET_SETTINGS = (
    "GITHUB_TOKEN", "GITHUB_WEBHOOK_SECRET", "ANTHROPIC_API_KEY",
    "ZEROVANT_GITHUB_APP_CLIENT_SECRET", "ZEROVANT_GITHUB_APP_WEBHOOK_SECRET",
    "ZEROVANT_HOSTED_WEBHOOK_SECRET", "ZEROVANT_MONITOR_TICK_SECRET",
    "ZEROVANT_DATABASE_URL", "ZEROVANT_MIGRATION_DATABASE_URL",
)
TOKEN_PREFIXES = ("ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_", "AKIA", "sk-", "glpat-")


def _configured_secrets():
    return (*CURRENT.get(), *(secret for name in SECRET_SETTINGS if (secret := os.environ.get(name))))


def redact_secret_value(text: str) -> str:
    """Redact raw credentials in finding evidence, retaining at most 4 chars + '[REDACTED]' marker."""
    return _redact(text, _configured_secrets())


def _redact(text, secrets):
    if not text:
        return ""
    for value in secrets:
        text = text.replace(value, "[REDACTED]")

    def _mask(match: re.Match) -> str:
        token = match.group(1)
        return token[:4] + "...[REDACTED]"

    if "-----BEGIN " in text:
        text = PEM_BLOCK_PATTERN.sub("[REDACTED PRIVATE KEY]", text)
    if any(prefix in text for prefix in TOKEN_PREFIXES):
        text = SECRET_TOKEN_PATTERN.sub(_mask, text)
    return redact_literals(text)


def redact_report(value):
    """Sanitize display fields in structured records, preserving their types."""
    return _redact_report(value, _configured_secrets())


def _redact_report(value, secrets):
    if isinstance(value, str):
        return _redact(value, secrets)
    if isinstance(value, dict):
        return {(_redact(key, secrets) if isinstance(key, str) else key): _redact_report(item, secrets) for key, item in value.items()}
    if isinstance(value, list):
        return [_redact_report(item, secrets) for item in value]
    return value


class Severity(str, Enum):
    """Finding severity levels aligned with CVSS / GitHub Security Advisory norms."""

    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


@dataclass
class Finding:
    """Security finding produced by a static analysis rule."""

    id: str  # Transient scan ID e.g. 'f-0001'
    rule_id: str
    title: str
    severity: Severity
    file: str
    job: str | None = None
    step: str | None = None
    line: int = 1
    evidence: str = ""
    tags: list[str] = field(default_factory=list)
    base_score: float = 0.0
    fingerprint: str = ""
    advisories: dict[str, Any] | None = None

    def __post_init__(self):
        secrets = _configured_secrets()
        for name in ("title", "file", "job", "step", "evidence"):
            value = getattr(self, name)
            if value:
                setattr(self, name, _redact(value, secrets))
        if not self.fingerprint:
            self.fingerprint = self.compute_fingerprint()

    def compute_fingerprint(self) -> str:
        """Compute a deterministic fingerprint unaffected by upstream line number shifts.

        Calculated as sha256(rule_id:file:job:step_name_or_command:evidence)[:16].
        Never incorporates raw line numbers or step indices.
        """
        step_val = self.step or ""
        evidence_val = self.evidence.strip()
        raw = f"{self.rule_id}:{self.file}:{self.job or ''}:{step_val}:{evidence_val}"
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]

    def to_dict(self) -> dict[str, Any]:
        """Convert finding to standard JSON-serializable dictionary."""
        d = asdict(self)
        if self.advisories is None:
            del d["advisories"]
        d["severity"] = self.severity.value if isinstance(self.severity, Severity) else str(self.severity)
        return redact_report(d)


class BaseRule(ABC):
    """Abstract base class for all CI/CD static security analysis rules."""

    id: str = "R000"
    name: str = "base_rule"
    description: str = "Base static security rule"
    default_severity: Severity = Severity.MEDIUM
    tags: list[str] = []
    references: list[str] = []
    category: str = "General"
    tier: str = "core"  # "core" or "extension"

    @abstractmethod
    def evaluate(self, workflow: Workflow) -> list[Finding]:
        """Analyze a workflow model and return any discovered security findings."""
        pass

    def check(self, workflow: Workflow) -> list[Finding]:
        """Alias for evaluate() to adhere to check(workflow) contract."""
        return self.evaluate(workflow)

    def build_finding(
        self,
        workflow: Workflow,
        line: int,
        message: str,
        job: Any = None,
        step: Any = None,
        severity: Severity | None = None,
        context: dict[str, Any] | None = None,
    ) -> Finding:
        """Helper to build a standardized Finding object."""
        job_id = job.id if hasattr(job, "id") else (str(job) if job else None)
        step_display = ""
        if step is not None:
            if hasattr(step, "name") and step.name:
                step_display = step.name
            elif hasattr(step, "uses") and step.uses:
                step_display = step.uses
            elif hasattr(step, "run") and step.run:
                step_display = redact_secret_value(step.run.splitlines()[0])[:40]
            else:
                step_display = str(step)

        sev = severity or self.default_severity
        scores = {
            Severity.CRITICAL: 9.0,
            Severity.HIGH: 7.5,
            Severity.MEDIUM: 5.5,
            Severity.LOW: 3.0,
            Severity.INFO: 1.0,
        }
        score = scores.get(sev, 5.0)

        title = self.description.split(".")[0] if self.description else self.name

        return Finding(
            id=f"f-{self.id}-{line}",
            rule_id=self.id,
            title=title,
            severity=sev,
            file=workflow.file_path,
            job=job_id,
            step=step_display or None,
            line=line,
            evidence=message,
            tags=list(self.tags),
            base_score=score,
        )


# Convenient alias
Rule = BaseRule

