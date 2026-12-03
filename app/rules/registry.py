"""Rule registry for discovering, registering, and running static security rules."""

import logging

from app.parser.model import Workflow
from app.rules.base import BaseRule, Finding
from app.secret_scan import secret_scope

logger = logging.getLogger(__name__)


class RuleEvaluationError(RuntimeError):
    """A scan cannot claim completeness after a rule fails."""


class RuleRegistry:
    """Registry maintaining all active security audit rules."""

    def __init__(self):
        self._rules: dict[str, BaseRule] = {}

    def register(self, rule_class: type[BaseRule]) -> None:
        """Register a rule class."""
        rule_instance = rule_class()
        self._rules[rule_instance.id] = rule_instance

    def get_rule(self, rule_id: str) -> BaseRule | None:
        """Get a registered rule by its ID."""
        return self._rules.get(rule_id)

    def list_rules(self) -> list[BaseRule]:
        """Return all registered rules."""
        return list(self._rules.values())

    def evaluate_all(self, workflow: Workflow) -> list[Finding]:
        """Run all registered rules against a parsed workflow and return aggregated findings."""
        with secret_scope([workflow]):
            findings: list[Finding] = []
            for rule_id, rule in self._rules.items():
                try:
                    rule_findings = rule.evaluate(workflow)
                    findings.extend(rule_findings)
                except Exception:
                    logger.error("Error evaluating rule %s.", rule_id)
                    raise RuleEvaluationError("Security rule evaluation failed; no complete result is available.") from None

            # Sort findings deterministically by file, line, and rule_id
            findings.sort(key=lambda f: (f.file, f.line, f.rule_id))
            return findings

    def run_all(self, workflow: Workflow) -> list[Finding]:
        """Convenience alias for evaluate_all()."""
        return self.evaluate_all(workflow)


# Global default registry
default_registry = RuleRegistry()
