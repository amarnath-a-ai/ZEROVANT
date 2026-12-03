"""R005: literal credentials and potential sensitive assignments; never verifies validity."""
from app.parser.model import Workflow
from app.rules.base import BaseRule, Finding, Severity
from app.secret_scan import observations_for


class PlaintextSecretRule(BaseRule):
    id = "R005"
    name = "plaintext_secret"
    description = "Workflow contains a credential-shaped literal or potential sensitive hardcoded assignment."
    default_severity = Severity.HIGH
    category = "Secrets Management"
    tags = ["secrets", "credentials", "cwe-798"]
    references = ["https://docs.github.com/en/actions/security-guides/using-secrets-in-github-actions"]

    def evaluate(self, workflow: Workflow) -> list[Finding]:
        findings = []
        for observation in observations_for(workflow):
            # No literal fragments in evidence, identifiers or remediation guidance.
            step = observation.step
            findings.append(Finding(
                id=f"f-r005-{len(findings)+1:04d}", rule_id=self.id,
                title="Potential Hardcoded Credential", severity=Severity.HIGH if observation.confidence == "high" else Severity.MEDIUM,
                file=workflow.file_path, job=observation.job,
                step=(step.name or step.uses or "Script") if step else None,
                line=observation.line,
                evidence=f"A {observation.kind} was found for {observation.key!r} (confidence: {observation.confidence}). "
                         "The value is redacted; activity and validity were not checked. Use a secret reference and review exposure.",
                tags=[*self.tags, "confidence:"+observation.confidence],
            ))
        return findings
