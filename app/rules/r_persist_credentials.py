"""Rule 11: persist-credentials: actions/checkout without persist-credentials: false."""

from app.config import TRUSTED_ACTION_OWNERS, UNTRUSTED_CONTEXT_PATTERNS
from app.parser.model import Workflow
from app.rules.base import BaseRule, Finding, Severity
from app.rules.conditions import event_excluded
from app.rules.context import is_checkout
from app.rules.r_curl_pipe_shell import downloads_into_interpreter
from app.rules.shell import supports_posix


class PersistCredentialsRule(BaseRule):
    """Flags actions/checkout when persist-credentials is not set to false in risky jobs."""

    id = "persist-credentials"
    name = "persist_credentials"
    description = (
        "actions/checkout executed without 'persist-credentials: false' in a job that later uses "
        "third-party actions, uploads artifacts, or pushes. Persisted authentication can remain available "
        "to later job operations; its storage mechanism depends on the checkout version."
    )
    default_severity = Severity.HIGH
    category = "credentials"
    tier = "extension"
    tags = ["credentials", "git", "token-leak"]
    references = [
        "https://github.com/actions/checkout#usage"
    ]

    def evaluate(self, workflow: Workflow) -> list[Finding]:
        if not workflow or not workflow.jobs:
            return []

        findings: list[Finding] = []

        for job_id, job in workflow.jobs.items():
            if job.uses:
                continue

            for idx, step in enumerate(job.steps):
                if not is_checkout(step):
                    continue

                persist_val = str(step.with_params.get("persist-credentials", "true")).strip().lower()
                if persist_val == "false":
                    continue

                # Check if subsequent steps use third-party actions, upload artifacts, or push
                has_risky_subsequent_step = False
                risk_reason = ""

                for sub_step in job.steps[idx + 1:]:
                    # A checkout and a later step must share a reachable event.
                    # Reusable workflows inherit the caller's event.
                    if (
                        workflow.triggers
                        and "workflow_call" not in workflow.triggers
                        and all(
                            any(event_excluded(condition, event) for condition in (
                                job.if_condition, step.if_condition, sub_step.if_condition
                            ))
                            for event in workflow.triggers
                        )
                    ):
                        continue

                    # 1. Uploads artifacts
                    ref = sub_step.action_ref
                    if (ref and not ref.path and ref.owner.lower() == "actions"
                            and ref.repository.lower() == "upload-artifact"):
                        has_risky_subsequent_step = True
                        risk_reason = f"subsequent artifact upload '{sub_step.uses}'"
                        break

                    # 2. Uses third-party action
                    if sub_step.uses and sub_step.action_ref:
                        owner = (sub_step.action_ref.owner or "").lower()
                        if owner and owner not in TRUSTED_ACTION_OWNERS:
                            has_risky_subsequent_step = True
                            risk_reason = f"subsequent third-party action '{sub_step.uses}'"
                            break

                    # Observable injection/download sinks can expose retained credentials.
                    if sub_step.run and (
                        any(pattern.search(sub_step.run) for pattern in UNTRUSTED_CONTEXT_PATTERNS)
                        or (supports_posix(workflow, job, sub_step) and downloads_into_interpreter(sub_step.run))
                    ):
                        has_risky_subsequent_step = True
                        risk_reason = "subsequent untrusted interpolation or remote script execution"
                        break

                    # 3. Executes git push
                    if sub_step.run and "git push" in sub_step.run.lower():
                        has_risky_subsequent_step = True
                        risk_reason = "subsequent 'git push' command"
                        break

                if has_risky_subsequent_step:
                    step_display = step.name or step.uses
                    finding_line = step.line
                    findings.append(
                        Finding(
                            id=f"f-persist-cred-{len(findings)+1:04d}",
                            rule_id=self.id,
                            title="actions/checkout Persists Repository Authentication",
                            severity=self.default_severity,
                            file=workflow.file_path,
                            job=job_id,
                            step=step_display,
                            line=finding_line,
                            evidence=(
                                f"Step '{step_display}' runs actions/checkout without 'persist-credentials: false' "
                                f"in a job with {risk_reason}. Persisted authentication remains available to later "
                                "job operations. Storage and exposure depend on the checkout version and runner context."
                            ),
                            tags=list(self.tags),
                            base_score=7.8,
                        )
                    )

        return findings
