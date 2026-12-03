"""World-writable chmod changes, with no claim of an actual unauthorized access."""
from app.rules.base import BaseRule, Severity
from app.rules.shell import executable, step_commands, supports_posix, world_write


class WorldWritableRule(BaseRule):
    id = "world-writable-permissions"
    name = "world_writable_permissions"
    description = "Command grants filesystem write access to other users"
    default_severity = Severity.MEDIUM
    category = "Runner Security"
    tier = "extension"
    tags = ["filesystem", "cwe-732", "confidence:high"]
    references = ["https://www.gnu.org/software/coreutils/manual/html_node/Changing-Special-Mode-Bits.html"]

    def evaluate(self, workflow):
        findings = []
        for job in workflow.jobs.values():
            if job.uses:
                continue
            for step in job.steps:
                if not step.run or not supports_posix(workflow, job, step):
                    continue
                for offset, tokens, _ in step_commands(step):
                    program, args = executable(tokens)
                    if program == "chmod" and world_write(args):
                        findings.append(self.build_finding(workflow=workflow, job=job, step=step, line=(step.run_line or step.line)+offset,
                            message="This chmod operation grants other-user write access. Restrict the affected paths "
                            "to the required user/group. Actual impact depends on runner isolation, ownership, umask "
                            "and later execution; replacing the mode can break shared-directory behavior."))
        return findings
