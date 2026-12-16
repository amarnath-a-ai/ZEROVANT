"""Explicit TLS verification bypasses in bounded, observable contexts."""
import re

from app.rules.base import BaseRule, Severity
from app.rules.context import effective_env
from app.rules.shell import executable, step_commands, supports_posix, tls_bypass

BYPASS = {"GIT_SSL_NO_VERIFY": {"true", "1"}, "NODE_TLS_REJECT_UNAUTHORIZED": {"0"}}


class InsecureTLSRule(BaseRule):
    id = "insecure-tls"
    name = "insecure_tls"
    description = "TLS certificate verification is explicitly disabled"
    default_severity = Severity.MEDIUM
    category = "Transport Security"
    tier = "extension"
    tags = ["tls", "cwe-295", "confidence:high"]
    references = ["https://curl.se/docs/sslcerts.html", "https://www.gnu.org/software/wget/manual/wget.html#HTTPS-_0028SSL_002fTLS_0029-Options"]

    def evaluate(self, workflow):
        findings = []
        for job in workflow.jobs.values():
            if job.uses:
                continue
            for step in job.steps:
                env = effective_env(workflow, job, step)
                bypass = False
                if not step.run:
                    continue
                if supports_posix(workflow, job, step):
                    for _, tokens, _ in step_commands(step):
                        program, args = executable(tokens)
                        inline = {}
                        for token in tokens:
                            if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*=.*", token):
                                break
                            key, value = token.split("=", 1)
                            inline[key] = value
                        effective = env | inline
                        bypass |= tls_bypass(program, args) or any(
                            str(effective.get(k, "")).lower() in bad for k, bad in BYPASS.items())
                    # Environment settings also apply to commands omitted by the bounded
                    # shell inspector; do not infer that unsupported syntax is safe.
                    if not step_commands(step):
                        bypass = any(str(env.get(k, "")).lower() in bad for k, bad in BYPASS.items())
                else:
                    bypass = any(str(env.get(k, "")).lower() in bad for k, bad in BYPASS.items())
                if bypass:
                    findings.append(self.build_finding(workflow=workflow, job=job, step=step, line=step.run_line or step.line,
                        message="This execution context explicitly disables TLS certificate verification. "
                        "An intercepted connection could be trusted. Restore verification or configure the correct CA; "
                        "connection reachability and interception are not established by this scan."))
        return findings
