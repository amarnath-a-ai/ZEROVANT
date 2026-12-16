"""Opt-in static evidence for two workflow trust boundaries.

The checks operate on parsed workflow models and return locations only.
They do not add scored rules or execute expressions, scripts, or actions.
"""

import re
from collections import Counter, defaultdict
from dataclasses import dataclass

from app.parser.model import Job, Step, Workflow
from app.rules.context import effective_env, effective_permissions, is_checkout
from app.rules.r_script_injection import _untrusted_environment_binding

_NAME = r"[A-Za-z_][A-Za-z0-9_-]*"
_VAR = r"\$(?:\{(?P<braced>[A-Za-z_]\w*)\}|(?P<plain>[A-Za-z_]\w*))"
_RECORD = re.compile(
    r'echo\s+"(?P<key>[A-Za-z_]\w*)=(?P<value>[^"\r\n]*)"\s*'
    r'(?:(?:>>\s*"?\$(?P<redirect>GITHUB_ENV|GITHUB_OUTPUT)"?)|'
    r'(?:\|\s*tee\s+-a\s+"?\$(?P<tee>GITHUB_ENV|GITHUB_OUTPUT)"?))'
)
_COPY = re.compile(r'(?P<dest>[A-Za-z_]\w*)="' + _VAR + '"')
_ENV_REF = re.compile(r"\$\{\{\s*env\.(" + _NAME + r")\s*\}\}")
_OUTPUT_REF = re.compile(r"\$\{\{\s*steps\.(" + _NAME + r")\.outputs\.(" + _NAME + r")\s*\}\}")
_COMMAND = re.compile(r'(?:eval|bash\s+-c|sh\s+-c)\s+"' + _VAR + '"')
_EXPRESSION_COMMAND = re.compile(r'(?:eval|bash\s+-c|sh\s+-c)\s+"(\$\{\{[^"\r\n]+\}\})"')
_LITERAL = re.compile(r"[A-Za-z0-9_./ -]*")
_PATH = re.compile(r"[A-Za-z0-9_-]+(?:[./][A-Za-z0-9_-]+)*")
_ARTIFACT_READ = re.compile(
    r'echo\s+"(?P<key>' + _NAME + r')=\$\(cat\s+(?P<file>[A-Za-z0-9_./-]+)\)"\s*'
    r'>>\s*"?\$GITHUB_OUTPUT"?'
)
_PROTECTED_ENV = ("GITHUB_", "RUNNER_")


@dataclass(frozen=True)
class BoundaryEvidence:
    channel: str
    source_line: int
    sink_line: int
    producer_workflow_index: int | None = None
    consumer_workflow_index: int | None = None
    upload_line: int | None = None


def _always(step: Step) -> bool:
    return not step.if_condition and step.continue_on_error in (None, False)


def _bash(workflow: Workflow, job: Job, step: Step) -> bool:
    shell = step.shell or job.default_shell or workflow.default_shell
    return shell in ("bash", "sh") or (not shell and str(job.runs_on).startswith("ubuntu"))


def _variable(match: re.Match) -> str:
    return match["braced"] or match["plain"]


def command_record_evidence(workflow: Workflow) -> list[BoundaryEvidence]:
    """Track a raw record write that can replace an already observed sibling key."""
    evidence = []
    for job in workflow.jobs.values():
        env_writes = {}
        output_writes = {}
        for step in job.steps:
            if not _always(step) or not _bash(workflow, job, step):
                # Unknown control flow could replace prior values.
                env_writes.clear()
                continue
            if not step.run:
                env_writes.clear()
                continue
            bindings = effective_env(workflow, job, step)
            visible_env = {key: line for key, line in env_writes.items() if key not in step.env}
            start = step.run_line or step.line
            if sink := _EXPRESSION_COMMAND.fullmatch(step.run.strip()):
                env_ref = _ENV_REF.fullmatch(sink[1])
                output_ref = _OUTPUT_REF.fullmatch(sink[1])
                if env_ref and env_ref[1] in visible_env:
                    evidence.append(BoundaryEvidence("GITHUB_ENV", visible_env[env_ref[1]], start))
                if output_ref and output_ref[2] in output_writes.get(output_ref[1], {}):
                    evidence.append(BoundaryEvidence("GITHUB_OUTPUT", output_writes[output_ref[1]][output_ref[2]], start))
            vars_at_sink = dict(visible_env)
            for key, value in step.env.items():
                match = _OUTPUT_REF.fullmatch(str(value))
                if match and match[2] in output_writes.get(match[1], {}):
                    vars_at_sink[key] = output_writes[match[1]][match[2]]

            lines = [line.strip() for line in step.run.splitlines()
                     if line.strip() and not line.lstrip().startswith("#")]
            if len(lines) == 1 and (call := _COMMAND.fullmatch(lines[0])):
                if _variable(call) in vars_at_sink:
                    channel = "GITHUB_ENV" if _variable(call) in visible_env else "GITHUB_OUTPUT"
                    evidence.append(BoundaryEvidence(channel, vars_at_sink[_variable(call)], start))

            untrusted = {key for key, value in bindings.items() if _untrusted_environment_binding(value)}
            untrusted.update(visible_env)
            seen = {"GITHUB_ENV": set(bindings) | set(env_writes), "GITHUB_OUTPUT": set()}
            writes = {"GITHUB_ENV": dict(env_writes), "GITHUB_OUTPUT": {}}
            for line in lines:
                if copy := _COPY.fullmatch(line):
                    is_untrusted = _variable(copy) in untrusted
                    untrusted.discard(copy["dest"])
                    if is_untrusted:
                        untrusted.add(copy["dest"])
                    continue
                record = _RECORD.fullmatch(line)
                if not record:
                    # Abort writer interpretation for compound/unknown scripts.
                    writes["GITHUB_ENV"] = {}
                    writes["GITHUB_OUTPUT"] = {}
                    break
                channel = record["redirect"] or record["tee"]
                key = record["key"]
                if channel == "GITHUB_ENV" and (key.startswith(_PROTECTED_ENV) or key == "NODE_OPTIONS"):
                    continue
                if _LITERAL.fullmatch(record["value"]):
                    writes[channel].pop(key, None)
                elif (value := re.fullmatch(_VAR, record["value"])) and _variable(value) in untrusted:
                    for sibling in seen[channel] - {key}:
                        if channel != "GITHUB_ENV" or (not sibling.startswith(_PROTECTED_ENV)
                                                       and sibling != "NODE_OPTIONS"):
                            writes[channel][sibling] = start
                seen[channel].add(key)
            env_writes = writes["GITHUB_ENV"]
            if step.id:
                output_writes[step.id] = writes["GITHUB_OUTPUT"]
    return list(dict.fromkeys(evidence))


def _action(step: Step, name: str) -> bool:
    ref = step.action_ref
    return bool(ref and not ref.path and f"{ref.owner}/{ref.repository}".lower() == name)


def _literal_path(value: object) -> str | None:
    return value if isinstance(value, str) and _PATH.fullmatch(value) else None


def artifact_boundary_evidence(workflows: list[Workflow]) -> list[BoundaryEvidence]:
    """Require a unique named PR producer and observed artifact-to-checkout link."""
    names = Counter(w.name for w in workflows)
    produced = defaultdict(list)
    for producer_index, producer in enumerate(workflows):
        if "pull_request" not in producer.triggers or names[producer.name] != 1:
            continue
        for job in producer.jobs.values():
            for step in job.steps:
                name = step.with_params.get("name")
                path = _literal_path(step.with_params.get("path"))
                if _action(step, "actions/upload-artifact") and _literal_path(name) and path:
                    produced[(producer.name, name)].append(
                        (producer_index, step.uses_line or step.line, path.rsplit("/", 1)[-1])
                    )

    evidence = []
    for consumer_index, workflow in enumerate(workflows):
        trigger = workflow.triggers.get("workflow_run", {})
        upstream = trigger.get("workflows", []) if isinstance(trigger, dict) else []
        if not isinstance(upstream, list) or len(upstream) != 1 or not isinstance(upstream[0], str):
            continue
        for job in workflow.jobs.values():
            permission = effective_permissions(workflow, job)
            if (job.if_condition or
                    not (permission == "write-all" or isinstance(permission, dict)
                         and permission.get("contents") == "write")):
                continue
            paths = {}
            reads = {}
            for step in job.steps:
                if not _always(step):
                    paths.clear()
                    reads.clear()
                    continue
                if _action(step, "actions/download-artifact"):
                    params = step.with_params
                    name = params.get("name")
                    path = _literal_path(params.get("path"))
                    uploads = produced.get((upstream[0], name), []) if _literal_path(name) else []
                    if (path and len(uploads) == 1
                            and "repository" not in params
                            and params.get("run-id") == "${{ github.event.workflow_run.id }}"
                            and params.get("github-token") in ("${{ github.token }}", "${{ secrets.GITHUB_TOKEN }}")):
                        producer_index, upload_line, member = uploads[0]
                        paths[f"{path}/{member}"] = (step.uses_line or step.line, producer_index, upload_line)
                    else:
                        paths.clear()
                elif step.id and _bash(workflow, job, step) and (read := _ARTIFACT_READ.fullmatch(step.run.strip())):
                    path = _literal_path(read["file"])
                    if path in paths:
                        reads[(step.id, read["key"])] = paths[path]
                elif is_checkout(step):
                    ref = _OUTPUT_REF.fullmatch(str(step.with_params.get("ref", "")))
                    if ref and (ref[1], ref[2]) in reads and "repository" not in step.with_params:
                        download_line, producer_index, upload_line = reads[(ref[1], ref[2])]
                        evidence.append(BoundaryEvidence("workflow_run", download_line, step.uses_line or step.line,
                                                         producer_index, consumer_index, upload_line))
                else:
                    # Unknown steps might replace downloaded data or attest provenance.
                    paths.clear()
                    reads.clear()
    return evidence
