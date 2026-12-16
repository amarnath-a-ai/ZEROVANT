"""Bounded symbolic provenance. Never execute shell or evaluate Actions expressions.

Only observable transfers are modelled. Absence of provenance is unknown, not a
proof of safety. This augments R004 and leaves its existing detectors intact.
"""

import posixpath
import re
from collections.abc import Callable

from app.parser.model import Workflow

_EXPR = re.compile(r"\$\{\{\s*(.*?)\s*\}\}")
_REF = re.compile(r"(?:env\.([A-Za-z_][\w]*)|steps\.([\w-]+)\.outputs\.([\w-]+)|needs\.([\w-]+)\.outputs\.([\w-]+))\Z")
_VAR = re.compile(r"\$(?:\{([A-Za-z_]\w*)\}|([A-Za-z_]\w*))")
_ASSIGN = re.compile(r"(?:export\s+)?([A-Za-z_]\w*)=(.*)\Z")
_WRITE = re.compile(r'''^echo\s+["']?([A-Za-z_]\w*)=(.*?)\s*>>\s*["']?\$\{?(GITHUB_ENV|GITHUB_OUTPUT)\}?["']?\s*$''')
_PR_JSON = "public-pr-json"
_TEXT = "untrusted-text"
_SAFE_PR_SCALARS = {"number", "id", "draft", "merged"}
_PR_TEXT = {"title", "body", "head.ref", "base.ref", "head.label", "user.login"}


def _disabled(condition):
    return condition.strip().casefold() in {"false", "${{ false }}", "${{false}}"}


def _shell_variables(text):
    """Ignore literal single-quoted shell data; do not interpret substitutions."""
    quote = None
    escaped = False
    visible = []
    for char in text:
        if escaped:
            visible.append(" ")
            escaped = False
        elif char == "\\" and quote != "'":
            visible.append(" ")
            escaped = True
        elif char in "\"'" and (quote is None or quote == char):
            quote = None if quote else char
            visible.append(" ")
        else:
            visible.append(" " if quote == "'" else char)
    return {m[1] or m[2] for m in _VAR.finditer("".join(visible))}


def flow_interpolations(workflow: Workflow, source: Callable[[object], bool], *,
                        action_sources: bool = True) -> dict[tuple[str, int], list[str]]:
    """Return symbolic expressions reaching script sinks through observed flows.

    Dependency traversal is iterative and bounded by the parser's job limit.
    Cyclic/unknown dependencies are left unresolved. Files are symbolic paths;
    no filesystem is read. Action summaries never download or execute actions.
    """
    findings = {}
    completed = {}
    pending = dict(workflow.jobs)
    for _ in range(len(pending)):
        progressed = False
        for job_id, job in list(pending.items()):
            if any(dep not in completed for dep in job.needs):
                continue
            progressed = True
            del pending[job_id]
            completed[job_id] = {}
            if job.uses or _disabled(job.if_condition):
                continue
            outputs, persisted, files = {}, {}, {}

            def expression(text, env, outputs=outputs, job=job, depth=0):
                # Unsupported deeply nested projections remain unknown; do not
                # let attacker-controlled expressions consume the Python stack.
                if depth >= 16:
                    return frozenset()
                text = text.strip()
                if source("${{ " + text + " }}"):
                    return frozenset({_TEXT})
                ref = _REF.fullmatch(text)
                if ref:
                    if ref[1]:
                        return env.get(ref[1], frozenset())
                    if ref[2]:
                        return outputs.get(ref[2], {}).get(ref[3], frozenset())
                    if ref[4] in job.needs:
                        return completed.get(ref[4], {}).get(ref[5], frozenset())
                projection = re.fullmatch(r"fromJSON\((.+)\)\.([\w.]+)", text, re.I)
                if projection and _PR_JSON in expression(projection[1], env, depth=depth + 1):
                    return frozenset({_TEXT}) if projection[2] in _PR_TEXT else frozenset()
                return frozenset()

            def value(text, env, shell=False, cwd=".", files=files):
                if not isinstance(text, str):
                    return frozenset()
                labels = set()
                for match in _EXPR.finditer(text):
                    labels.update(expression(match[1], env))
                if shell:
                    for name in _shell_variables(_EXPR.sub("", text)):
                        labels.update(env.get(name, ()))
                    for read in re.finditer(r"\bcat\s+([\w./-]+)", text):
                        if cwd is not None:
                            labels.update(files.get(posixpath.normpath(posixpath.join(cwd, read[1])), ()))
                    # Narrow JSON schema fact: do not generalize to arbitrary jq filters.
                    numeric = re.fullmatch(r'''\$\(echo\s+"\$([A-Za-z_]\w*)"\s*\|\s*jq\s+-r\s+'\.([\w.]+)'\)''', text)
                    if numeric and env.get(numeric[1]) == frozenset({_PR_JSON}):
                        if numeric[2] in _SAFE_PR_SCALARS:
                            return frozenset()
                        if numeric[2] in _PR_TEXT:
                            return frozenset({_TEXT})
                return frozenset(labels)

            for index, step in enumerate(job.steps):
                if _disabled(step.if_condition):
                    continue
                env = {}
                # Layer overrides are resolved from the preceding context only;
                # same-map forward references are not presumed valid.
                for layer in (workflow.env, job.env):
                    env.update({k: value(v, env) for k, v in layer.items()})
                env.update(persisted)
                env.update({k: value(v, env) for k, v in step.env.items()})
                action = step.action_ref
                if action_sources and action and step.id and not action.path:
                    route = step.with_params.get("route", "")
                    if (action.owner.casefold(), action.repository.casefold()) == ("octokit", "request-action") and re.fullmatch(
                        r"GET /repos/[^\s]+/pulls/[^\s/]+", str(route)
                    ):
                        outputs[step.id] = {"data": frozenset({_PR_JSON})}
                if not step.run:
                    continue
                matches = [m[0] for m in _EXPR.finditer(step.run) if expression(m[1], env)]
                shell = step.shell or job.default_shell or workflow.default_shell
                bash_like = shell in {"bash", "sh"} or (not shell and str(job.runs_on).startswith("ubuntu"))
                if not bash_like:
                    if matches:
                        findings[(job_id, index)] = matches
                    continue
                cwd, conditional = ".", False
                step_outputs = {}
                for raw in step.run.splitlines():
                    line = raw.strip()
                    if not line or line.startswith("#"):
                        continue
                    # Unknown shell control flow uses may-unions; no sanitizer claim.
                    if re.match(r"(?:if|elif|else|for|while|case)\b", line):
                        conditional = True
                    if line == "fi":
                        conditional = False
                    cd = re.fullmatch(r"cd\s+([\w./-]+)", line)
                    if cd:
                        cwd = posixpath.normpath(posixpath.join(cwd, cd[1])) if cwd is not None else None
                    elif line.startswith("cd "):
                        cwd = None
                    if action_sources and re.match(r"gh\s+pr\s+view\b", line) and re.search(r"--json\s+files\b", line):
                        dest = re.search(r"(?<!>)>\s*([\w./-]+)\s*$", line)
                        query = re.search(r'''(?:-q|--jq)\s+(["'])(.*?)\1''', line)
                        text_query = not re.search(r"(?:-q|--jq|--template)\s", line) or bool(query and query[2] == ".files[].path")
                        if dest and cwd is not None and text_query:
                            files[posixpath.normpath(posixpath.join(cwd, dest[1]))] = frozenset({_TEXT})
                    assignment = _ASSIGN.fullmatch(line)
                    if assignment:
                        label = value(assignment[2], env, True, cwd)
                        env[assignment[1]] = label | env.get(assignment[1], frozenset()) if conditional else label
                    write = _WRITE.fullmatch(line)
                    if write:
                        payload = write[2]
                        # Remove the echo argument's outer quote, retaining nested quotes.
                        if payload.endswith(('"', "'")):
                            payload = payload[:-1]
                        label = value(payload, env, not re.match(r"echo\s+'", line), cwd)
                        target = persisted if write[3] == "GITHUB_ENV" else step_outputs
                        target[write[1]] = label | target.get(write[1], frozenset()) if conditional or step.if_condition else label
                    if re.match(r"(?:eval\s|(?:bash|sh)\s+-c\s)", line) and value(line, env, True, cwd):
                        matches.append("symbolic untrusted value passed to shell evaluation")
                if step.id:
                    outputs[step.id] = step_outputs
                if matches:
                    findings[(job_id, index)] = list(dict.fromkeys(matches))
            completed[job_id] = {name: value(binding, persisted) for name, binding in job.outputs.items()}
        if not progressed:
            break
    return findings
