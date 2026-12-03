"""Build narrow, verified workflow edits. Repository content is always data."""

import difflib
import hashlib
import re
from collections import Counter
from dataclasses import dataclass, field

import yaml
from yaml.nodes import MappingNode, ScalarNode, SequenceNode
from yaml.tokens import AliasToken, AnchorToken, TagToken

from app.analysis import analyze_workflows
from app.parser import load_workflows
from app.rules.base import redact_secret_value
from app.secret_scan import secret_scope

SUPPORTED_FIXES = {
    "missing-timeout": "A 15-minute limit may stop legitimate long-running jobs. Review job duration.",
    "persist-credentials": "Later steps may need explicit authentication if they perform authenticated Git operations.",
}
SAFE_PATH = re.compile(r"\.github/workflows/[A-Za-z0-9._-]{1,120}\.ya?ml")


class ManualReview(ValueError):
    """The source or proposed edit cannot be validated conservatively."""


@dataclass(frozen=True)
class ValidatedFix:
    original: str = field(repr=False)
    updated: str = field(repr=False)
    path: str
    rule: str
    patch: str
    before_risk: float
    after_risk: float
    resolved_count: int

    @property
    def digest(self):
        return hashlib.sha256(self.updated.encode("utf-8")).hexdigest()

    def evidence(self):
        return {
            "rule": self.rule,
            "patch": self.patch,
            "before_risk": self.before_risk,
            "after_risk": self.after_risk,
            "resolved_count": self.resolved_count,
            "new_count": 0,
            "warning": SUPPORTED_FIXES[self.rule],
            "validation": "static",
        }


def _models(snapshot):
    models = []
    if not snapshot or len({path for path, _ in snapshot}) != len(snapshot):
        raise ManualReview("The workflow snapshot is empty or ambiguous.")
    for path, source in snapshot:
        result, = load_workflows(source, file_path=path)
        if not result.is_valid or not result.workflow or not result.workflow.jobs:
            raise ManualReview("A workflow failed bounded parsing or has no jobs.")
        models.append(result.workflow)
    return models


def _mapping(node):
    if not isinstance(node, MappingNode):
        raise ManualReview("The selected structure requires a YAML mapping.")
    keys = {}
    for key, value in node.value:
        if not isinstance(key, ScalarNode) or key.value in keys or key.value == "<<":
            raise ManualReview("Duplicate, compound or merged YAML keys require manual review.")
        keys[key.value] = (key, value)
    return keys


def _shape(node):
    if isinstance(node, MappingNode):
        return {name: (key.tag, _shape(value)) for name, (key, value) in _mapping(node).items()}
    if isinstance(node, SequenceNode):
        return [_shape(child) for child in node.value]
    if isinstance(node, ScalarNode):
        return node.tag, node.value
    raise ManualReview("Unsupported YAML node.")


def _tree(source):
    if len(source) > 1024 * 1024:
        raise ManualReview("The selected workflow exceeds the editing size limit.")
    if any(isinstance(token, AliasToken | AnchorToken | TagToken)
           for token in yaml.scan(source, Loader=yaml.SafeLoader)):
        raise ManualReview("YAML anchors, aliases or tags require manual review.")
    return yaml.compose(source, Loader=yaml.SafeLoader)


def _check_workflow_structure(tree):
    root = _mapping(tree)
    if "on" not in root or "jobs" not in root:
        raise ManualReview("The workflow must declare triggers and jobs.")
    jobs = _mapping(root["jobs"][1])
    for _, node in jobs.values():
        job = _mapping(node)
        if "uses" in job:
            if {"runs-on", "steps", "timeout-minutes"} & job.keys():
                raise ManualReview("A reusable workflow call has conflicting job settings.")
            _check_step_value(job["uses"][1])
            continue
        steps = job.get("steps", (None, None))[1]
        if "runs-on" not in job or not isinstance(steps, SequenceNode) or not steps.value:
            raise ManualReview("Execution jobs must declare a runner and a nonempty step list.")
        for step_node in steps.value:
            step = _mapping(step_node)
            commands = {"uses", "run"} & step.keys()
            if len(commands) != 1:
                raise ManualReview("Each step must contain one action or one run command.")
            command, = commands
            _check_step_value(step[command][1])


def _check_step_value(node):
    if not isinstance(node, ScalarNode) or node.tag != "tag:yaml.org,2002:str" or not node.value.strip():
        raise ManualReview("Action references and run commands must be nonempty text.")



def _line_end(source, mark):
    end = source.find("\n", mark.index)
    if end < 0:
        raise ManualReview("An edit needs a complete source line.")
    return end + 1


def _insert(source, after, addition):
    line_end = _line_end(source, after)
    newline = "\r\n" if source[line_end-2:line_end] == "\r\n" else "\n"
    return source[:line_end] + newline.join(addition) + newline + source[line_end:]


def _change(source, tree, expected, finding):
    jobs = _mapping(_mapping(tree)["jobs"][1])
    job_node = jobs[finding.job][1]
    job = _mapping(job_node)
    destination = expected["jobs"][1][finding.job][1]
    if job_node.flow_style or "uses" in job:
        raise ManualReview("Inline jobs and reusable workflow calls require manual review.")
    if finding.rule_id == "missing-timeout":
        key, runs = job.get("runs-on", (None, None))
        if (not isinstance(runs, ScalarNode) or runs.style not in (None, "'", '"')
                or runs.start_mark.line != runs.end_mark.line or "timeout-minutes" in job):
            raise ManualReview("The runner label or existing timeout requires manual review.")
        destination["timeout-minutes"] = ("tag:yaml.org,2002:str", ("tag:yaml.org,2002:int", "15"))
        return _insert(source, runs.end_mark, [" " * key.start_mark.column + "timeout-minutes: 15"])

    steps = job.get("steps", (None, None))[1]
    if not isinstance(steps, SequenceNode) or steps.flow_style:
        raise ManualReview("The checkout step must be in a block sequence.")
    targets = [i for i, step in enumerate(steps.value) if step.start_mark.line + 1 == finding.line]
    if len(targets) != 1:
        raise ManualReview("The checkout step is ambiguous.")
    index, = targets
    step_node = steps.value[index]
    step = _mapping(step_node)
    key, action = step.get("uses", (None, None))
    if (step_node.flow_style or not isinstance(action, ScalarNode)
            or not re.fullmatch(r"actions/checkout@[A-Za-z0-9._/-]+", action.value)
            or action.start_mark.line != action.end_mark.line or "run" in step):
        raise ManualReview("Only ordinary actions/checkout steps can be changed.")
    options = destination["steps"][1][index]
    added = ("tag:yaml.org,2002:str", ("tag:yaml.org,2002:bool", "false"))
    if "with" not in step:
        options["with"] = ("tag:yaml.org,2002:str", {"persist-credentials": added})
        indent = " " * key.start_mark.column
        return _insert(source, action.end_mark, [indent + "with:", indent + "  persist-credentials: false"])
    with_key, with_node = step["with"]
    current = _mapping(with_node)
    if with_node.flow_style or not current:
        raise ManualReview("Inline checkout inputs require manual review.")
    options["with"][1]["persist-credentials"] = added
    if "persist-credentials" not in current:
        first, _ = next(iter(current.values()))
        return _insert(source, with_key.end_mark, [" " * first.start_mark.column + "persist-credentials: false"])
    _, value = current["persist-credentials"]
    if not isinstance(value, ScalarNode) or value.tag != "tag:yaml.org,2002:bool" or value.value != "true":
        raise ManualReview("A nonliteral checkout credential input requires manual review.")
    line_start = source.rfind("\n", 0, value.start_mark.index) + 1
    if not re.fullmatch(r"[ ]+persist-credentials:[ ]+true[ \t\r\n]*",
                        source[line_start:_line_end(source, value.end_mark)]):
        raise ManualReview("A credential input with comments or unusual formatting requires manual review.")
    return source[:value.start_mark.index] + "false" + source[value.end_mark.index:]


def validate_fix(snapshot, *, path, fingerprint, rule):
    if rule not in SUPPORTED_FIXES or not SAFE_PATH.fullmatch(path):
        raise ManualReview("This finding supports guidance only.")
    before, _, baseline = analyze_workflows(_models(snapshot))
    candidates = [f for f in before if f.file == path and f.rule_id == rule and f.fingerprint == fingerprint]
    if len(candidates) != 1:
        raise ManualReview("The selected finding is no longer unique at the pinned commit.")
    original = dict(snapshot)[path]
    try:
        tree = _tree(original)
        _check_workflow_structure(tree)
        expected = _shape(tree)
        updated = _change(original, tree, expected, candidates[0])
        revised_tree = _tree(updated)
        _check_workflow_structure(revised_tree)
        if updated == original or _shape(revised_tree) != expected:
            raise ManualReview("The edit would change unrelated workflow structure.")
    except (yaml.YAMLError, TypeError, KeyError, IndexError, RecursionError):
        raise ManualReview("The source structure requires manual review.") from None
    revised = [(name, updated if name == path else text) for name, text in snapshot]
    after, _, result = analyze_workflows(_models(revised))
    old, new = Counter(f.fingerprint for f in before), Counter(f.fingerprint for f in after)
    if new[fingerprint] or new - old or sum((old - new).values()) != 1 or result.repo_score > baseline.repo_score:
        raise ManualReview("The rescan did not resolve only the selected finding safely.")
    # Zero context avoids showing neighboring source or credentials in the preview.
    patch = "".join(difflib.unified_diff(original.splitlines(keepends=True), updated.splitlines(keepends=True),
                                        fromfile="before", tofile="after", n=0))
    with secret_scope(_models(snapshot)):
        if not patch or len(patch) > 4096 or redact_secret_value(patch) != patch:
            raise ManualReview("A safe preview could not be displayed.")
    return ValidatedFix(original, updated, path, rule, patch, baseline.repo_score, result.repo_score, 1)
