import hashlib
from dataclasses import replace

import pytest

from app.analysis import analyze_workflows
from app.explain import validation
from app.explain.remediation_pr import (
    WRITE_SCOPE,
    ApprovedPlan,
    PlanRejected,
    branch_for,
    simulate_pull_request,
)
from app.explain.validation import ManualReview, validate_fix
from app.parser import load_workflows

PATH = ".github/workflows/check.yml"
BASE = "a" * 40
PLAN = "b" * 64
NEW = "c" * 40
WORKFLOW = """name: CI
on: push
permissions: read-all
jobs:
  check:
    runs-on: ubuntu-latest # Preserve the runner selection.
    steps:
      - run: echo checked
"""
CHECKOUT = """      - name: Checkout
        uses: actions/checkout@b4ffde65f46336ab88eb53be808477a3936bae11
      - uses: actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02
"""


def preview(source=WORKFLOW, rule="missing-timeout"):
    workflow = load_workflows(source, file_path=PATH)[0].workflow
    findings, _, _ = analyze_workflows([workflow])
    target = next(item for item in findings if item.rule_id == rule)
    return validate_fix([(PATH, source)], path=PATH, fingerprint=target.fingerprint, rule=rule)


def test_timeout_validates_only_selected_job_and_preserves_source():
    source = WORKFLOW + WORKFLOW[WORKFLOW.index("  check:"):].replace("  check:", "  second:", 1)
    source = source.replace("\n", "\r\n")
    fix = preview(source)
    assert fix.updated.replace("    timeout-minutes: 15\r\n", "", 1) == source
    assert fix.updated.count("timeout-minutes: 15") == 1
    assert "# Preserve" not in fix.patch
    assert fix.evidence()["new_count"] == 0 and fix.resolved_count == 1
    assert fix.after_risk < fix.before_risk


@pytest.mark.parametrize("existing", ["", "        with:\n          fetch-depth: 1\n",
                                      "        with:\n          persist-credentials: true\n"])
def test_checkout_fix_only_edits_the_selected_option(existing):
    action = CHECKOUT.replace("      - uses: actions/upload-artifact", existing + "      - uses: actions/upload-artifact")
    fix = preview(WORKFLOW.replace("      - run: echo checked\n", action), "persist-credentials")
    assert "persist-credentials: false" in fix.updated
    assert "actions/checkout" not in fix.patch and "fetch-depth" not in fix.patch
    assert "explicit authentication" in fix.evidence()["warning"]


@pytest.mark.parametrize("source", [
    WORKFLOW.replace("ubuntu-latest", "[ubuntu-latest]"),
    WORKFLOW.replace("ubuntu-latest", "&runner ubuntu-latest"),
    WORKFLOW.replace("steps:", "runs-on: ubuntu-22.04\n    steps:"),
])
def test_ambiguous_yaml_requires_manual_review(source):
    workflow = load_workflows(WORKFLOW, file_path=PATH)[0].workflow
    original, _, _ = analyze_workflows([workflow])
    target = next(item for item in original if item.rule_id == "missing-timeout")
    with pytest.raises(ManualReview):
        validate_fix([(PATH, source)], path=PATH, fingerprint=target.fingerprint, rule=target.rule_id)


def test_unsupported_invalid_and_path_traversal():
    with pytest.raises(ManualReview, match="guidance"):
        validate_fix([(PATH, WORKFLOW)], path=PATH, fingerprint="ignored", rule="R001")
    with pytest.raises(ManualReview, match="guidance"):
        validate_fix([(PATH, WORKFLOW)], path="../outside.yml", fingerprint="ignored", rule="missing-timeout")
    with pytest.raises(ManualReview, match="parsing"):
        validate_fix([(PATH, "jobs: [")], path=PATH, fingerprint="ignored", rule="missing-timeout")


def test_invalid_execution_structure_does_not_pass_as_a_supported_fix():
    source = WORKFLOW.replace("      - run: echo checked", "      - name: Missing command")
    with pytest.raises(ManualReview, match="Each step"):
        preview(source)


def test_checkout_existing_nonliteral_setting_requires_manual_review():
    body = CHECKOUT.replace("      - uses: actions/upload-artifact",
                            "        with:\n          persist-credentials: ${{ inputs.keep }}\n"
                            "      - uses: actions/upload-artifact")
    with pytest.raises(ManualReview, match="nonliteral"):
        preview(WORKFLOW.replace("      - run: echo checked\n", body), "persist-credentials")


def test_unrelated_change_fails_semantic_comparison(monkeypatch):
    original = validation._change
    monkeypatch.setattr(validation, "_change", lambda *args: original(*args).replace("echo checked", "echo altered"))
    with pytest.raises(ManualReview, match="unrelated"):
        preview()


def test_a_new_scanner_finding_rejects_an_otherwise_valid_edit(monkeypatch):
    analyze = validation.analyze_workflows
    first, _, _ = analyze_workflows([load_workflows(WORKFLOW, file_path=PATH)[0].workflow])

    def with_regression(models):
        findings, chains, scores = analyze(models)
        if models[0].jobs["check"].timeout_minutes:
            findings.append(replace(first[0], fingerprint="synthetic-new-fingerprint"))
        return findings, chains, scores

    monkeypatch.setattr(validation, "analyze_workflows", with_regression)
    with pytest.raises(ManualReview, match="rescan"):
        preview()


class ControlledGit:
    repository_id = 42

    def __init__(self):
        self.refs = {"main": BASE}
        self.drafts = {}
        self.operations = []
        self.scope = WRITE_SCOPE
        self.failure = None

    def permissions(self):
        return self.scope

    def default_head(self):
        return "main", self.refs["main"]

    def pull_request(self, proposal):
        return self.drafts.get(proposal)

    def create_branch(self, branch, expected, proposal):
        if branch in self.refs:
            return False
        self.refs[branch] = expected
        self.operations.append("branch")
        return True

    def commit_workflow(self, branch, expected, path, updated, proposal):
        assert branch != "main" and self.refs[branch] == expected and path == PATH
        assert "timeout-minutes: 15" in updated
        if self.failure == "commit":
            raise ConnectionError("private upstream detail")
        self.refs[branch] = NEW
        self.operations.append("commit")
        return NEW

    def open_draft(self, branch, base, proposal, title, body):
        assert base == "main" and self.refs[branch] == NEW and "Static validation" in body
        if self.failure == "rate":
            raise TimeoutError("sensitive rate metadata")
        self.drafts[proposal] = 1
        self.operations.append("draft")
        if self.failure == "uncertain":
            raise ConnectionError("response lost")
        return 1

    def cleanup_if_unpublished(self, branch, expected, proposal):
        if proposal not in self.drafts and self.refs[branch] == expected:
            del self.refs[branch]
            self.operations.append("rollback")


def publish(remote, authorize=lambda _: True, base=BASE):
    fix = preview()
    assert fix.digest == hashlib.sha256(fix.updated.encode()).hexdigest()
    return simulate_pull_request(ApprovedPlan(PLAN, 42, base, fix.digest), fix, authorize=authorize, remote=remote)


def test_controlled_pr_is_commit_pinned_and_idempotent():
    remote = ControlledGit()
    assert publish(remote) == publish(remote) == 1
    assert remote.operations == ["branch", "commit", "draft"]
    assert remote.refs == {"main": BASE, branch_for(PLAN): NEW}


@pytest.mark.parametrize("rejection", ["unauthorized", "wrong_repo", "read_only", "stale", "collision"])
def test_controlled_pr_rejects_unsafe_requests_before_writes(rejection):
    remote = ControlledGit()
    if rejection == "wrong_repo":
        remote.repository_id = 99
    if rejection == "read_only":
        remote.scope = {"metadata:read", "contents:read"}
    if rejection == "stale":
        remote.refs["main"] = NEW
    if rejection == "collision":
        remote.refs[branch_for(PLAN)] = BASE
    with pytest.raises(PlanRejected):
        publish(remote, authorize=lambda _: rejection != "unauthorized")
    assert not remote.operations


@pytest.mark.parametrize("failure", ["commit", "rate", "uncertain"])
def test_controlled_pr_rolls_back_only_proven_unpublished_branch(failure):
    remote = ControlledGit()
    remote.failure = failure
    with pytest.raises(PlanRejected) as error:
        publish(remote)
    assert "sensitive" not in str(error.value)
    if failure == "uncertain":
        assert publish(remote) == 1 and remote.operations == ["branch", "commit", "draft"]
    else:
        assert remote.operations[-1] == "rollback" and remote.refs == {"main": BASE}
