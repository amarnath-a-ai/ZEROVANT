"""Author-labelled context regressions; workflow commands are inert strings."""

import pytest
import yaml

from app.parser import load_workflows
from app.rules.r_oidc_write_untrusted import OidcWriteUntrustedRule
from app.rules.r_persist_credentials import PersistCredentialsRule


def workflow(permissions, jobs):
    source = yaml.safe_dump({"name": "Context fixture", "on": "pull_request_target",
                             "permissions": permissions, "jobs": jobs}, sort_keys=False)
    result = load_workflows(source, file_path="context.yml")[0]
    assert result.is_valid
    return result.workflow


def job(**extra):
    return {"runs-on": "ubuntu-latest", "steps": [{"run": "echo checked"}], **extra}


@pytest.mark.parametrize("override", [{}, "read-all", {"contents": "read"}, {"contents": "write"}])
def test_oidc_job_override_removes_workflow_grant(override):
    model = workflow({"id-token": "write"}, {"check": job(permissions=override)})
    assert OidcWriteUntrustedRule().evaluate(model) == []


def test_oidc_mixed_override_is_scoped_to_inheriting_job():
    model = workflow({"id-token": "write"}, {"inherits": job(), "restricted": job(permissions={})})
    findings = OidcWriteUntrustedRule().evaluate(model)
    assert len(findings) == 1 and findings[0].job == "inherits"


@pytest.mark.parametrize("permissions", ["write-all", {"id-token": "write"}])
def test_oidc_explicit_and_inherited_grants_remain_detected(permissions):
    assert len(OidcWriteUntrustedRule().evaluate(workflow(permissions, {"check": job()}))) == 1
    assert len(OidcWriteUntrustedRule().evaluate(workflow("read-all", {"check": job(permissions=permissions)}))) == 1


@pytest.mark.parametrize("uses", ["example/checkout-helper@v1", "actions/not-checkout@v1",
                                  "actions/checkout/sub-action@v1", "./checkout"])
def test_persistence_does_not_identify_checkout_by_substring(uses):
    model = workflow("read-all", {"check": job(steps=[{"uses": uses}, {"uses": "example/build@v1"}])})
    assert PersistCredentialsRule().evaluate(model) == []


@pytest.mark.parametrize("version", ["v4", "v6", "a" * 40])
@pytest.mark.parametrize("persist,expected", [(False, 0), (True, 1)])
def test_checkout_identity_and_opt_out(version, persist, expected):
    model = workflow("read-all", {"check": job(steps=[
        {"uses": "actions/checkout@" + version, "with": {"persist-credentials": persist}},
        {"uses": "example/build@v1"},
    ])})
    findings = PersistCredentialsRule().evaluate(model)
    assert len(findings) == expected
    if findings:
        assert ".git/config" not in findings[0].evidence
