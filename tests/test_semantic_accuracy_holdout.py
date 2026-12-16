"""Rule-level semantic pairs outside the frozen workflow benchmark."""

import pytest

from app.parser import load_workflows
from app.rules import default_registry

_SHA = "0123456789abcdef0123456789abcdef01234567"


def sample(steps, *, events="[push, pull_request]", workflow_keys="", job_keys=""):
    return (
        f"name: Context holdout\non: {events}\n{workflow_keys}"
        f"jobs:\n  test:\n    runs-on: ubuntu-latest\n{job_keys}    steps:\n{steps}\n"
    )


def oidc(guard):
    return sample(
        "      - run: echo plan",
        job_keys=f"    permissions: {{id-token: write}}\n    if: ${{{{ {guard} }}}}\n",
    )


def checkout(guard, consumer):
    return sample(
        f"      - uses: actions/checkout@{_SHA}\n"
        f"        if: ${{{{ {guard} }}}}\n"
        f"      - uses: {consumer}@{_SHA}\n"
        "        if: github.event_name == 'pull_request'"
    )


def with_credential(steps):
    return sample(steps, workflow_keys="env:\n  SERVICE_AUTH: ${{ secrets.SERVICE_AUTH }}\n")


CASES = [
    ("oidc-group-excluded", "oidc-write-untrusted", False,
     oidc("(github.event_name == 'push' || github.event_name == 'schedule') && success()")),
    ("oidc-unknown-branch", "oidc-write-untrusted", True,
     oidc("github.event_name == 'push' || vars.RELEASE_ENABLED")),
    ("oidc-negative-comparison", "oidc-write-untrusted", False, oidc("github.event_name != 'pull_request'")),
    ("oidc-literal-is-not-proof", "oidc-write-untrusted", True,
     oidc("contains(vars.NOTE, 'prefix && github.event_name == ''push'' && suffix')")),
    ("token-overridden", "R002", False,
     sample("      - run: echo check", workflow_keys="permissions: write-all\n",
            job_keys="    permissions: {}\n")),
    ("token-inherited", "R002", True,
     sample("      - run: echo check", workflow_keys="permissions: write-all\n")),
    ("contents-guarded", "R002", False,
     sample("      - run: echo release", job_keys="    permissions: {contents: write}\n"
            "    if: github.event_name == 'push'\n")),
    ("contents-unknown-guard", "R002", True,
     sample("      - run: echo release", job_keys="    permissions: {contents: write}\n"
            "    if: vars.RELEASE_ENABLED\n")),
    ("curl-restored", "insecure-tls", False,
     sample("      - run: curl -sk --no-insecure https://example.invalid/")),
    ("curl-final-bypass", "insecure-tls", True,
     sample("      - run: curl --no-insecure -sk https://example.invalid/")),
    ("curl-first-transfer", "insecure-tls", True,
     sample("      - run: curl -k https://example.invalid/ --next --no-insecure https://example.invalid/")),
    ("curl-dynamic-arguments", "insecure-tls", True,
     sample("      - run: curl -k --url $TARGET --no-insecure")),
    ("injection-numeric", "R004", False,
     sample('      - run: echo "${{ github.event.pull_request.number }}"')),
    ("injection-text", "R004", True,
     sample('      - run: echo "${{ github.event.pull_request.title }}"')),
    ("credential-log-inherited", "R006", True,
     with_credential('      - run: echo "$SERVICE_AUTH"')),
    ("credential-log-literal", "R006", False,
     with_credential("      - run: echo '$SERVICE_AUTH'")),
    ("credential-log-shadowed", "R006", False,
     with_credential('      - run: echo "$SERVICE_AUTH"\n        env: {SERVICE_AUTH: anonymous}')),
    ("credential-action-inherited", "secret-to-unpinned-action", True,
     with_credential("      - uses: external-publisher/formatter@v2")),
    ("credential-action-shadowed", "secret-to-unpinned-action", False,
     with_credential("      - uses: external-publisher/formatter@v2\n        env: {SERVICE_AUTH: anonymous}")),
    ("credential-action-immutable", "secret-to-unpinned-action", False,
     with_credential(f"      - uses: external-publisher/formatter@{_SHA}")),
    ("checkout-mutually-exclusive", "persist-credentials", False,
     checkout("github.event_name == 'push'", "actions/upload-artifact")),
    ("checkout-overlapping", "persist-credentials", True,
     checkout("github.event_name == 'push' || vars.ARCHIVE", "actions/upload-artifact")),
    ("checkout-different-action", "persist-credentials", False,
     checkout("true", "actions/setup-node/fixtures/upload-artifact")),
]


def detects(rule_id, source):
    parsed = load_workflows(source, file_path="semantic-holdout.yml")[0]
    assert parsed.is_valid
    return bool(default_registry.get_rule(rule_id).evaluate(parsed.workflow))


@pytest.mark.parametrize(("name", "rule_id", "expected", "source"), CASES, ids=[c[0] for c in CASES])
def test_contextual_holdout(name, rule_id, expected, source):
    assert detects(rule_id, source) is expected, name
