"""Unified guest/session routing controls; storage mocked only in this unit suite."""

import pytest

from app import create_app
from app.web import hosted

ORIGIN = "https://zerovant-test.onrender.com"
YAML = "name: Test\non: push\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo ok\n"


@pytest.fixture
def unified(monkeypatch, tmp_path):
    monkeypatch.setenv("ZEROVANT_PUBLIC_GITHUB_AUTH", "oauth-app")
    monkeypatch.setenv("ZEROVANT_PUBLIC_GITHUB_CLIENT_ID", "synthetic-client-id")
    monkeypatch.setenv("ZEROVANT_PUBLIC_GITHUB_CLIENT_SECRET", "synthetic-client-secret")
    # Exercise real session and route policy using synthetic SQLite storage.
    # Real PostgreSQL/RLS is covered by the separately invoked integration suite.
    monkeypatch.setattr(hosted, "_register_postgres", lambda app, url: hosted._register_sqlite(app))
    app = create_app(
        "testing",
        {
            "ZEROVANT_MODE": "hosted",
            "PUBLIC_ORIGIN": ORIGIN,
            "HOSTED_STORAGE": "postgresql",
            "HOSTED_DATA_DIR": str(tmp_path / "workspace"),
            "RENDER_FREE_PILOT": True,
            "RENDER_UNIFIED": True,
            "RENDER_REPOSITORY_GLOBAL": True,
            "RENDER_EXTENSION_SCAN": True,
        },
    )
    return app


def test_guest_and_session_routes_coexist(unified):
    c = unified.test_client()
    assert c.get("/guest", base_url=ORIGIN).status_code == 200
    assert c.get("/login", base_url=ORIGIN).status_code == 200
    assert c.get("/api/repos", base_url=ORIGIN).status_code == 401
    r = c.post("/api/guest/scan", base_url=ORIGIN, headers={"Origin": ORIGIN}, json={"yaml": YAML})
    assert r.status_code == 200
    assert r.headers["Cache-Control"] == "no-store" and "Set-Cookie" not in r.headers
    assert c.get("/api/scans/" + r.json["scan"]["id"], base_url=ORIGIN).status_code == 401


@pytest.mark.parametrize("headers", [{}, {"Origin": "https://evil.test"}])
def test_guest_origin_enforced(unified, headers):
    assert (
        unified.test_client()
        .post("/api/guest/scan", base_url=ORIGIN, headers=headers, json={"yaml": YAML})
        .status_code
        == 403
    )


@pytest.mark.parametrize(
    "headers", [{"Cookie": "synthetic=value"}, {"Authorization": "Bearer synthetic"}]
)
def test_extension_rejects_session_authority(unified, headers):
    r = unified.test_client(use_cookies=False).post(
        "/api/guest/extension/scan", base_url=ORIGIN, headers=headers, json={}
    )
    assert r.status_code == 400 and r.json["error"]["code"] == "AMBIENT_CREDENTIALS"


def test_extension_and_guest_share_repo_limit_not_yaml_limit(unified):
    c = unified.test_client()
    # Invalid targets deliberately fail validation, but still consume admission budget.
    for _ in range(2):
        assert (
            c.post(
                "/api/guest/extension/scan", base_url=ORIGIN, json={"repo_url": "invalid"}
            ).status_code
            == 400
        )
    r = c.post(
        "/api/guest/scan", base_url=ORIGIN, headers={"Origin": ORIGIN}, json={"repo_url": "invalid"}
    )
    assert r.status_code == 429 and int(r.headers["Retry-After"]) > 0
    assert (
        c.post(
            "/api/guest/scan", base_url=ORIGIN, headers={"Origin": ORIGIN}, json={"yaml": YAML}
        ).status_code
        == 200
    )


def test_unified_refuses_sqlite():
    with pytest.raises(RuntimeError, match="Unified hosting requires PostgreSQL"):
        create_app(
            "testing",
            {
                "ZEROVANT_MODE": "hosted",
                "PUBLIC_ORIGIN": ORIGIN,
                "RENDER_UNIFIED": True,
                "HOSTED_STORAGE": "sqlite",
            },
        )


def test_signed_automation_stays_disabled(unified):
    c = unified.test_client()
    for path in ["/api/automation/worker-tick", "/api/automation/github-push"]:
        assert c.post(path, base_url=ORIGIN, headers={"Origin": ORIGIN}).status_code == 404


@pytest.mark.parametrize("outcome", ["unchanged", "rate_limited", "unavailable"])
def test_requested_monitor_uses_selected_lease_and_finishes(monkeypatch, outcome):
    from types import SimpleNamespace
    from unittest.mock import Mock

    from app.ingest.github_client import GitHubClientError, GitHubRateLimitError
    from app.monitoring import run_requested_monitor
    from app.storage.monitors import MonitorResult

    principal = object()
    claim = SimpleNamespace(account_id=principal, github_repo_id=None, repository="example/public")
    store = Mock()
    store.claim_requested.return_value = claim
    store.finish.return_value = True
    accounts = Mock()
    accounts.admit_scan.return_value = (True, 0)
    client = Mock()

    def check(*args):
        if outcome == "rate_limited":
            raise GitHubRateLimitError("controlled", retry_after=60)
        if outcome == "unavailable":
            raise GitHubClientError("controlled")
        return MonitorResult("unchanged")

    monkeypatch.setattr("app.monitoring._check_repository", check)
    assert run_requested_monitor(accounts, store, principal, "selected", client=client) == outcome
    assert store.claim_requested.call_args.args[:2] == (principal, "selected")
    client.verify_public_repository.assert_called_once_with("example/public")
    assert store.finish.call_args.args[0] is claim
    store.claim.assert_not_called()


def test_unified_guest_size_is_bounded_before_json_admission(unified):
    result = unified.test_client().post(
        "/api/guest/scan",
        base_url=ORIGIN,
        headers={"Origin": ORIGIN},
        json={"yaml": "x" * (161 * 1024)},
    )
    assert result.status_code == 413
