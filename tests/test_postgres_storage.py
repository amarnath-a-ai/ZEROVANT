"""Integration tests against a disposable local PostgreSQL database."""

# ruff: noqa: E402

import hashlib
import hmac
import json
import os
import re
import sqlite3
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from html import unescape
from types import SimpleNamespace
from urllib.parse import parse_qs, urlsplit
from uuid import uuid4

import pytest

from app import create_app
from app.pipeline import run_scan
from app.storage.db import get_db_connection
from app.storage.errors import RecordNotFoundError, StorageError

if not os.environ.get("ZEROVANT_TEST_POSTGRES_URL") or not os.environ.get("ZEROVANT_TEST_POSTGRES_RUNTIME_URL"):
    pytest.skip("A disposable PostgreSQL admin and runtime connection are required.", allow_module_level=True)

pytest.importorskip("sqlalchemy")
pytest.importorskip("alembic")

from alembic import command
from alembic.config import Config
from click.testing import CliRunner
from sqlalchemy import text
from sqlalchemy.engine import make_url
from sqlalchemy.exc import DBAPIError, IntegrityError

from app.storage.monitors import MonitorResult
from app.storage.postgres import (
    WorkspaceAccessError,
    WorkspacePrincipal,
    create_postgres_engine,
    workspace_transaction,
)
from app.storage.postgres_admin import main as account_admin
from app.storage.postgres_hosted import VerifiedIdentity
from app.storage.postgres_import import import_scan_database, main
from app.storage.postgres_repository import PostgresScanRepository
from app.web.hosted import COOKIE
from app.web.identity import FLOW_COOKIE
from deploy.bootstrap_managed_postgres import verify_tenant_isolation

WORKFLOW = """name: Import fixture
on: push
permissions: read-all
jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - run: echo test
"""
ORIGIN = "https://phase-three.test"
PASSWORD = "local test passphrase only"


def test_managed_rollback_drill_against_real_postgres(databases):
    _operator, runtime = databases
    with runtime.connect() as connection:
        verify_tenant_isolation(connection.connection.driver_connection)


@pytest.fixture(scope="module")
def databases():
    operator_url = os.environ["ZEROVANT_TEST_POSTGRES_URL"]
    runtime_url = os.environ["ZEROVANT_TEST_POSTGRES_RUNTIME_URL"]
    database = make_url(operator_url).database
    if not database.startswith("zerovant_test_") or make_url(runtime_url).database != database:
        pytest.fail("Use the same disposable zerovant_test_ database for both test connections.")
    operator = create_postgres_engine(operator_url)
    runtime = create_postgres_engine(runtime_url)
    config = Config("alembic.ini")
    previous = os.environ.get("ZEROVANT_MIGRATION_DATABASE_URL")
    os.environ["ZEROVANT_MIGRATION_DATABASE_URL"] = operator_url
    try:
        with operator.connect() as conn:
            assert conn.execute(text("SELECT to_regnamespace('zerovant')")).scalar_one() is None
        command.upgrade(config, "head")
        command.downgrade(config, "base")
        with operator.connect() as conn:
            assert conn.execute(text("SELECT to_regnamespace('zerovant')")).scalar_one() is None
        command.upgrade(config, "head")
        command.upgrade(config, "head")
        yield operator, runtime
    finally:
        operator.dispose()
        runtime.dispose()
        if previous is None:
            os.environ.pop("ZEROVANT_MIGRATION_DATABASE_URL", None)
        else:
            os.environ["ZEROVANT_MIGRATION_DATABASE_URL"] = previous


@pytest.fixture
def actors(databases):
    operator, _ = databases
    primary = WorkspacePrincipal(uuid4(), uuid4())
    other = WorkspacePrincipal(uuid4(), uuid4())
    viewer = WorkspacePrincipal(uuid4(), primary.workspace_id)
    with operator.begin() as conn:
        for actor in (primary, other, viewer):
            conn.execute(text("INSERT INTO zerovant.users (id) VALUES (:id)"), {"id": actor.user_id})
        for actor in (primary, other):
            conn.execute(
                text("INSERT INTO zerovant.workspaces (id, name, kind) VALUES (:id, 'Test workspace', 'organization')"),
                {"id": actor.workspace_id},
            )
        for actor, role in ((primary, "owner"), (other, "editor"), (viewer, "viewer")):
            conn.execute(
                text("""
                    INSERT INTO zerovant.memberships (workspace_id, user_id, role)
                    VALUES (:workspace_id, :user_id, :role)
                """),
                {"workspace_id": actor.workspace_id, "user_id": actor.user_id, "role": role},
            )
    return primary, other, viewer


@pytest.fixture
def hosted_postgres(databases, tmp_path, monkeypatch):
    operator, _ = databases
    config = {
        "ZEROVANT_MODE": "hosted", "PUBLIC_ORIGIN": ORIGIN, "HOSTED_STORAGE": "postgresql",
        "HOSTED_DATABASE_URL": os.environ["ZEROVANT_TEST_POSTGRES_RUNTIME_URL"],
        "HOSTED_DATA_DIR": str(tmp_path / "no-fallback"),
    }
    app = create_app("testing", config)
    from app.api.limiter import limiter

    limiter.reset()
    names = []
    try:
        yield app, config, names
    finally:
        app.extensions["hosted_accounts"].engine.dispose()
        with operator.begin() as conn:
            for name in names:
                ids = conn.execute(text("""
                    SELECT user_id, workspace_id FROM zerovant.hosted_logins WHERE username = :name
                """), {"name": name}).mappings().one()
                conn.execute(text("DELETE FROM zerovant.workspaces WHERE id = :id"), {"id": ids["workspace_id"]})
                conn.execute(text("DELETE FROM zerovant.users WHERE id = :id"), {"id": ids["user_id"]})


def _hosted_login(app, names):
    username = "test-" + uuid4().hex
    result = CliRunner().invoke(account_admin, ["add", username], input=f"{PASSWORD}\n{PASSWORD}\n")
    assert result.exit_code == 0, result.output
    names.append(username)
    client = app.test_client()
    assert _post(client, "/login", data={"username": username, "password": PASSWORD}).status_code == 303
    principal = app.extensions["hosted_accounts"].account_for_session(
        client.get_cookie(COOKIE, domain="phase-three.test").value,
    )
    assert principal is not None
    return client, principal


def _post(client, path, **kwargs):
    return client.post(path, base_url=ORIGIN, headers={"Origin": ORIGIN}, **kwargs)


@pytest.fixture
def app_monitoring(hosted_postgres, monkeypatch, tmp_path, request):
    from app.integrations.github_app import AppRepository, GitHubApp, Installation
    from app.monitoring import run_due_monitors

    _, config, names = hosted_postgres
    hook = "controlled monitoring fixture only 123456"
    monkeypatch.setenv("ZEROVANT_GITHUB_APP_WEBHOOK_SECRET", hook)
    github = GitHubApp(93, "controlled-app", "test-client", "", tmp_path / "unused")
    monkeypatch.setattr(GitHubApp, "from_environment", lambda: github)
    app = create_app("testing", config)
    owner, principal = _hosted_login(app, names)
    other, stranger = _hosted_login(app, names)
    installation = Installation(842, 421, "controlled", "User")
    repository = AppRepository(843, "controlled/workflows", getattr(request, "param", True))
    grants = app.extensions["github_app_store"]
    assert grants.attach(principal, installation)
    assert grants.select_repo(principal, installation, repository)
    monkeypatch.setattr(github, "installation", lambda installation_id: installation)
    monkeypatch.setattr(github, "scoped_repository", lambda *_: (repository, "controlled-test-token"))
    now = SimpleNamespace(value=int(time.time()))
    clock = SimpleNamespace(time=lambda: now.value)
    for module in ("app.monitoring.time", "app.storage.postgres_monitors.time", "app.web.github_app.time"):
        monkeypatch.setattr(module, clock)
    monitors = app.extensions["hosted_monitors"]
    accounts = app.extensions["hosted_accounts"]
    sender_id = int(uuid4().hex[:12], 16)

    def push(commit="b" * 40, *, event="push", iid=842, rid=843, valid=True, branch="main",
             delivery=None, extra=None):
        body = {"installation": {"id": iid}, "repository": {"id": rid, "default_branch": "main"},
                "sender": {"id": sender_id, "login": "controlled"},
                "ref": f"refs/heads/{branch}", "after": commit, **(extra or {})}
        raw = json.dumps(body).encode()
        signature = hmac.new(hook.encode(), raw, hashlib.sha256).hexdigest() if valid else "0" * 64
        return app.test_client().post("/github-app/webhook", base_url=ORIGIN, data=raw,
                                      content_type="application/json", headers={
                                          "X-Hub-Signature-256": "sha256=" + signature, "X-GitHub-Event": event,
                                          "X-GitHub-Delivery": str(delivery or uuid4()),
                                      })

    def run():
        return run_due_monitors(accounts, monitors, limit=1, app_access=(github, grants))

    try:
        yield SimpleNamespace(
            app=app, github=github, owner=owner, other=other, principal=principal, stranger=stranger,
            installation=installation, repository=repository, grants=grants, accounts=accounts,
            monitors=monitors, now=now, push=push, run=run,
        )
    finally:
        accounts.engine.dispose()


@pytest.mark.parametrize("app_monitoring", [True, False], indirect=True)
def test_app_monitor_push_poll_and_finding_lifecycle(app_monitoring, monkeypatch, databases):
    from app.ingest.github_client import GitHubInstallationClient

    item = app_monitoring
    head = SimpleNamespace(sha="a" * 40)
    snapshots = {head.sha: [(".github/workflows/check.yml", WORKFLOW)], "b" * 40: [],
                 "c" * 40: [], "d" * 40: [(".github/workflows/check.yml", WORKFLOW)],
                 "e" * 40: [(".github/workflows/renamed.yml", WORKFLOW)],
                 "f" * 40: [(".github/workflows/renamed.yml", WORKFLOW.replace("echo test", "echo verified"))]}
    fetched = []

    def snapshot(client, name, target):
        assert name == item.repository.name and client.session.headers["Authorization"] == "Bearer controlled-test-token"
        fetched.append(target)
        return snapshots[target]

    monkeypatch.setattr(GitHubInstallationClient, "fetch_default_branch_commit", lambda *_: head.sha)
    monkeypatch.setattr(GitHubInstallationClient, "fetch_monitor_snapshot", snapshot)
    path = "/api/monitors"
    assert item.push().json == {"status": "ignored"}
    assert _post(item.other, path, json={"github_repo_id": "843"}).status_code == 404
    assert _post(item.app.test_client(), path, json={"github_repo_id": "843"}).status_code == 401
    assert _post(item.owner, path, json={"github_repo_id": "843", "workspace_id": "forged"}).status_code == 400
    monitor = _post(item.owner, path, json={"github_repo_id": "843", "interval_hours": 1})
    assert monitor.status_code == 201
    assert b"Monitor connected repository" in item.owner.get("/workspace", base_url=ORIGIN).data
    monitor_id = monitor.json["id"]
    assert _post(item.other, f"{path}/{monitor_id}/check").status_code == 404
    assert item.run() == {"scanned": 1}
    assert fetched == ["a" * 40]
    first = item.monitors.list(item.principal)[0]
    assert first["commit_sha"] == "a" * 40 and first["risk_score"] > 0 and first["last_success"] == item.now.value

    assert item.push(valid=False).status_code == 401
    assert item.push("wrong").status_code == 400
    assert item.push(rid=999).json == item.push(iid=999).json == {"status": "ignored"}
    assert item.push(event="pull_request", extra={"action": "synchronize"}).json == {"status": "ignored"}
    assert item.push(branch="feature").json == {"status": "ignored"}
    assert item.push("0" * 40).json == {"status": "ignored"}
    delivery = uuid4()
    with ThreadPoolExecutor(4) as workers:
        received = list(workers.map(lambda _: item.push(delivery=delivery).json["status"], range(4)))
    assert sorted(received) == ["accepted", "duplicate", "duplicate", "duplicate"]
    assert item.push(delivery=delivery, commit="e" * 40).json == {"status": "duplicate"}
    assert item.push(extra={"forced": True}).json == {"status": "duplicate"}
    assert fetched == ["a" * 40]  # The signed request performed no upstream work.
    with workspace_transaction(databases[1], item.stranger) as conn:
        assert conn.execute(text("SELECT count(*) FROM zerovant.monitor_jobs")).scalar_one() == 0
    assert item.other.get(path, base_url=ORIGIN).json == {"monitors": []}

    head.sha = "b" * 40
    assert item.run() == {"scanned": 1}
    second = item.monitors.list(item.principal)[0]
    assert second["commit_sha"] == head.sha and second["risk_score"] == 0
    assert second["changes"] == {"introduced": 0, "resolved": 1, "persistent": 0, "recurring": 0}
    assert second["activity"][0]["status"] == "scanned"
    assert second["activity"][0]["attempts"] == 1
    comparison = f"/api/repos/{second['repo_id']}/compare?a={first['scan_id']}&b={second['scan_id']}"
    assert item.owner.get(comparison, base_url=ORIGIN).status_code == 200
    assert item.other.get(comparison, base_url=ORIGIN).status_code == 404

    head.sha = "c" * 40
    assert _post(item.owner, f"{path}/{monitor_id}/check").status_code == 202
    assert item.run() == {"unchanged": 1}
    assert item.monitors.list(item.principal)[0]["scan_id"] == second["scan_id"]
    head.sha = "d" * 40
    item.now.value += 3601  # Recover a missed push with a scheduled poll.
    assert item.run() == {"scanned": 1}
    third = item.monitors.list(item.principal)[0]
    assert third["changes"] == {"introduced": 1, "resolved": 0, "persistent": 0, "recurring": 1}
    assert third["prior_risk_score"] == 0 and third["risk_score"] > 0

    assert item.push("e" * 40).json == {"status": "accepted"}
    assert item.run() == {"scanned": 1}
    assert fetched[-1] == "e" * 40  # Older delivery retains the event's exact commit.
    assert item.monitors.list(item.principal)[0]["scan_id"] == third["scan_id"]
    head.sha = "f" * 40
    assert _post(item.owner, f"{path}/{monitor_id}/check").status_code == 202
    assert item.run() == {"scanned": 1}
    session = item.owner.get(path, base_url=ORIGIN)
    assert session.headers["Cache-Control"] == "no-store"
    assert b"controlled-test-token" not in session.data
    assert session.json["monitors"][0]["commit_sha"] == "f" * 40


def test_validated_remediation_approval_is_scoped_and_commit_pinned(app_monitoring, monkeypatch, databases):
    from app.ingest.github_client import GitHubInstallationClient

    item = app_monitoring
    expected = "a" * 40
    workflow_path = ".github/workflows/check.yml"
    repository = item.accounts.repository_for(item.principal)
    local_scan = run_scan(
        item.repository.name, source_type="github_repo", repo_name=item.repository.key,
        repo_url="https://github.com/" + item.repository.name, repository=repository,
        ref=expected, commit_sha=expected, require_complete_source=True,
        workflow_snapshot=[(workflow_path, WORKFLOW)],
    )
    finding = repository.get_scan(local_scan)["findings"][0]
    url = "/api/remediation/preview"
    request_data = {"scan_id": local_scan, "finding_id": finding["id"]}
    assert _post(item.app.test_client(), url, json=request_data).status_code == 401
    assert _post(item.other, url, json=request_data).status_code == 404
    assert _post(item.owner, url, json=request_data | {"patch": "tampered"}).status_code == 400
    monkeypatch.setattr(item.accounts, "admit_scan", lambda *_a, **_kw: (True, 0))
    monkeypatch.setattr(GitHubInstallationClient, "fetch_default_branch_commit", lambda *_: "b" * 40)
    reads = []

    def pinned(_, slug, ref, *, require_pinned):
        assert slug == item.repository.name and ref == expected and require_pinned
        reads.append(ref)
        return [(workflow_path, WORKFLOW)]

    monkeypatch.setattr(GitHubInstallationClient, "fetch_workflows", pinned)
    proposal = _post(item.owner, url, json=request_data)
    assert proposal.status_code == 200, proposal.json
    assert proposal.json["can_approve"] and not proposal.json["remote_write"]
    assert "timeout-minutes: 15" in proposal.json["patch"] and "echo" not in proposal.json["patch"]
    assert proposal.json["new_count"] == 0 and proposal.json["after_risk"] < proposal.json["before_risk"]
    assert _post(item.owner, url, json=request_data).json["id"] == proposal.json["id"]
    report_path = "/api/remediation/" + proposal.json["id"] + "/report"
    assert item.owner.get(report_path, base_url=ORIGIN).json["approved"] is False
    assert item.other.get(report_path, base_url=ORIGIN).status_code == 404
    assert item.owner.get("/api/workspace-summary", base_url=ORIGIN).json["pending"] == [
        {"scan_id": local_scan, "finding_id": finding["id"]},
    ]
    route = "/api/remediation/" + proposal.json["id"] + "/approve"
    assert _post(item.other, route, json={"confirmed": True}).status_code == 404
    assert _post(item.owner, route, json={"confirmed": False}).status_code == 400
    assert _post(item.owner, route, json={"confirmed": True}).status_code == 409
    monkeypatch.setattr(GitHubInstallationClient, "fetch_default_branch_commit", lambda *_: expected)
    approval = _post(item.owner, route, json={"confirmed": True})
    assert approval.status_code == 200, approval.json
    assert approval.json["status"] == "approved_locally" and not approval.json["remote_write"]
    assert _post(item.owner, route, json={"confirmed": True}).json == approval.json
    assert item.owner.get(report_path, base_url=ORIGIN).json["approved"] is True
    assert reads == [expected] * 3
    with workspace_transaction(databases[1], item.stranger) as conn:
        assert not conn.execute(text("SELECT * FROM zerovant.remediation_proposals")).all()
    with workspace_transaction(databases[1], item.principal) as conn:
        assert conn.execute(text("SELECT count(*) FROM zerovant.remediation_proposals")).scalar_one() == 1
    item.grants.flag(item.principal, item.installation.id, [item.repository.id])
    assert _post(item.owner, route, json={"confirmed": True}).status_code == 404
    assert item.owner.get(report_path, base_url=ORIGIN).status_code == 404


def test_app_monitor_retry_leases_rate_limit_and_revocation(app_monitoring, monkeypatch):
    from app.ingest.github_client import GitHubInstallationClient, GitHubNetworkError
    from app.integrations.github_app import AppDenied, AppThrottled

    item = app_monitoring
    path = "/api/monitors"
    monitor = _post(item.owner, path, json={"github_repo_id": "843"}).json
    assert _post(item.owner, path, json={"repo_url": "https://github.com/controlled/other"}).status_code == 201
    clock = item.now
    with ThreadPoolExecutor(2) as workers:
        claims = list(workers.map(lambda _: item.monitors.claim(clock.value), range(2)))
    claims = [claim for claim in claims if claim]
    assert len(claims) == 1
    stale = claims[0]
    clock.value += 301
    recovered = item.monitors.claim(clock.value)
    assert recovered and recovered.id == stale.id and recovered.lease_id != stale.lease_id
    assert not item.monitors.finish(stale, MonitorResult("unchanged"), clock.value)
    assert item.monitors.finish(recovered, MonitorResult("unchanged"), clock.value)
    claim = item.monitors.claim(clock.value)
    assert claim and item.monitors.finish(claim, MonitorResult("unchanged"), clock.value)

    assert item.push("a" * 40).json == {"status": "accepted"}
    for attempt in range(1, 5):
        claim = item.monitors.claim(clock.value)
        assert claim.target_sha == "a" * 40 and claim.attempts == attempt
        clock.value += 301
    assert item.run() == {"retry_exhausted": 1}
    failed = next(row for row in item.monitors.list(item.principal) if row["id"] == monitor["id"])
    assert failed["activity"][0]["reason"] == "retry_exhausted"

    assert item.push().json == {"status": "accepted"}
    monkeypatch.setattr(GitHubInstallationClient, "fetch_default_branch_commit", lambda *_: "b" * 40)

    def offline(*_):
        raise GitHubNetworkError("controlled upstream failure")

    monkeypatch.setattr(GitHubInstallationClient, "fetch_monitor_snapshot", offline)
    monkeypatch.setattr("app.monitoring.secrets.randbelow", lambda _: 0)
    for attempt in range(1, 5):
        assert item.run() == {"unavailable": 1}
        data = next(row for row in item.monitors.list(item.principal) if row["id"] == monitor["id"])
        event = data["activity"][0]
        assert event["attempts"] == attempt
        if attempt < 4:
            assert event["status"] == "queued" and event["next_attempt"] - clock.value == 60 * 2**(attempt - 1)
            assert not item.run()
            clock.value = event["next_attempt"]
        else:
            assert event["status"] == "failed" and event["finished_at"] == clock.value
    assert not item.run()

    assert item.push("c" * 40).json == {"status": "accepted"}
    original = item.github.installation

    def throttled(*_):
        raise AppThrottled(360)

    monkeypatch.setattr(item.github, "installation", throttled)
    assert item.run() == {"rate_limited": 1}
    assert item.monitors.claim(clock.value + 100) is None
    monkeypatch.setattr(item.github, "installation", original)
    clock.value += 600
    monkeypatch.setattr(item.accounts, "admit_scan", lambda *_a, **_kw: (False, 900))
    assert item.run() == {"quota_exhausted": 1}
    assert not item.run()
    monkeypatch.setattr(item.accounts, "admit_scan", lambda *_a, **_kw: (True, 0))
    clock.value += 901

    def denied(*_):
        raise AppDenied()

    monkeypatch.setattr(item.github, "installation", denied)
    assert item.run() == {"revoked": 1}
    state = next(row for row in item.monitors.list(item.principal) if row["id"] == monitor["id"])
    assert state["repository"] == "Disconnected GitHub repository"
    assert state["last_status"] == "revoked" and not state["enabled"] and not state["scan_id"]
    assert item.push("d" * 40).json == {"status": "ignored"}


def test_migration_round_trip_keeps_existing_scan_records(databases, actors):
    _, runtime = databases
    primary, _, _ = actors
    repo = PostgresScanRepository(runtime, primary)
    scan_id = run_scan(WORKFLOW, "pasted_yaml", repository=repo)
    before = repo.get_scan(scan_id)
    config = Config("alembic.ini")
    command.downgrade(config, "20261130_02")
    try:
        with runtime.begin() as conn:
            conn.execute(text("""
                SELECT set_config('zerovant.workspace_id', :workspace, true),
                       set_config('zerovant.user_id', :actor, true)
            """), {"workspace": str(primary.workspace_id), "actor": str(primary.user_id)})
            assert conn.execute(text("SELECT id FROM zerovant.scans")).scalar_one() == scan_id
    finally:
        command.upgrade(config, "head")
    assert repo.get_scan(scan_id) == before


@pytest.fixture
def oauth_app(hosted_postgres, monkeypatch, databases):
    from app.integrations.supabase_auth import AuthenticationError, SupabaseProvider

    _, config, _ = hosted_postgres
    for name, letter in (("GITHUB", "a"), ("GOOGLE", "b")):
        monkeypatch.setenv(f"ZEROVANT_SUPABASE_{name}_URL", "https://" + letter * 20 + ".supabase.co")
        monkeypatch.setenv(f"ZEROVANT_SUPABASE_{name}_KEY", "sb_publishable_" + "x" * 25)
    app = create_app("testing", config)
    calls = []
    subjects = {}

    def verified(self, code, verifier):
        calls.append((self.name, code, verifier))
        if code not in subjects:
            raise AuthenticationError("Synthetic provider failure details.")
        return VerifiedIdentity(self.issuer, subjects[code]), "Same Profile Name"

    monkeypatch.setattr(SupabaseProvider, "authenticate", verified)
    yield app, calls, subjects
    app.extensions["hosted_accounts"].engine.dispose()
    operator, _ = databases
    with operator.begin() as conn:
        conn.execute(text("""
            DELETE FROM zerovant.workspaces w WHERE w.kind = 'personal' AND EXISTS (
                SELECT 1 FROM zerovant.memberships m JOIN zerovant.users u ON u.id = m.user_id
                WHERE m.workspace_id = w.id AND u.display_name = 'Same Profile Name'
            )
        """))
        conn.execute(text("DELETE FROM zerovant.users WHERE display_name = 'Same Profile Name'"))


def _oauth_start(client, provider="github", intent="login"):
    return _post(client, f"/auth/start/{provider}", data={"intent": intent})


def _oauth_done(client, code, provider="github", **kwargs):
    return client.get(f"/auth/callback/{provider}", base_url=ORIGIN, query_string={"code": code, **kwargs})


def _oauth_login(client, code, provider="github"):
    assert _oauth_start(client, provider).status_code == 200
    result = _oauth_done(client, code, provider)
    assert result.status_code == 303, result.get_data(as_text=True)
    return client.get_cookie(COOKIE, domain="phase-three.test").value


def test_oauth_pkce_flow_state_replay_and_safe_redirects(oauth_app):
    app, calls, subjects = oauth_app
    code = "controlled-success-code"
    subjects[code] = "104"
    client = app.test_client()
    assert "Continue with GitHub" in client.get("/login", base_url=ORIGIN).get_data(as_text=True)
    assert _oauth_done(client, code).status_code == 400
    assert client.post("/auth/start/github", base_url=ORIGIN, headers={"Origin": "https://other.invalid"}).status_code == 403
    assert client.post("/auth/start/github", base_url=ORIGIN + ":8443", headers={"Origin": ORIGIN}).status_code == 400
    assert client.get("/api/repos", base_url=ORIGIN).status_code == 401
    old_token = "c" * 43
    client.set_cookie(COOKIE, old_token, domain="phase-three.test")
    started = _oauth_start(client)
    assert started.status_code == 200
    target = re.search(r'id="authorization-destination" href="([^"]+)"', started.get_data(as_text=True))
    assert target
    location = urlsplit(unescape(target[1]))
    redirect_fields = parse_qs(location.query)
    assert location.hostname == "a" * 20 + ".supabase.co"
    assert redirect_fields["code_challenge_method"] == ["s256"]
    assert redirect_fields["redirect_to"] == [ORIGIN + "/auth/callback/github"]
    assert "no-referrer" == started.headers["Referrer-Policy"]
    binding = client.get_cookie(FLOW_COOKIE, domain="phase-three.test").value
    client.set_cookie(FLOW_COOKIE, "b" * 43, domain="phase-three.test")
    assert _oauth_done(client, code).status_code == 400 and not calls
    client.set_cookie(FLOW_COOKIE, binding, domain="phase-three.test")
    assert _oauth_done(client, code, "google").status_code == 400 and not calls
    done = _oauth_done(client, code, next="https://outside.invalid/")
    assert done.status_code == 303 and done.location == "/workspace#overview"
    assert done.headers["Referrer-Policy"] == "no-referrer"
    assert done.headers["Cache-Control"] == "no-store"
    assert len(calls) == 1 and calls[0][2] != redirect_fields["code_challenge"][0]
    token = client.get_cookie(COOKIE, domain="phase-three.test").value
    assert token != old_token
    assert app.extensions["hosted_accounts"].account_for_session(old_token) is None
    client.set_cookie(FLOW_COOKIE, binding, domain="phase-three.test")
    assert _oauth_done(client, code).status_code == 400
    assert len(calls) == 1
    assert b"Personal workspace" in client.get("/account", base_url=ORIGIN).data
    reopened = create_app("testing", {
        "ZEROVANT_MODE": "hosted", "PUBLIC_ORIGIN": ORIGIN, "HOSTED_STORAGE": "postgresql",
        "HOSTED_DATABASE_URL": os.environ["ZEROVANT_TEST_POSTGRES_RUNTIME_URL"],
    })
    try:
        persisted = reopened.test_client()
        persisted.set_cookie(COOKIE, token, domain="phase-three.test")
        assert persisted.get("/account", base_url=ORIGIN).status_code == 200
    finally:
        reopened.extensions["hosted_accounts"].engine.dispose()


def test_oauth_failure_cancellation_and_expiration(oauth_app, databases):
    app, calls, subjects = oauth_app
    client = app.test_client()
    assert _oauth_start(client).status_code == 200
    failure = _oauth_done(client, "controlled-failure-code")
    assert failure.status_code == 400
    assert b"Synthetic provider failure details" not in failure.data
    assert _oauth_start(client).status_code == 200
    cancelled = client.get("/auth/callback/github?error=access_denied", base_url=ORIGIN)
    assert cancelled.status_code == 400 and b"cancelled" in cancelled.data
    assert len(calls) == 1
    assert _oauth_start(client).status_code == 200
    operator, _ = databases
    with operator.begin() as conn:
        conn.execute(text("UPDATE zerovant.oauth_flows SET expires_at = 0"))
    assert _oauth_done(client, "controlled-success-code").status_code == 400
    code = "controlled-expiry-code"
    subjects[code] = "207"
    _oauth_login(client, code)
    with operator.begin() as conn:
        conn.execute(text("UPDATE zerovant.hosted_sessions SET expires_at = 0"))
    assert client.get("/api/repos", base_url=ORIGIN).status_code == 401
    assert _post(client, "/logout").status_code == 303
    assert client.get_cookie(COOKIE, domain="phase-three.test") is None


def test_explicit_link_does_not_merge_accounts_or_use_profile_fields(oauth_app):
    app, _, subjects = oauth_app
    references = {"one-controlled-code": "1", "two-controlled-code": "2", "new-controlled-code": "3"}
    subjects.update(references)
    alice, bob, returning = (app.test_client() for _ in range(3))
    accounts = app.extensions["hosted_accounts"]
    alice_token = _oauth_login(alice, "one-controlled-code")
    bob_token = _oauth_login(bob, "two-controlled-code", "google")
    first = accounts.account_for_session(alice_token)
    second = accounts.account_for_session(bob_token)
    assert first.user_id != second.user_id
    assert first.workspace_id != second.workspace_id
    assert _oauth_start(alice, "google", "link").status_code == 200
    assert _oauth_done(alice, "two-controlled-code", "google").status_code == 409
    assert accounts.account_for_session(bob_token) == second
    assert _oauth_start(alice, "google", "link").status_code == 200
    linked = _oauth_done(alice, "new-controlled-code", "google")
    assert linked.location == "/account" and accounts.account_for_session(alice_token) is None
    token = _oauth_login(returning, "new-controlled-code", "google")
    assert accounts.account_for_session(token) == first
    assert _post(alice, "/account/workspace", data={"workspace": str(second.workspace_id)}).status_code == 404
    assert _post(returning, "/logout").status_code == 303
    assert accounts.account_for_session(token) is None


def test_oauth_account_deletion_revokes_sessions_and_cleans_private_workspace(oauth_app, databases, actors):
    app, _, subjects = oauth_app
    subjects["delete-controlled-code"] = "402"
    client, second = app.test_client(), app.test_client()
    token = _oauth_login(client, "delete-controlled-code")
    other_token = _oauth_login(second, "delete-controlled-code")
    accounts = app.extensions["hosted_accounts"]
    principal = accounts.account_for_session(token)
    assert accounts.account_for_session(other_token) == principal
    scan = _post(client, "/api/scan", json={"yaml": WORKFLOW})
    assert scan.status_code == 201
    operator, _ = databases
    organization = actors[0].workspace_id
    with operator.begin() as conn:
        conn.execute(text("INSERT INTO zerovant.memberships VALUES (:workspace, :actor, 'viewer')"),
                     {"workspace": organization, "actor": principal.user_id})
    assert _post(client, "/account/workspace", data={"workspace": str(organization)}).status_code == 303
    assert accounts.account_for_session(token).workspace_id == organization
    assert _post(client, "/api/scan", json={"yaml": WORKFLOW}).status_code == 403
    assert client.post("/account/delete", base_url=ORIGIN, data={"confirm": "delete"}).status_code == 403
    assert _post(client, "/account/delete", data={"confirm": "delete"}).status_code == 303
    assert accounts.account_for_session(token) is None
    assert accounts.account_for_session(other_token) is None
    with operator.begin() as conn:
        assert not conn.execute(text("SELECT id FROM zerovant.workspaces WHERE id = :id"),
                                {"id": principal.workspace_id}).all()
        assert conn.execute(text("SELECT id FROM zerovant.workspaces WHERE id = :id"),
                            {"id": organization}).scalar_one() == organization


def test_oauth_startup_requires_configuration(hosted_postgres, monkeypatch):
    _, config, _ = hosted_postgres
    monkeypatch.setenv("ZEROVANT_HOSTED_AUTH", "supabase")
    with pytest.raises(RuntimeError, match="at least one"):
        create_app("testing", config)
    monkeypatch.setenv("ZEROVANT_SUPABASE_GITHUB_URL", "https://outside.invalid")
    with pytest.raises(RuntimeError, match="publishable key"):
        create_app("testing", config)


def test_oauth_mode_rejects_legacy_session(oauth_app, hosted_postgres):
    app, _, _ = oauth_app
    legacy, _, names = hosted_postgres
    legacy_client, _ = _hosted_login(legacy, names)
    client = app.test_client()
    client.set_cookie(COOKIE, legacy_client.get_cookie(COOKIE, domain="phase-three.test").value,
                      domain="phase-three.test")
    assert client.get("/api/repos", base_url=ORIGIN).status_code == 401
    assert _post(client, "/login", data={"username": names[-1], "password": PASSWORD}).status_code == 405


def test_github_app_private_scan_authorization_and_webhook_revocation(hosted_postgres, tmp_path, monkeypatch, databases):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa

    from app.ingest.github_client import GitHubInstallationClient
    from app.integrations.github_app import AppDenied, AppRepository, GitHubApp, Installation
    from app.web.github_app import APP_STATE

    _, config, names = hosted_postgres
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    path = tmp_path / "test-only-app.pem"
    path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                      serialization.NoEncryption()))
    path.chmod(0o600)
    hook_secret = "locally generated test setting alone"
    inputs = {"ID": "91", "SLUG": "zerovant-controlled", "CLIENT_ID": "Iv1.testing05",
              "CLIENT_SECRET": "test-only-client-setting", "KEY_FILE": str(path), "WEBHOOK_SECRET": hook_secret}
    for name, value in inputs.items():
        monkeypatch.setenv("ZEROVANT_GITHUB_APP_" + name, value)
    app = create_app("testing", config)
    install = Installation(41, 12, "sample-owner", "User")
    repo = AppRepository(51, "sample-owner/private-workflow", True)
    allowed = {repo.id: repo}
    upstream_calls = []

    def discover(_app, code, callback, verifier):
        assert callback == ORIGIN + "/github-app/callback" and code == "controlled-github-code"
        assert len(verifier) >= 43
        upstream_calls.append("discovery")
        return [install]

    def installation(_app, iid):
        upstream_calls.append(iid)
        if iid != install.id:
            raise AppDenied()
        return install

    def scoped(_app, item, rid):
        assert item == install
        if rid not in allowed:
            raise AppDenied()
        return allowed[rid], "test-only-installation-token"

    def pinned(self, slug):
        assert self.session.headers["Authorization"] == "Bearer test-only-installation-token"
        assert slug == repo.name
        return "b" * 40

    monkeypatch.setattr(GitHubApp, "discover_installations", discover)
    monkeypatch.setattr(GitHubApp, "installation", installation)
    monkeypatch.setattr(GitHubApp, "repositories", lambda *_: list(allowed.values()))
    monkeypatch.setattr(GitHubApp, "scoped_repository", scoped)
    monkeypatch.setattr(GitHubInstallationClient, "fetch_default_branch_commit", pinned)

    def contents(_client, slug, ref, **kwargs):
        assert slug == "https://github.com/" + repo.name and ref == "b" * 40 and kwargs["require_pinned"]
        return [(".github/workflows/ci.yml", WORKFLOW)]

    monkeypatch.setattr(GitHubInstallationClient, "fetch_workflows", contents)

    owner, principal = _hosted_login(app, names)
    stranger, stranger_principal = _hosted_login(app, names)
    assert app.test_client().get("/github-app", base_url=ORIGIN).status_code == 303
    assert b"Connect GitHub" in owner.get("/workspace", base_url=ORIGIN).data
    assert b"No connected installations" in owner.get("/github-app/setup?installation_id=89", base_url=ORIGIN).data
    assert owner.post("/github-app/connect", base_url=ORIGIN, headers={"Origin": "https://wrong.invalid"}).status_code == 403
    assert owner.get("/github-app/callback?state=bad", base_url=ORIGIN).status_code == 400

    def offer_for(client):
        assert _post(client, "/github-app/connect").status_code == 200
        state = client.get_cookie(APP_STATE, domain="phase-three.test").value
        callback_path = f"/github-app/callback?state={state}&code=controlled-github-code"
        assert stranger.get(callback_path, base_url=ORIGIN).status_code == 400
        offered = client.get(callback_path, base_url=ORIGIN)
        match = re.search(rb'name="offer" value="([A-Za-z0-9_-]+)"', offered.data)
        assert offered.status_code == 200 and match
        client.set_cookie(APP_STATE, state, domain="phase-three.test")
        assert client.get(callback_path, base_url=ORIGIN).status_code == 400
        return match[1].decode()

    offer = offer_for(owner)
    assert _post(owner, "/github-app/attach", data={"offer": offer, "installation": "99"}).status_code == 404
    assert 99 not in upstream_calls
    assert _post(owner, "/github-app/attach", data={"offer": offer, "installation": "41"}).status_code == 404
    offer = offer_for(owner)
    assert _post(stranger, "/github-app/attach", data={"offer": offer, "installation": "41"}).status_code == 404
    assert _post(owner, "/github-app/attach", data={"offer": offer, "installation": "41"}).status_code == 303

    repo_path = "/github-app/installations/41/repositories"
    assert stranger.get(repo_path, base_url=ORIGIN).status_code == 404
    assert b"Private" in owner.get(repo_path, base_url=ORIGIN).data
    assert _post(owner, repo_path + "/52").status_code == 404
    assert _post(owner, repo_path + "/51").status_code == 303
    result = _post(owner, "/github-app/repositories/51/scan")
    assert result.status_code == 303, result.get_data(as_text=True)
    scan_id = result.location.split("scan_id=")[1]
    assert b"test-only-installation-token" not in result.data
    assert owner.get(f"/api/scans/{scan_id}", base_url=ORIGIN).json["commit_sha"] == "b" * 40
    assert stranger.get(f"/api/scans/{scan_id}", base_url=ORIGIN).status_code == 404
    assert _post(stranger, "/github-app/repositories/51/scan").status_code == 404
    assert b"private-workflow" not in stranger.get("/github-app", base_url=ORIGIN).data
    _, runtime = databases
    with workspace_transaction(runtime, stranger_principal) as conn:
        assert not conn.execute(text("SELECT * FROM zerovant.github_app_grants")).all()

    def webhook(payload, event="installation_repositories", valid=True):
        raw = json.dumps(payload).encode()
        signature = hmac.new(hook_secret.encode(), raw, hashlib.sha256).hexdigest() if valid else "0" * 64
        return app.test_client().post("/github-app/webhook", base_url=ORIGIN, data=raw, content_type="application/json",
                                      headers={"X-Hub-Signature-256": "sha256=" + signature,
                                               "X-GitHub-Event": event, "X-GitHub-Delivery": str(uuid4())})

    base_event = {"action": "removed", "installation": {"id": 41, "account": {"id": 12}, "app_id": 91}}
    assert webhook(base_event, valid=False).status_code == 401
    assert webhook(base_event).status_code == 400
    removal = base_event | {"repositories_removed": [{"id": 51}]}
    assert webhook(removal).json == {"status": "accepted"}
    assert webhook(removal).json == {"status": "duplicate"}
    assert owner.get(f"/api/scans/{scan_id}", base_url=ORIGIN).status_code == 404
    with workspace_transaction(runtime, principal) as conn:
        assert not conn.execute(text("SELECT id FROM zerovant.findings WHERE scan_id=:id"), {"id": scan_id}).all()
    del allowed[51]
    assert _post(owner, repo_path + "/51").status_code == 404
    uninstall = base_event | {"action": "deleted"}
    assert webhook(uninstall, event="installation").json == {"status": "accepted"}
    assert b"Disconnected" in owner.get("/github-app", base_url=ORIGIN).data
    assert owner.get(repo_path, base_url=ORIGIN).status_code == 404
    app.extensions["hosted_accounts"].engine.dispose()


def test_hosted_routes_guest_and_tenant_boundaries(hosted_postgres, monkeypatch):
    app, config, names = hosted_postgres
    first, principal = _hosted_login(app, names)
    second, _ = _hosted_login(app, names)
    guest = app.test_client()
    assert guest.get("/ready", base_url=ORIGIN).status_code == 200
    assert guest.get("/api/repos", base_url=ORIGIN).status_code == 401
    assert _post(guest, "/api/scan", json={"yaml": WORKFLOW}).status_code == 401
    result = _post(first, "/api/scan", json={"yaml": WORKFLOW})
    assert result.status_code == 201, result.json
    scan_id = result.json["scan_id"]
    repo = first.get("/api/repos", base_url=ORIGIN).json["repos"][0]
    for path in (f"/api/scans/{scan_id}", f"/api/repos/{repo['id']}/history",
                 f"/api/repos/{repo['id']}/compare?a={scan_id}&b={scan_id}"):
        assert second.get(path, base_url=ORIGIN, headers={"X-Workspace-ID": str(principal.workspace_id)}).status_code == 404
        assert guest.get(path, base_url=ORIGIN).status_code == 401
    assert first.get(f"/api/scans/{scan_id}", base_url=ORIGIN).json["findings"][0]["explanation"]["how"]
    assert first.get("/api/stats", base_url=ORIGIN).status_code == 200
    assert second.get("/api/repos", base_url=ORIGIN).json["repos"] == []
    guest_result = _post(guest, "/api/guest/scan", json={"yaml": WORKFLOW})
    assert guest_result.status_code == 200, guest_result.json
    assert guest_result.headers["Cache-Control"] == "no-store"
    assert first.get(f"/api/scans/{guest_result.json['scan']['id']}", base_url=ORIGIN).status_code == 404
    commit = "a" * 40
    monkeypatch.setattr("app.ingest.github_client.GitHubClient.fetch_commit", lambda *_, **__: commit)

    def workflows(_client, url, ref, *, require_pinned):
        assert url == "https://github.com/example/public" and ref == commit and require_pinned
        return [(".github/workflows/ci.yml", WORKFLOW)]

    monkeypatch.setattr("app.ingest.github_client.GitHubClient.fetch_workflows", workflows)
    public = _post(guest, "/api/guest/scan", json={"repo_url": "https://github.com/example/public"})
    assert public.status_code == 200 and public.json["scan"]["finding_count"] == 1
    assert public.json["scan"]["commit_sha"] == commit
    assert guest.get(f"/api/scans/{public.json['scan']['id']}", base_url=ORIGIN).status_code == 401
    assert _post(second, "/api/scan", json={"yaml": WORKFLOW, "workspace_id": str(principal.workspace_id)}).status_code == 400
    assert second.get("/api/repos", base_url=ORIGIN).json["repos"] == []
    assert not os.path.exists(config["HOSTED_DATA_DIR"])

    restarted = create_app("testing", config)
    try:
        client = restarted.test_client()
        client.set_cookie(COOKIE, first.get_cookie(COOKIE, domain="phase-three.test").value, domain="phase-three.test")
        assert client.get(f"/api/scans/{scan_id}", base_url=ORIGIN).status_code == 200
        client.set_cookie(COOKIE, str(principal.user_id).replace("-", "") + "a" * 11, domain="phase-three.test")
        assert client.get(f"/api/scans/{scan_id}", base_url=ORIGIN).status_code == 401
    finally:
        restarted.extensions["hosted_accounts"].engine.dispose()


def test_viewer_authorization_and_external_identity(hosted_postgres, databases):
    app, _, names = hosted_postgres
    client, principal = _hosted_login(app, names)
    operator, runtime = databases
    issuer = "https://identity.example"
    subject = "provider's-subject"
    accounts = app.extensions["hosted_accounts"]
    with operator.begin() as conn:
        conn.execute(text("""
            INSERT INTO zerovant.external_identities (issuer, subject, user_id, workspace_id)
            VALUES (:issuer, :subject, :user, :workspace)
        """), {"issuer": issuer, "subject": subject, "user": principal.user_id, "workspace": principal.workspace_id})
        conn.execute(text("UPDATE zerovant.memberships SET role='viewer' WHERE user_id=:id"), {"id": principal.user_id})
    assert accounts.resolve_identity(VerifiedIdentity(issuer, subject)) == principal
    assert accounts.resolve_identity(VerifiedIdentity(issuer, "unregistered 'quoted' subject")) is None
    assert accounts.resolve_identity(VerifiedIdentity(issuer + "/other", subject)) is None
    assert client.get("/api/repos", base_url=ORIGIN).status_code == 200
    assert _post(client, "/api/scan", json={"yaml": WORKFLOW}).status_code == 403
    assert _post(client, "/api/monitors", json={"repo_url": "https://github.com/owner/repo"}).status_code == 403
    with runtime.connect() as conn:
        with pytest.raises(DBAPIError):
            conn.execute(text("SELECT digest FROM zerovant.hosted_sessions"))
    result = CliRunner().invoke(account_admin, ["disable", names[-1]])
    assert result.exit_code == 0, result.output
    assert accounts.resolve_identity(VerifiedIdentity(issuer, subject)) is None
    assert client.get("/api/repos", base_url=ORIGIN).status_code == 401
    with pytest.raises(WorkspaceAccessError), workspace_transaction(runtime, principal):
        pytest.fail("Disabled principal retained storage access.")


def test_concurrent_workspace_quotas_are_atomic(hosted_postgres, monkeypatch):
    app, _, names = hosted_postgres
    _, principal = _hosted_login(app, names)
    accounts = app.extensions["hosted_accounts"]
    fixed_time = int(time.time())
    monkeypatch.setattr("app.storage.postgres_hosted.time.time", lambda: fixed_time)
    with ThreadPoolExecutor(max_workers=6) as executor:
        results = list(executor.map(lambda _: accounts.admit_scan(principal), range(6)))
    assert sum(allowed for allowed, _ in results) == 3
    assert all(1 <= delay <= 60 for accepted, delay in results if not accepted)
    with workspace_transaction(accounts.engine, principal) as conn:
        assert conn.execute(text("SELECT used FROM zerovant.usage_quotas ORDER BY bucket")).scalars().all() == [3, 3]
        assert conn.execute(text("SELECT count(*) FROM zerovant.audit_events")).scalar_one() == 3


def test_worker_leases_and_cross_tenant_completion(hosted_postgres, monkeypatch):
    from app.monitoring import run_due_monitors

    app, _, names = hosted_postgres
    first, principal = _hosted_login(app, names)
    second, other = _hosted_login(app, names)
    path = "/api/monitors"
    monitor = _post(first, path, json={"repo_url": "https://github.com/example/public"})
    assert monitor.status_code == 201, monitor.json
    monitor_id = monitor.json["id"]
    assert second.get(path, base_url=ORIGIN).json == {"monitors": []}
    assert second.patch(f"{path}/{monitor_id}", base_url=ORIGIN, headers={"Origin": ORIGIN},
                        json={"enabled": False}).status_code == 404
    assert second.delete(f"{path}/{monitor_id}", base_url=ORIGIN, headers={"Origin": ORIGIN}).status_code == 404
    now = int(time.time())
    store = app.extensions["hosted_monitors"]
    with ThreadPoolExecutor(max_workers=4) as executor:
        claims = [claim for claim in executor.map(store.claim, [now] * 4) if claim]
    assert len(claims) == 1
    claim = claims[0]
    assert claim.account_id == principal
    forged = type(claim)(claim.id, other, claim.repository, claim.interval_hours, claim.commit_sha, claim.lease_id)
    assert not store.finish(forged, MonitorResult("unchanged"), now)
    assert store.finish(claim, MonitorResult("unchanged"), now)
    assert not store.finish(claim, MonitorResult("unchanged"), now)
    assert store.accept_push("a" * 64, "example/public", now + 901) == "accepted"
    assert store.accept_push("a" * 64, "example/public", now + 901) == "duplicate"
    assert store.accept_tick(now, now) == "accepted"
    assert store.accept_tick(now, now) == "duplicate"
    monkeypatch.setattr("app.storage.postgres_monitors.time.time", lambda: now + 901)
    monkeypatch.setattr("app.ingest.github_client.GitHubClient.fetch_default_branch_commit", lambda *_: "a" * 40)
    monkeypatch.setattr("app.ingest.github_client.GitHubClient.fetch_workflows", lambda *_, **__: [("ci.yml", WORKFLOW)])
    result = run_due_monitors(app.extensions["hosted_accounts"], store, limit=1)
    assert result == {"scanned": 1}
    scan_id = first.get(path, base_url=ORIGIN).json["monitors"][0]["scan_id"]
    assert first.get(f"/api/scans/{scan_id}", base_url=ORIGIN).status_code == 200
    assert second.get(f"/api/scans/{scan_id}", base_url=ORIGIN).status_code == 404
    for kind in ("json", "markdown", "sarif"):
        export_path = f"/api/scans/{scan_id}/export/{kind}"
        assert first.get(export_path, base_url=ORIGIN).status_code == 200
        assert second.get(export_path, base_url=ORIGIN).status_code == 404
        assert app.test_client().get(export_path, base_url=ORIGIN).status_code == 401
    assert second.get("/api/workspace-summary", base_url=ORIGIN).json["monitoring"] == []
    assert len(first.get("/api/workspace-summary", base_url=ORIGIN).json["monitoring"]) == 1
    assert first.delete(f"{path}/{monitor_id}", base_url=ORIGIN, headers={"Origin": ORIGIN}).status_code == 204


def test_postgres_startup_and_readiness_fail_closed(hosted_postgres, databases):
    app, config, _ = hosted_postgres
    operator, _ = databases
    credential = "test-only-hidden-credential"
    dead = make_url(config["HOSTED_DATABASE_URL"]).set(port=1, password=credential).render_as_string(hide_password=False)
    with pytest.raises(RuntimeError, match="startup failed") as error:
        create_app("testing", config | {"HOSTED_DATABASE_URL": dead})
    assert credential not in str(error.value)
    with pytest.raises(RuntimeError, match="startup failed"):
        create_app("testing", config | {"HOSTED_DATABASE_URL": os.environ["ZEROVANT_TEST_POSTGRES_URL"]})
    remote_url = make_url(config["HOSTED_DATABASE_URL"]).set(host="database.example.test")
    with pytest.raises(RuntimeError, match="TLS"):
        create_app("testing", config | {"HOSTED_DATABASE_URL": remote_url.render_as_string(hide_password=False)})
    with operator.begin() as conn:
        conn.execute(text("REVOKE EXECUTE ON FUNCTION zerovant.session_workspace(text,bigint) FROM zerovant_runtime"))
    try:
        client = app.test_client()
        assert client.get("/health", base_url=ORIGIN).status_code == 200
        assert client.get("/ready", base_url=ORIGIN).json == {"status": "unavailable"}
        assert client.get("/ready", base_url=ORIGIN).status_code == 503
    finally:
        with operator.begin() as conn:
            conn.execute(text("GRANT EXECUTE ON FUNCTION zerovant.session_workspace(text,bigint) TO zerovant_runtime"))


def test_role_gate_and_missing_membership(databases, actors):
    operator, runtime = databases
    primary, other, viewer = actors
    with pytest.raises(WorkspaceAccessError, match="non-owner role"), workspace_transaction(operator, primary):
        pytest.fail("The migration role reached runtime data.")
    wrong_tenant = WorkspacePrincipal(other.user_id, primary.workspace_id)
    with pytest.raises(WorkspaceAccessError, match="workspace membership"), workspace_transaction(runtime, wrong_tenant):
        pytest.fail("A non-member reached workspace data.")
    with pytest.raises(WorkspaceAccessError, match="workspace membership"), workspace_transaction(runtime, viewer, require_write=True):
        pytest.fail("A viewer reached a write transaction.")


def test_rls_removes_cross_tenant_rows_and_denies_direct_viewer_writes(databases, actors):
    _, runtime = databases
    primary, other, viewer = actors
    with workspace_transaction(runtime, primary, require_write=True) as conn:
        conn.execute(
            text("INSERT INTO zerovant.repos(workspace_id, id, name) VALUES (:id, 'repo-known', 'example/repo')"),
            {"id": primary.workspace_id},
        )
    with workspace_transaction(runtime, other) as conn:
        assert conn.execute(text("SELECT id FROM zerovant.repos WHERE id='repo-known'")).scalar_one_or_none() is None
        with pytest.raises(DBAPIError):
            conn.execute(
                text("INSERT INTO zerovant.repos(workspace_id, id, name) VALUES (:id, 'wrong', 'wrong')"),
                {"id": primary.workspace_id},
            )
        # The failed statement aborts this transaction. Exit without committing the error state.
        conn.rollback()
    with workspace_transaction(runtime, viewer) as conn:
        assert conn.execute(text("SELECT id FROM zerovant.repos")).scalar_one() == "repo-known"
        assert conn.execute(text("DELETE FROM zerovant.repos WHERE id='repo-known'")).rowcount == 0
    with runtime.connect() as conn:
        assert conn.execute(text("SELECT id FROM zerovant.repos")).all() == []


def test_import_preserves_ids_and_remains_readable_after_reconnect(databases, actors, tmp_path):
    _, runtime = databases
    primary, other, _ = actors
    sqlite = tmp_path / "original.db"
    scan_id = run_scan(WORKFLOW, "pasted_yaml", db_path=sqlite)
    output = CliRunner().invoke(main, [
        str(sqlite), "--user-id", str(primary.user_id), "--workspace-id", str(primary.workspace_id),
    ], env={"ZEROVANT_DATABASE_URL": os.environ["ZEROVANT_TEST_POSTGRES_RUNTIME_URL"]})
    assert output.exit_code == 0
    assert output.output.strip() == "repos: 1, scans: 1, workflows: 1, findings: 1, chains: 0, explanations: 1"
    with closing(get_db_connection(sqlite)) as local:
        fingerprint = local.execute("SELECT fingerprint FROM findings").fetchone()[0]
    rebound = create_postgres_engine(os.environ["ZEROVANT_TEST_POSTGRES_RUNTIME_URL"])
    try:
        with workspace_transaction(rebound, primary) as conn:
            assert conn.execute(text("SELECT id FROM zerovant.scans")).scalar_one() == scan_id
            assert conn.execute(text("SELECT fingerprint FROM zerovant.findings")).scalar_one() == fingerprint
        with workspace_transaction(rebound, other) as conn:
            assert conn.execute(text("SELECT id FROM zerovant.scans")).all() == []
    finally:
        rebound.dispose()


def test_import_conflict_is_atomic(databases, actors, tmp_path):
    _, runtime = databases
    primary, _, _ = actors
    path = tmp_path / "broken.db"
    run_scan(WORKFLOW, "pasted_yaml", db_path=path)
    with closing(sqlite3.connect(path)) as conn, conn:
        # Prepare an intentionally invalid fixture to test target-side foreign key rollback.
        conn.execute("UPDATE findings SET scan_id = 'missing'")
    with pytest.raises(IntegrityError):
        import_scan_database(runtime, path, primary)
    with workspace_transaction(runtime, primary) as conn:
        assert conn.execute(text("SELECT id FROM zerovant.repos")).all() == []
        assert conn.execute(text("SELECT id FROM zerovant.scans")).all() == []


def test_concurrent_transactions_keep_equal_legacy_ids_in_separate_workspaces(databases, actors):
    _, runtime = databases
    primary, other, _ = actors

    def save(actor):
        with workspace_transaction(runtime, actor, require_write=True) as conn:
            conn.execute(
                text("INSERT INTO zerovant.repos(workspace_id, id, name) VALUES (:id, 'same-id', 'shared/name')"),
                {"id": actor.workspace_id},
            )
            return conn.execute(text("SELECT workspace_id FROM zerovant.repos")).scalar_one()

    with ThreadPoolExecutor(max_workers=2) as pool:
        assert list(pool.map(save, (primary, other))) == [primary.workspace_id, other.workspace_id]


def test_scanner_can_persist_and_compare_with_existing_contract(databases, actors):
    _, runtime = databases
    owner, outsider, viewer = actors
    repository = PostgresScanRepository(runtime, owner)
    old = run_scan(WORKFLOW, "pasted_yaml", repo_name="Same fixture", repository=repository)
    fixed_workflow = WORKFLOW.replace("    steps:", "    timeout-minutes: 5\n    steps:")
    new = run_scan(fixed_workflow, "pasted_yaml", repo_name="Same fixture", repository=repository)

    first = repository.get_scan(old)
    repo_id = first["repo_id"]
    assert first["findings"][0]["rule_id"] == "missing-timeout"
    assert not {"workspace_id", "sort_order"} & first.keys()
    assert [row["scan_id"] for row in repository.get_history(repo_id)] == [old, new]
    assert [row["id"] for row in repository.list_scans(repo_id, limit=1, offset=1)] == [old]
    assert repository.list_repos()[0]["scan_count"] == 2
    assert repository.get_dashboard_stats()["recent_scans"][0]["id"] == new
    assert repository.compare_scans(old, new)["fixed_count"] == 1

    other = PostgresScanRepository(runtime, outsider)
    assert other.get_scan(old) is None and other.list_repos() == []
    with pytest.raises(RecordNotFoundError):
        other.compare_scans(old, new)
    viewer_repository = PostgresScanRepository(runtime, viewer)
    assert viewer_repository.get_scan(old) == first
    with pytest.raises(StorageError):
        viewer_repository.get_or_create_repo("Viewer cannot add this")


def test_parallel_repository_creation_handles_duplicate_name(databases, actors):
    _, runtime = databases
    owner, _, _ = actors
    repository = PostgresScanRepository(runtime, owner)
    with ThreadPoolExecutor(max_workers=2) as pool:
        ids = list(pool.map(repository.get_or_create_repo, ("same-name", "same-name")))
    assert ids == [ids[0], ids[0]]


def test_operator_retention_expires_synthetic_scans_and_audits(databases, actors):
    from app.storage.postgres_retention import expire_records

    owner, runtime = databases
    principal, other, _ = actors
    for actor in (principal, other):
        with workspace_transaction(runtime, actor) as conn:
            conn.execute(text("INSERT INTO zerovant.repos (id, name) VALUES ('retention', 'retention')"))
            conn.execute(text("""
                INSERT INTO zerovant.scans
                    (id, repo_id, scanned_at, repo_score, risk_level, finding_count, chain_count, source_type)
                VALUES
                    ('expired', 'retention', (timezone('UTC', now()) - interval '29 days 12 hours')::text, 0, 'LOW', 0, 0, 'paste'),
                    ('invalid', 'retention', NULL, 0, 'LOW', 0, 0, 'paste'),
                    ('fresh', 'retention', timezone('UTC', now())::text, 0, 'LOW', 0, 0, 'paste')
            """))
            conn.execute(text("""
                INSERT INTO zerovant.workflows (id, scan_id, file_path)
                VALUES ('expired-child', 'expired', 'synthetic.yml'), ('fresh-child', 'fresh', 'synthetic.yml')
            """))
            conn.execute(text("""
                INSERT INTO zerovant.audit_events (workspace_id, actor_id, action, occurred_at)
                VALUES (:workspace, :user, 'scan_admitted', now() - interval '29 days 12 hours'),
                       (:workspace, :user, 'scan_admitted', now())
            """), {"workspace": actor.workspace_id, "user": actor.user_id})
    with runtime.begin() as conn, pytest.raises(ValueError, match="schema owner"):
        expire_records(conn)
    with runtime.begin() as conn, pytest.raises(DBAPIError) as error:
        conn.execute(text("SELECT * FROM zerovant.expire_workspace_records()"))
    assert error.value.orig.sqlstate == "42501"
    with owner.begin() as conn:
        assert expire_records(conn) == (4, 2)
        assert expire_records(conn) == (0, 0)
    for actor in (principal, other):
        with workspace_transaction(runtime, actor) as conn:
            assert conn.execute(text("SELECT id FROM zerovant.scans")).scalars().all() == ["fresh"]
            assert conn.execute(text("SELECT id FROM zerovant.workflows")).scalars().all() == ["fresh-child"]
            assert conn.execute(text("SELECT count(*) FROM zerovant.audit_events")).scalar_one() == 1


def test_restricted_render_wsgi_boots_without_oauth(databases, monkeypatch):
    import runpy

    for name in list(os.environ):
        if name.startswith(("ZEROVANT_SUPABASE_", "ZEROVANT_GITHUB_APP_")):
            monkeypatch.delenv(name)
    for name in ("ZEROVANT_MIGRATION_DATABASE_URL", "ZEROVANT_TRUSTED_PROXY_IPS", "GITHUB_TOKEN",
                 "ANTHROPIC_API_KEY", "GUNICORN_CMD_ARGS", "ZEROVANT_DATA_DIR"):
        monkeypatch.delenv(name, raising=False)
    host = "zerovant-pilot-test.onrender.com"
    origin = f"https://{host}"
    for key, value in {
        "RENDER": "true",
        "RENDER_EXTERNAL_HOSTNAME": host,
        "ZEROVANT_MODE": "hosted",
        "ZEROVANT_HOSTED_STORAGE": "postgresql",
        "ZEROVANT_HOSTED_AUTH": "supabase",
        "ZEROVANT_PUBLIC_ORIGIN": origin,
        "ZEROVANT_DATABASE_URL": os.environ["ZEROVANT_TEST_POSTGRES_RUNTIME_URL"],
    }.items():
        monkeypatch.setenv(key, value)

    application = runpy.run_path("deploy/wsgi.py")["application"]
    try:
        client = application.test_client()
        assert application.extensions["hosted_providers"] == {}
        assert "hosted_identity" not in application.extensions
        assert not application.extensions["hosted_operator_login"]
        assert client.get("/health", base_url=f"http://{host}").status_code == 200
        assert client.get("/ready", base_url=origin).json == {"status": "ready"}
        assert client.get("/login", base_url=origin).status_code == 404
        assert client.post("/api/guest/scan", base_url=origin).status_code == 404
    finally:
        application.extensions["hosted_accounts"].engine.dispose()

    monkeypatch.delenv("RENDER")
    with pytest.raises(RuntimeError, match="Configure at least one Supabase authentication provider"):
        runpy.run_path("deploy/wsgi.py")



def test_render_accounts_wsgi_preserves_oauth_and_workspace_boundaries(oauth_app, monkeypatch):
    import runpy

    from werkzeug.test import Client

    _, calls, subjects = oauth_app
    host = "zerovant-test.onrender.com"
    transport = f"http://{host}"
    origin = f"https://{host}"
    for name, value in {
        "RENDER": "true", "RENDER_EXTERNAL_HOSTNAME": host, "ZEROVANT_RENDER_PREVIEW": "accounts",
        "ZEROVANT_MODE": "hosted", "ZEROVANT_HOSTED_STORAGE": "postgresql",
        "ZEROVANT_HOSTED_AUTH": "supabase", "ZEROVANT_PUBLIC_ORIGIN": origin,
        "ZEROVANT_DATABASE_URL": os.environ["ZEROVANT_TEST_POSTGRES_RUNTIME_URL"],
        "ZEROVANT_TRUSTED_PROXY_IPS": "",
    }.items():
        monkeypatch.setenv(name, value)
    monkeypatch.delenv("ZEROVANT_MIGRATION_DATABASE_URL", raising=False)
    entrypoint = runpy.run_path("deploy/wsgi.py")
    app = entrypoint["app"]
    browser = Client(entrypoint["application"])
    second = Client(entrypoint["application"])
    headers = {"Origin": origin, "X-Forwarded-Proto": "http", "X-Forwarded-Host": "other.invalid"}
    try:
        login = browser.get("/login", base_url=transport, headers=headers)
        assert login.status_code == 200
        assert b"Continue with GitHub" in login.data and b"Continue with Google" in login.data
        assert browser.get("/login", base_url="http://other.invalid", headers=headers).status_code == 400
        assert browser.get("/ready", base_url=transport).status_code == 200
        assert browser.post("/auth/start/github", base_url=transport, data={"intent": "login"}).status_code == 403
        for client, provider, code, subject in (
            (browser, "github", "phase12-controlled-github", "120001"),
            (second, "google", "phase12-controlled-google", "120002"),
        ):
            subjects[code] = subject
            started = client.post(f"/auth/start/{provider}", base_url=transport, headers=headers)
            assert started.status_code == 200
            assert "Secure; HttpOnly" in started.headers["Set-Cookie"]
            done = client.get(f"/auth/callback/{provider}", base_url=transport, query_string={"code": code})
            assert done.status_code == 303 and done.location == "/workspace#overview"
            assert "Secure; HttpOnly" in done.headers["Set-Cookie"]
        assert [call[0] for call in calls] == ["github", "google"]
        workspace = browser.get("/workspace", base_url=transport)
        assert workspace.status_code == 200
        assert all(item in workspace.data for item in (b"Attack Graph", b"Findings", b"Remediation"))
        assert b'scan-repo-url' not in workspace.data and b'data-route="monitoring"' not in workspace.data
        assert browser.get("/api/monitors", base_url=transport).status_code == 404
        assert browser.post("/api/monitoring/worker", base_url=transport, headers=headers).status_code == 404
        assert browser.post("/api/guest/scan", base_url=transport, headers=headers,
                            json={"repo_url": "https://github.com/example/project"}).status_code == 400
        assert browser.post("/api/scan", base_url=transport, headers=headers,
                            json={"repo_url": "https://github.com/example/project"}).status_code == 400
        scanned = browser.post("/api/scan", base_url=transport, headers=headers, json={"yaml": WORKFLOW})
        assert scanned.status_code == 201
        path = "/api/scans/" + scanned.json["scan_id"]
        assert browser.get(path, base_url=transport).status_code == 200
        assert second.get(path, base_url=transport).status_code == 404
    finally:
        app.extensions["hosted_accounts"].engine.dispose()

@pytest.mark.parametrize("provider", ["github", "google"])
def test_oauth_retry_navigates_to_a_fresh_login(oauth_app, provider):
    app, _, _ = oauth_app
    client = app.test_client()
    assert _oauth_start(client, provider).status_code == 200
    cancelled = client.get(f"/auth/callback/{provider}?error=access_denied", base_url=ORIGIN)
    assert cancelled.status_code == 400
    assert cancelled.headers["Referrer-Policy"] == "no-referrer"
    assert b'<form' not in cancelled.data
    assert b'href="/login"' in cancelled.data
    assert client.get("/login", base_url=ORIGIN).headers["Referrer-Policy"] == "strict-origin-when-cross-origin"
    assert client.post(f"/auth/start/{provider}", base_url=ORIGIN, headers={"Origin": "null"}).status_code == 403
    assert _oauth_start(client, provider).status_code == 200


def test_unified_on_demand_lease_is_writer_and_workspace_scoped(databases, actors):
    from app.storage.postgres_monitors import PostgresMonitorStore
    primary, other, viewer = actors
    store = PostgresMonitorStore(databases[1])
    monitor = store.add(primary, "example/repository", 1)
    mid = monitor["id"]
    now = int(time.time())
    assert store.claim_requested(other, mid, now) is None
    with pytest.raises(WorkspaceAccessError):
        store.claim_requested(viewer, mid, now)
    claim = store.claim_requested(primary, mid, now)
    assert claim and claim.account_id == primary and claim.id == mid
    assert store.claim_requested(primary, mid, now) is None
    assert store.finish(claim, MonitorResult("unchanged"), now + 1)


def test_unified_postgres_guest_and_workspace_isolation(databases, tmp_path, monkeypatch):
    monkeypatch.setenv("ZEROVANT_PUBLIC_GITHUB_AUTH", "oauth-app")
    monkeypatch.setenv("ZEROVANT_PUBLIC_GITHUB_CLIENT_ID", "synthetic-client-id")
    monkeypatch.setenv("ZEROVANT_PUBLIC_GITHUB_CLIENT_SECRET", "synthetic-client-secret")
    app = create_app("testing", {
        "ZEROVANT_MODE": "hosted", "PUBLIC_ORIGIN": ORIGIN, "HOSTED_STORAGE": "postgresql",
        "HOSTED_DATABASE_URL": os.environ["ZEROVANT_TEST_POSTGRES_RUNTIME_URL"],
        "RENDER_FREE_PILOT": True, "RENDER_UNIFIED": True,
        "RENDER_REPOSITORY_GLOBAL": True, "RENDER_EXTENSION_SCAN": True,
    })
    store = app.extensions["hosted_accounts"]
    monkeypatch.setenv("ZEROVANT_MIGRATION_DATABASE_URL", os.environ["ZEROVANT_TEST_POSTGRES_URL"])
    clients = [_hosted_login(app, [])[0] for _ in range(2)]
    first = clients[0].post("/api/scan",base_url=ORIGIN,headers={"Origin":ORIGIN},json={"yaml":WORKFLOW})
    assert first.status_code == 201
    scan_id = first.json["scan_id"]
    assert clients[0].get("/api/scans/"+scan_id,base_url=ORIGIN).status_code==200
    assert clients[1].get("/api/scans/"+scan_id,base_url=ORIGIN).status_code==404
    guest = clients[0].post("/api/guest/scan",base_url=ORIGIN,headers={"Origin":ORIGIN},json={"yaml":WORKFLOW})
    assert guest.status_code==200 and guest.headers["Cache-Control"]=="no-store"
    assert clients[0].get("/api/scans/"+guest.json["scan"]["id"],base_url=ORIGIN).status_code==404
    assert clients[0].post("/logout",base_url=ORIGIN,headers={"Origin":ORIGIN}).status_code==303
    assert clients[0].get("/api/repos",base_url=ORIGIN).status_code==401
    store.engine.dispose()

@pytest.mark.parametrize('provider',['github','google'])
def test_unified_provider_login_guest_scan_and_logout(oauth_app, monkeypatch, provider):
    original, _, subjects = oauth_app
    monkeypatch.setenv('ZEROVANT_PUBLIC_GITHUB_AUTH','oauth-app')
    monkeypatch.setenv('ZEROVANT_PUBLIC_GITHUB_CLIENT_ID','synthetic-client-id')
    monkeypatch.setenv('ZEROVANT_PUBLIC_GITHUB_CLIENT_SECRET','synthetic-client-secret')
    app=create_app('testing',{
        'ZEROVANT_MODE':'hosted','PUBLIC_ORIGIN':ORIGIN,'HOSTED_STORAGE':'postgresql',
        'HOSTED_DATABASE_URL':os.environ['ZEROVANT_TEST_POSTGRES_RUNTIME_URL'],
        'RENDER_FREE_PILOT':True,'RENDER_UNIFIED':True,'RENDER_REPOSITORY_GLOBAL':True,'RENDER_EXTENSION_SCAN':True,
    })
    code='unified-provider-code'
    subjects[code]='9001'
    client=app.test_client()
    try:
        token=_oauth_login(client,code,provider)
        assert app.extensions['hosted_accounts'].account_for_session(token)
        assert client.get('/workspace',base_url=ORIGIN).status_code==200
        assert _post(client,'/api/guest/scan',json={'yaml':WORKFLOW}).status_code==200
        assert _post(client,'/api/scan',json={'yaml':WORKFLOW}).status_code==201
        assert _post(client,'/logout').status_code==303
        assert client.get('/api/repos',base_url=ORIGIN).status_code==401
    finally:
        app.extensions['hosted_accounts'].engine.dispose()
