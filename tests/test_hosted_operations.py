"""Hosted quotas, WSGI safety, readiness and backup/restore coverage."""

import runpy
from contextlib import closing
from pathlib import Path

import pytest

from app import create_app
from app.ingest.github_client import GitHubClient
from app.storage.accounts import MAX_HOSTED_ACCOUNTS
from app.storage.db import HOSTED_WORKSPACE_MAX_BYTES, get_db_connection, transaction
from app.storage.errors import StorageCapacityError
from app.web.hosted import COOKIE

ORIGIN = "https://operations.test"
PASSWORD = "synthetic test account password"
WORKFLOW = """name: CI
on: push
permissions: read-all
jobs:
  run:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      - run: echo checked
"""


@pytest.fixture
def platform(tmp_path):
    return make_hosted(tmp_path / "data")


def make_hosted(root):
    return create_app("testing", {
        "ZEROVANT_MODE": "hosted", "PUBLIC_ORIGIN": ORIGIN, "HOSTED_DATA_DIR": str(root),
    })


def post(client, route, **kwargs):
    return client.post(route, base_url=ORIGIN, headers={"Origin": ORIGIN}, **kwargs)


def login(client):
    return post(client, "/login", data={"username": "operator-test", "password": PASSWORD})


def test_render_pilot_limits_scan_attempts_across_clients(tmp_path):
    app = create_app("testing", {
        "ZEROVANT_MODE": "hosted", "PUBLIC_ORIGIN": ORIGIN, "HOSTED_DATA_DIR": str(tmp_path / "pilot"),
        "RENDER_FREE_PILOT": True,
    })
    client = app.test_client()
    budget = app.extensions["pilot_scan_limiter"]
    for _ in range(96):
        assert budget.is_allowed("global", limit=96, window_seconds=86400)[0]
    for remote in ("192.0.2.20", "192.0.2.21"):
        blocked = post(client, "/api/guest/scan", json={"yaml": WORKFLOW}, environ_overrides={"REMOTE_ADDR": remote})
        assert blocked.status_code == 429
        assert blocked.json["error"]["code"] == "PILOT_RATE_LIMIT"
        assert int(blocked.headers["Retry-After"]) > 0


def test_render_pilot_request_budget_preserves_liveness(tmp_path):
    app = create_app("testing", {
        "ZEROVANT_MODE": "hosted", "PUBLIC_ORIGIN": ORIGIN, "HOSTED_DATA_DIR": str(tmp_path / "pilot"),
        "RENDER_FREE_PILOT": True,
    })
    client = app.test_client()
    for _ in range(60):
        assert client.get("/", base_url=ORIGIN).status_code == 200
    response = client.get("/", base_url=ORIGIN, headers={"X-Forwarded-For": "192.0.2.50"})
    assert response.status_code == 429
    assert response.json["error"]["code"] == "PILOT_RATE_LIMIT"
    assert client.get("/health", base_url=ORIGIN).status_code == 200


def test_ready_probes_schema_and_has_generic_failure(tmp_path, platform):
    hosted_client = platform.test_client()
    assert hosted_client.get("/ready", base_url=ORIGIN).json == {"status": "ready"}
    assert hosted_client.get("/ready", base_url="http://operations.test").status_code == 400

    invalid_path = tmp_path / "corrupt.db"
    invalid_path.write_bytes(b"not a SQLite database")
    local = create_app("testing", {"DATABASE_PATH": str(invalid_path)}).test_client()
    result = local.get("/ready")
    assert result.status_code == 503 and result.json == {"status": "unavailable"}
    assert local.get("/health").status_code == 200


def test_hosted_workspace_quota_is_transactional_and_local_is_unchanged(tmp_path):
    target = tmp_path / "hosted.db"
    with closing(get_db_connection(target, hosted_workspace=True)) as host:
        with host:
            host.execute("CREATE TABLE budget_test (payload BLOB NOT NULL)")
        with pytest.raises(StorageCapacityError, match="limit reached"):
            with transaction(host):
                host.execute("INSERT INTO budget_test VALUES (zeroblob(?))", (HOSTED_WORKSPACE_MAX_BYTES,))
        assert host.execute("SELECT COUNT(*) FROM budget_test").fetchone()[0] == 0

    # Reopening through the hosted path re-applies the connection limit.
    with closing(get_db_connection(target, hosted_workspace=True)) as host:
        limit = host.execute("PRAGMA max_page_count").fetchone()[0]
        assert limit * host.execute("PRAGMA page_size").fetchone()[0] == HOSTED_WORKSPACE_MAX_BYTES

    with closing(get_db_connection(tmp_path / "local.db")) as local, local:
        local.execute("CREATE TABLE budget_test (payload BLOB NOT NULL)")
        local.execute("INSERT INTO budget_test VALUES (zeroblob(?))", (HOSTED_WORKSPACE_MAX_BYTES,))
        assert local.execute("SELECT length(payload) FROM budget_test").fetchone()[0] == HOSTED_WORKSPACE_MAX_BYTES


def test_hosted_account_capacity_and_manual_scan_limits(platform, monkeypatch):
    accounts = platform.extensions["hosted_accounts"]
    accounts.add("operator-test", PASSWORD)
    for number in range(MAX_HOSTED_ACCOUNTS - 1):
        accounts.add(f"fixture-{number}", PASSWORD)
    with pytest.raises(ValueError, match="account limit"):
        accounts.add("too-many", PASSWORD)

    client = platform.test_client()
    assert login(client).status_code == 303
    slots = platform.extensions["hosted_scan_slots"]
    assert slots.acquire(blocking=False)
    try:
        busy = post(client, "/api/scan", json={"yaml": WORKFLOW})
        assert busy.status_code == 429 and busy.json["error"]["code"] == "SCAN_BUSY"
    finally:
        slots.release()

    def at_capacity(**_kwargs):
        raise StorageCapacityError("test-only storage fault")

    with monkeypatch.context() as patch:
        patch.setattr("app.api.routes.run_scan", at_capacity)
        exhausted = post(client, "/api/scan", json={"yaml": WORKFLOW})
        assert exhausted.status_code == 507 and exhausted.json["error"]["code"] == "STORAGE_CAPACITY"
        assert "test-only storage fault" not in exhausted.get_data(as_text=True)
    assert post(client, "/api/scan", json={"yaml": WORKFLOW}).status_code == 201
    limited = post(client, "/api/scan", json={"yaml": WORKFLOW})
    assert limited.status_code == 429 and limited.json["error"]["code"] == "SCAN_RATE_LIMIT"


def test_backup_restores_scan_and_monitor_without_reviving_session(platform, tmp_path):
    accounts = platform.extensions["hosted_accounts"]
    accounts.add("operator-test", PASSWORD)
    client = platform.test_client()
    assert login(client).status_code == 303
    cookie = client.get_cookie(COOKIE, domain="operations.test")
    result = post(client, "/api/scan", json={"yaml": WORKFLOW})
    assert result.status_code == 201
    scan_id = result.json["scan_id"]
    assert post(client, "/api/monitors", json={"repo_url": "https://github.com/some/public"}).status_code == 201

    backup, restored = tmp_path / "backup", tmp_path / "restored"
    cli = platform.test_cli_runner()
    result = cli.invoke(args=["hosted-backup", str(backup)])
    assert result.exit_code == 0 and "Verified 2 database copies" in result.output
    assert cli.invoke(args=["hosted-backup", str(backup)]).exit_code == 1
    assert cli.invoke(args=["hosted-backup", str(accounts.root / "child")]).exit_code == 1
    result = cli.invoke(args=["hosted-restore", str(backup), str(restored)])
    assert result.exit_code == 0 and "Verified 2 restored databases" in result.output

    new_client = make_hosted(restored).test_client()
    new_client.set_cookie(COOKIE, cookie.value, domain="operations.test")
    path = f"/api/scans/{scan_id}"
    assert new_client.get(path, base_url=ORIGIN).status_code == 401
    assert login(new_client).status_code == 303
    assert new_client.get(path, base_url=ORIGIN).json == client.get(path, base_url=ORIGIN).json
    assert len(new_client.get("/api/monitors", base_url=ORIGIN).json["monitors"]) == 1
    assert not (restored / "snapshot.json").exists()
    (backup / "snapshot.json").write_text('{"format": 1, "databases": 3}', encoding="utf-8")
    failed = cli.invoke(args=["hosted-restore", str(backup), str(tmp_path / "incomplete")])
    assert failed.exit_code == 1 and not (tmp_path / "incomplete").exists()


def test_only_explicit_hosted_github_proxy_is_used(monkeypatch):
    monkeypatch.setenv("HTTPS_PROXY", "http://environment-proxy.invalid")
    monkeypatch.setenv("GITHUB_TOKEN", "synthetic-local-pat")
    direct = GitHubClient.hosted_public("direct").session
    restricted = GitHubClient.hosted_public("pythonanywhere").session
    assert not direct.proxies and not direct.trust_env
    assert restricted.proxies == {"https": "http://proxy.server:3128"}
    assert not restricted.trust_env and "Authorization" not in restricted.headers
    with pytest.raises(RuntimeError, match="ZEROVANT_GITHUB_EGRESS"):
        create_app("testing", {
            "ZEROVANT_MODE": "hosted", "PUBLIC_ORIGIN": ORIGIN, "HOSTED_DATA_DIR": str(Path.cwd()),
            "HOSTED_GITHUB_EGRESS": "http://untrusted.invalid",
        })


def test_wsgi_requires_explicit_mode(tmp_path, monkeypatch):
    monkeypatch.delenv("ZEROVANT_MODE", raising=False)
    with pytest.raises(RuntimeError, match="ZEROVANT_MODE"):
        runpy.run_path("deploy/wsgi.py")
    monkeypatch.setenv("ZEROVANT_MODE", "local")
    monkeypatch.setenv("FLASK_ENV", "development")
    monkeypatch.setenv("FLASK_DEBUG", "1")
    monkeypatch.setenv("DATABASE_PATH", str(tmp_path / "wsgi.db"))
    application = runpy.run_path("deploy/wsgi.py")["application"]
    assert not application.debug
    assert application.test_client().get("/ready").status_code == 200


@pytest.mark.parametrize(("setting", "value", "message"), [
    ("ZEROVANT_MODE", "local", "ZEROVANT_MODE"),
    ("ZEROVANT_HOSTED_STORAGE", "sqlite", "ZEROVANT_HOSTED_STORAGE"),
    ("ZEROVANT_HOSTED_AUTH", "operator", "ZEROVANT_HOSTED_AUTH"),
    ("ZEROVANT_PUBLIC_ORIGIN", "https://localhost", "ZEROVANT_PUBLIC_ORIGIN"),
    ("ZEROVANT_MIGRATION_DATABASE_URL", "synthetic-operator-setting", "operator-only"),
    ("ZEROVANT_TRUSTED_PROXY_IPS", "192.0.2.23", "empty TLS proxy peer list"),
])
def test_render_wsgi_requires_safe_configuration(monkeypatch, setting, value, message):
    for name, configured in {
        "RENDER": "true",
        "RENDER_EXTERNAL_HOSTNAME": "zerovant-test.onrender.com",
        "ZEROVANT_MODE": "hosted",
        "ZEROVANT_HOSTED_STORAGE": "postgresql",
        "ZEROVANT_HOSTED_AUTH": "supabase",
        "ZEROVANT_PUBLIC_ORIGIN": "https://zerovant-test.onrender.com",
        "ZEROVANT_TRUSTED_PROXY_IPS": "",
    }.items():
        monkeypatch.setenv(name, configured)
    for name in ("ZEROVANT_MIGRATION_DATABASE_URL", "GITHUB_TOKEN", "ANTHROPIC_API_KEY",
                 "GUNICORN_CMD_ARGS", "ZEROVANT_DATA_DIR"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv(setting, value)

    with pytest.raises(RuntimeError, match=message) as error:
        runpy.run_path("deploy/wsgi.py")
    assert "synthetic-operator-setting" not in str(error.value)


def test_hosted_wsgi_does_not_fall_back_to_sqlite(tmp_path, monkeypatch):
    data_dir = tmp_path / "hosted-state"
    database_url = "sqlite://synthetic-secret"
    monkeypatch.setenv("ZEROVANT_MODE", "hosted")
    monkeypatch.setenv("ZEROVANT_PUBLIC_ORIGIN", ORIGIN)
    monkeypatch.setenv("ZEROVANT_DATA_DIR", str(data_dir))
    monkeypatch.setenv("ZEROVANT_DATABASE_URL", database_url)
    with pytest.raises(RuntimeError, match="PostgreSQL") as error:
        runpy.run_path("deploy/wsgi.py")
    assert "synthetic-secret" not in str(error.value)
    assert not data_dir.exists()
    monkeypatch.setenv("ZEROVANT_HOSTED_STORAGE", "sqlite")
    with pytest.raises(RuntimeError, match="cannot be used"):
        runpy.run_path("deploy/wsgi.py")
    monkeypatch.delenv("ZEROVANT_DATABASE_URL")
    monkeypatch.setenv("ZEROVANT_HOSTED_STORAGE", "postgresql")
    with pytest.raises(RuntimeError, match="requires ZEROVANT_DATABASE_URL"):
        runpy.run_path("deploy/wsgi.py")


def test_guest_scans_are_bounded_and_leave_no_workspace_records(platform):
    client = platform.test_client()
    path = "/api/guest/scan"
    assert client.post(path, base_url=ORIGIN, json={"yaml": WORKFLOW}).status_code == 403
    assert post(client, path, json={"yaml": "x" * (161 * 1024)}).status_code == 413
    response = post(client, path, json={"yaml": WORKFLOW})
    assert response.status_code == 200 and response.json["scan"]["finding_count"] == 0
    ephemeral_id = response.json["scan"]["id"]
    assert response.headers["Cache-Control"] == "no-store"
    limited = post(client, path, json={"yaml": WORKFLOW})
    assert limited.status_code == 429 and limited.headers["Retry-After"]
    assert client.get(f"/api/scans/{ephemeral_id}", base_url=ORIGIN).status_code == 401
    platform.extensions["hosted_accounts"].add("operator-test", PASSWORD)
    assert login(client).status_code == 303
    assert client.get(f"/api/scans/{ephemeral_id}", base_url=ORIGIN).status_code == 404


def test_gunicorn_rejects_invalid_forwarded_peer_without_echoing_it(monkeypatch):
    monkeypatch.setenv("ZEROVANT_TRUSTED_PROXY_IPS", "127.0.0.1, ::1")
    config = runpy.run_path("deploy/gunicorn.conf.py")
    assert config["forwarded_allow_ips"] == "127.0.0.1,::1"

    invalid_peer = "synthetic-invalid-peer"
    monkeypatch.setenv("ZEROVANT_TRUSTED_PROXY_IPS", invalid_peer)
    with pytest.raises(RuntimeError, match="ZEROVANT_TRUSTED_PROXY_IPS") as error:
        runpy.run_path("deploy/gunicorn.conf.py")
    assert invalid_peer not in str(error.value)
    assert error.value.__suppress_context__


def test_restricted_pilot_exposes_only_https_get_and_head_probes(tmp_path):
    app = create_app("testing", {
        "ZEROVANT_MODE": "hosted", "PUBLIC_ORIGIN": ORIGIN, "HOSTED_DATA_DIR": str(tmp_path / "restricted"),
        "RENDER_FREE_PILOT": True, "RESTRICTED_PILOT": True,
    })
    client = app.test_client()
    for path in ("/health", "/ready"):
        for method in ("GET", "HEAD"):
            assert client.open(path, method=method, base_url=ORIGIN).status_code == 200
        assert client.get(path, base_url="http://operations.test").status_code == 400
        assert client.options(path, base_url=ORIGIN).status_code == 404
    for route in app.url_map.iter_rules():
        if route.endpoint in {"health", "ready"}:
            continue
        path = route.rule
        for argument in route.arguments:
            path = path.replace(f"<{argument}>", "42").replace(f"<int:{argument}>", "42")
            path = path.replace(f"<path:{argument}>", "42").replace(f"<uuid:{argument}>", "00000000-0000-0000-0000-000000000042")
        for method in route.methods - {"HEAD", "OPTIONS"}:
            assert client.open(path, method=method, base_url=ORIGIN).status_code == 404, (method, path)


def test_render_edge_probes_ignore_forwarding_and_require_exact_host(tmp_path, monkeypatch):
    app = create_app("testing", {
        "ZEROVANT_MODE": "hosted", "PUBLIC_ORIGIN": ORIGIN, "HOSTED_DATA_DIR": str(tmp_path / "edge"),
        "RENDER_FREE_PILOT": True, "RESTRICTED_PILOT": True, "RENDER_EDGE_PROBES": True,
    })
    client = app.test_client()
    transport = "http://operations.test"
    headers = {
        "Forwarded": "for=192.0.2.2;proto=https;host=operations.test",
        "X-Forwarded-Proto": "https", "X-Forwarded-Host": "operations.test",
        "X-Forwarded-For": "192.0.2.2", "SCRIPT_NAME": "/health", "PATH_INFO": "/health",
    }
    for path in ("/health", "/ready"):
        assert client.get(path, base_url=transport).status_code == 200
        assert client.get(path, base_url=transport, headers=headers).status_code == 200
        assert client.get(path, base_url="http://wrong.test", headers=headers).status_code == 404
        assert client.post(path, base_url=transport, headers=headers).status_code == 404
    assert client.post("/api/guest/scan", base_url=transport, headers=headers).status_code == 404
    assert client.get("/", base_url=transport, headers=headers).status_code == 404

    monkeypatch.setenv("RENDER", "true")
    monkeypatch.setenv("ZEROVANT_TRUSTED_PROXY_IPS", "192.0.2.2")
    settings = runpy.run_path("deploy/gunicorn.conf.py")
    assert settings["forwarded_allow_ips"] == ""
    assert settings["secure_scheme_headers"] == {}
    assert settings["forwarder_headers"] == ""



def test_render_yaml_preview_routes_and_ephemeral_results(tmp_path, monkeypatch):
    host = "zerovant-test.onrender.com"
    transport = f"http://{host}"
    origin = f"https://{host}"
    database = tmp_path / "never-created.db"
    for name, value in {
        "RENDER": "true", "RENDER_EXTERNAL_HOSTNAME": host, "ZEROVANT_RENDER_PREVIEW": "yaml",
        "ZEROVANT_MODE": "hosted", "ZEROVANT_HOSTED_STORAGE": "postgresql",
        "ZEROVANT_HOSTED_AUTH": "supabase", "ZEROVANT_PUBLIC_ORIGIN": origin,
        "ZEROVANT_DATABASE_URL": "postgresql+psycopg://unused.invalid/never",
        "ZEROVANT_TRUSTED_PROXY_IPS": "",
    }.items():
        monkeypatch.setenv(name, value)
    for name in ("ZEROVANT_MIGRATION_DATABASE_URL", "GITHUB_TOKEN", "ANTHROPIC_API_KEY",
                 "GUNICORN_CMD_ARGS", "ZEROVANT_DATA_DIR"):
        monkeypatch.delenv(name, raising=False)
    app = runpy.run_path("deploy/wsgi.py")["application"]
    app.config["DATABASE_PATH"] = str(database)
    client = app.test_client()
    assert "hosted_accounts" not in app.extensions
    assert "hosted_identity" not in app.extensions
    assert client.get("/", base_url=transport).status_code == 200
    landing = client.get("/", base_url=transport).data
    for filename in ("zerovant-1.1.0-py3-none-any.whl", "zerovant-extension-1.1.0.zip", "SHA256SUMS.txt"):
        assert f"https://github.com/amarnath-a-ai/ZEROVANT/releases/download/v1.1.0/{filename}".encode() in landing
    guest = client.get("/guest", base_url=transport)
    assert guest.status_code == 200 and b"Scan YAML" in guest.data and b'repo-url' not in guest.data
    assert guest.headers["Strict-Transport-Security"].startswith("max-age=")
    assert "default-src 'self'" in guest.headers["Content-Security-Policy"]
    assert client.get("/ready", base_url=transport).json == {"status": "ready"}
    for path in ("/workspace", "/login", "/signup", "/auth/start/github", "/api/scans",
                 "/api/stats", "/api/health", "/static/js/app.js"):
        assert client.get(path, base_url=transport).status_code == 404
    for path in ("/api/scan", "/api/github/webhook", "/api/automation/worker-tick", "/account/delete"):
        assert client.post(path, base_url=transport, headers={"Origin": origin}).status_code == 404
    for asset in ("css/landing.css", "css/hosted.css", "js/guest.js", "js/icons.js", "fonts/InterVariable.woff2"):
        assert client.get(f"/static/{asset}", base_url=transport).status_code == 200

    headers = {"Origin": origin, "X-Forwarded-For": "192.0.2.1", "X-Forwarded-Proto": "https"}
    path = "/api/guest/scan"
    assert client.post(path, base_url=transport, json={"yaml": WORKFLOW}).status_code == 403
    assert client.post(path, base_url=transport, headers={**headers, "Origin": "https://other.test"},
                       json={"yaml": WORKFLOW}).status_code == 403
    assert client.post(path, base_url="http://other.test", headers=headers, json={"yaml": WORKFLOW}).status_code == 400
    forbidden = client.post(path, base_url=transport, headers=headers, json={"repo_url": "https://github.com/a/b"})
    assert forbidden.status_code == 400
    workflow = Path("tests/fixtures/extension/chains/chain_credential_persistence.yml").read_text(encoding="utf-8")
    result = client.post(path, base_url=transport, headers=headers, json={"yaml": workflow})
    assert result.status_code == 200
    scan = result.json["scan"]
    assert scan["repo_score"] > 0
    assert scan["workflow_count"] == 1
    assert any(finding["explanation"]["fix_diff"] for finding in scan["findings"])
    assert scan["chains"][0]["nodes"] and scan["chains"][0]["edges"]
    assert result.headers["Cache-Control"] == "no-store"
    assert not result.headers.getlist("Set-Cookie")
    assert client.get(f"/api/scans/{scan['id']}", base_url=transport).status_code == 404
    limited = client.post(path, base_url=transport, headers={**headers, "X-Forwarded-For": "192.0.2.2"},
                          json={"yaml": WORKFLOW}, environ_overrides={"REMOTE_ADDR": "192.0.2.3"})
    assert limited.status_code == 429 and limited.headers["Retry-After"]
    assert not database.exists()


@pytest.fixture
def render_repository_preview():
    return create_app("testing", {
        "ZEROVANT_MODE": "hosted", "PUBLIC_ORIGIN": "https://zerovant-test.onrender.com",
        "RENDER_FREE_PILOT": True, "RENDER_REPOSITORY_PREVIEW": True,
        "RENDER_REPOSITORY_PEERS": "10.0.0.8",
    })


def test_render_repository_preview_fails_closed_without_pinned_ingress():
    with pytest.raises(RuntimeError, match="verified ingress"):
        create_app("testing", {
            "ZEROVANT_MODE": "hosted", "PUBLIC_ORIGIN": "https://zerovant-test.onrender.com",
            "RENDER_FREE_PILOT": True, "RENDER_REPOSITORY_PREVIEW": True,
        })


def test_render_global_repository_preview_separates_repository_and_yaml_capacity(monkeypatch):
    from types import SimpleNamespace

    origin = "https://zerovant-test.onrender.com"
    transport = "http://zerovant-test.onrender.com"
    config = {
        "ZEROVANT_MODE": "hosted", "PUBLIC_ORIGIN": origin, "RENDER_FREE_PILOT": True,
        "RENDER_REPOSITORY_PREVIEW": True, "RENDER_REPOSITORY_GLOBAL": True,
    }
    with pytest.raises(RuntimeError, match="leave ingress peers unset"):
        create_app("testing", {**config, "RENDER_REPOSITORY_PEERS": "10.0.0.8"})
    app = create_app("testing", config)
    client = app.test_client()
    calls = []

    def absent(self, url, **kwargs):
        assert "Authorization" not in self.headers
        calls.append(url)
        return SimpleNamespace(status_code=404, close=lambda: None)

    monkeypatch.setattr("requests.Session.get", absent)
    path = "/api/guest/scan"
    payload = {"repo_url": "https://github.com/example/public"}
    assert client.post(path, base_url=transport, json=payload).status_code == 403
    assert not calls
    for address in ("1.1.1.1", "9.9.9.9"):
        response = client.post(path, base_url=transport, json=payload,
                               headers={"Origin": origin, "CF-Connecting-IP": address})
        assert response.status_code == 502
    denied = client.post(path, base_url=transport, json=payload, headers={"Origin": origin},
                         environ_overrides={"REMOTE_ADDR": "10.0.0.9"})
    assert denied.status_code == 429 and denied.headers["Retry-After"]
    assert len(calls) == 2 and "render_repository_clients" not in app.extensions
    assert client.get("/login", base_url=transport).status_code == 404
    assert client.post(path, base_url=transport, headers={"Origin": origin}, json={"yaml": WORKFLOW}).status_code == 200


def test_global_repository_preview_stops_at_28_outbound_calls():
    from app.api.limiter import GuestGitHubCapacityError, reserve_guest_github_request

    app = create_app("testing", {
        "ZEROVANT_MODE": "hosted", "PUBLIC_ORIGIN": "https://zerovant-test.onrender.com",
        "RENDER_FREE_PILOT": True, "RENDER_REPOSITORY_PREVIEW": True, "RENDER_REPOSITORY_GLOBAL": True,
    })
    with app.app_context():
        for _ in range(28):
            reserve_guest_github_request()
        with pytest.raises(GuestGitHubCapacityError) as exhausted:
            reserve_guest_github_request()
        assert 0 < exhausted.value.retry_after <= 3600


def test_render_repository_preview_checks_peer_then_limits_client(render_repository_preview, monkeypatch):
    app = render_repository_preview
    client = app.test_client()
    origin = app.config["PUBLIC_ORIGIN"]
    host = "http://zerovant-test.onrender.com"
    commit = "a" * 40
    calls = []

    def resolve(self, url, ref):
        calls.append(url)
        return commit

    def read(self, url, ref, *, require_pinned):
        assert ref == commit and require_pinned
        return [(".github/workflows/ci.yml", WORKFLOW)]

    monkeypatch.setattr(GitHubClient, "fetch_commit", resolve)
    monkeypatch.setattr(GitHubClient, "fetch_workflows", read)
    payload = {"repo_url": "https://github.com/example/public"}
    path = "/api/guest/scan"
    headers = {"Origin": origin, "CF-Connecting-IP": "1.1.1.1"}

    denied = client.post(path, base_url=host, headers=headers, json=payload,
                         environ_overrides={"REMOTE_ADDR": "10.0.0.9"})
    assert denied.status_code == 503 and calls == []
    assert client.post(path, base_url=host, headers={"Origin": origin}, json=payload,
                       environ_overrides={"REMOTE_ADDR": "10.0.0.8"}).status_code == 503
    valid = client.post(path, base_url=host, headers=headers, json=payload,
                        environ_overrides={"REMOTE_ADDR": "10.0.0.8"})
    assert valid.status_code == 200 and valid.json["scan"]["commit_sha"] == commit
    assert valid.headers["Cache-Control"] == "no-store" and "Set-Cookie" not in valid.headers
    same_client = client.post(path, base_url=host, headers={**headers, "X-Forwarded-For": "8.8.8.8"},
                              json=payload, environ_overrides={"REMOTE_ADDR": "10.0.0.8"})
    assert same_client.status_code == 429 and same_client.headers["Retry-After"]
    assert len(calls) == 1
    second_client = client.post(path, base_url=host, headers={**headers, "CF-Connecting-IP": "9.9.9.9"},
                                json=payload, environ_overrides={"REMOTE_ADDR": "10.0.0.8"})
    assert second_client.status_code == 200 and len(calls) == 2
    assert client.post(path, base_url=host, headers={"Origin": origin}, json={"yaml": WORKFLOW}).status_code == 200
    assert client.get("/workspace", base_url=host).status_code == 404
    assert client.get(f"/api/scans/{valid.json['scan']['id']}", base_url=host).status_code == 404
    assert "hosted_accounts" not in app.extensions


def test_render_repository_preview_shares_egress_budget_without_blocking_yaml(render_repository_preview, monkeypatch):
    app = render_repository_preview
    client = app.test_client()
    origin = app.config["PUBLIC_ORIGIN"]
    host = "http://zerovant-test.onrender.com"
    budget = app.extensions["hosted_guest_github_limiter"]
    for _ in range(40):
        assert budget.is_allowed("global", limit=40, window_seconds=3600)[0]

    def never_connect(*args, **kwargs):
        pytest.fail("A saturated budget must stop the request before opening an upstream connection.")

    monkeypatch.setattr("requests.Session.get", never_connect)
    path = "/api/guest/scan"
    for ip in ("1.1.1.1", "9.9.9.9"):
        headers = {"Origin": origin, "CF-Connecting-IP": ip}
        response = client.post(path, base_url=host, headers=headers, json={"repo_url": "https://github.com/example/public"},
                               environ_overrides={"REMOTE_ADDR": "10.0.0.8"})
        assert response.status_code == 503 and response.json["error"]["code"] == "GITHUB_BUDGET_EXHAUSTED"
        assert response.headers["Retry-After"]
    assert client.post(path, base_url=host, headers={"Origin": origin}, json={"yaml": WORKFLOW}).status_code == 200


def test_render_repository_preview_denies_inaccessible_repo_and_origin(render_repository_preview, monkeypatch):
    from types import SimpleNamespace

    app = render_repository_preview
    client = app.test_client()
    calls = []

    def rejected(self, url, **kwargs):
        assert "Authorization" not in self.headers
        calls.append(url)
        return SimpleNamespace(status_code=404, close=lambda: None)

    monkeypatch.setattr("requests.Session.get", rejected)
    options = {
        "base_url": "http://zerovant-test.onrender.com",
        "json": {"repo_url": "https://github.com/example/hidden"},
        "environ_overrides": {"REMOTE_ADDR": "10.0.0.8"},
    }
    path = "/api/guest/scan"
    assert client.post(path, headers={"Origin": "https://other.test"}, **options).status_code == 403
    assert not calls
    assert client.post(path, headers={"Origin": app.config["PUBLIC_ORIGIN"], "CF-Connecting-IP": "1.1.1.1, 8.8.8.8"},
                       **options).status_code == 503
    assert not calls
    response = client.post(path, headers={"Origin": app.config["PUBLIC_ORIGIN"], "CF-Connecting-IP": "1.1.1.1"}, **options)
    assert response.status_code == 502 and response.json["error"]["code"] == "UPSTREAM_NOT_FOUND"
    assert b"example/hidden" not in response.data and len(calls) == 1


@pytest.mark.parametrize(
    ("status", "headers", "body", "code", "classification"),
    [
        (429, {"Retry-After": "90"}, b"", "GITHUB_RATE_LIMIT", "unclassified"),
        (403, {"X-RateLimit-Remaining": "0", "X-RateLimit-Limit": "60", "X-RateLimit-Used": "60"},
         b"", "GITHUB_PRIMARY_RATE_LIMIT", "primary"),
        (403, {"Content-Type": "application/json; charset=utf-8", "X-RateLimit-Remaining": "12"},
         b'{"message":"You have exceeded a secondary rate limit. redact-this-detail"}',
         "GITHUB_SECONDARY_RATE_LIMIT", "secondary"),
        (429, {"Content-Type": "application/json", "X-RateLimit-Limit": "redact-this-detail"},
         b"x" * 8192, "GITHUB_RATE_LIMIT", "unclassified"),
    ],
)
def test_render_repository_preview_applies_upstream_backoff_across_clients(
    render_repository_preview, monkeypatch, caplog, status, headers, body, code, classification,
):
    from types import SimpleNamespace

    app = render_repository_preview
    client = app.test_client()
    origin = app.config["PUBLIC_ORIGIN"]
    host = "http://zerovant-test.onrender.com"
    calls = []

    def rate_limited(self, url, **kwargs):
        calls.append(url)
        return SimpleNamespace(
            status_code=status, headers=headers, iter_content=lambda **kwargs: iter([body]), close=lambda: None,
        )

    monkeypatch.setattr("requests.Session.get", rate_limited)
    path = "/api/guest/scan"
    for ip, expected in (("1.1.1.1", code), ("9.9.9.9", "GITHUB_UPSTREAM_COOLDOWN")):
        response = client.post(path, base_url=host, headers={"Origin": origin, "CF-Connecting-IP": ip},
                               json={"repo_url": "https://github.com/example/public"},
                               environ_overrides={"REMOTE_ADDR": "10.0.0.8"})
        assert response.status_code == 503 and response.json["error"]["code"] == expected
        assert 0 < int(response.headers["Retry-After"]) <= int(headers.get("Retry-After", "60"))
        assert response.headers["Cache-Control"] == "no-store"
        assert b"redact-this-detail" not in response.data
    assert len(calls) == 1
    assert f"source=rest classification={classification} status={status}" in caplog.text
    if classification == "primary":
        assert "limit=60 used=60 remaining=0" in caplog.text
    assert "example/public" not in caplog.text
    assert "redact-this-detail" not in caplog.text
    assert client.post(path, base_url=host, headers={"Origin": origin}, json={"yaml": WORKFLOW}).status_code == 200
