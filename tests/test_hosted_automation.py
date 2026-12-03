"""Signed delivery, replay, rate and ownership boundary regressions."""

import hashlib
import hmac
import json
import time
from collections import Counter
from contextlib import closing

import pytest

from app import create_app
from app.api import automation
from app.storage.db import get_db_connection
from app.storage.monitors import TICK_COOLDOWN, WAKE_INTERVAL, MonitorStore

ORIGIN = "https://automation.test"
WEBHOOK = "/api/monitoring/github/push"
WORKER = "/api/monitoring/worker"
PUSH_SECRET = "synthetic push secret " * 2
TICK_SECRET = "synthetic scheduler secret " * 2


@pytest.fixture
def hosted(tmp_path, monkeypatch):
    monkeypatch.setenv("ZEROVANT_HOSTED_WEBHOOK_SECRET", PUSH_SECRET)
    monkeypatch.setenv("ZEROVANT_HOSTED_WEBHOOK_REPOS", " Example/Public ")
    monkeypatch.setenv("ZEROVANT_MONITOR_TICK_SECRET", TICK_SECRET)
    return create_app("testing", {
        "ZEROVANT_MODE": "hosted", "PUBLIC_ORIGIN": ORIGIN, "HOSTED_DATA_DIR": str(tmp_path),
    })


def webhook_payload(**overrides):
    return {
        "repository": {"name": "Public", "owner": {"login": "Example"}, "private": False, "default_branch": "main"},
        "ref": "refs/heads/main", "after": "a" * 40,
        **overrides,
    }


def sign(raw, secret):
    return "sha256=" + hmac.new(secret.encode(), raw, hashlib.sha256).hexdigest()


def push(client, payload, *, event="push", key=PUSH_SECRET, raw=None):
    body = json.dumps(payload).encode() if raw is None else raw
    return client.post(WEBHOOK, base_url=ORIGIN, data=body, content_type="application/json", headers={
        "X-GitHub-Event": event, "X-Hub-Signature-256": sign(body, key),
    })


def tick(client, when, *, key=TICK_SECRET):
    raw = json.dumps({"issued_at": when}).encode()
    return client.post(WORKER, base_url=ORIGIN, data=raw, content_type="application/json", headers={
        "X-Zerovant-Signature-256": sign(raw, key),
    })


def test_push_signature_is_raw_and_hosted_only(hosted, monkeypatch):
    client = hosted.test_client()
    assert create_app("testing").test_client().post(WEBHOOK).status_code == 404
    assert client.post(WEBHOOK, base_url=ORIGIN).status_code == 401
    assert push(client, {}, event="ping", key=TICK_SECRET).status_code == 401
    assert push(client, {}, event="ping").json == {"status": "pong"}
    assert client.post(
        WEBHOOK, base_url=ORIGIN, data=b"{} ", content_type="application/json",
        headers={"X-Hub-Signature-256": sign(b"{}", PUSH_SECRET), "X-GitHub-Event": "ping"},
    ).status_code == 401
    assert push(client, {}, raw=b" " * (1024 * 1024 + 1)).status_code == 413
    monkeypatch.delenv("ZEROVANT_HOSTED_WEBHOOK_SECRET")
    assert push(client, {}, event="ping").status_code == 503


def test_push_permissions_validate_repository_branch_and_commit(hosted, monkeypatch):
    client = hosted.test_client()
    assert push(client, webhook_payload(after="main")).status_code == 400
    assert push(client, webhook_payload(ref="refs/heads/nondefault")).json == {"status": "ignored"}
    assert push(client, webhook_payload(deleted=True)).json == {"status": "ignored"}
    assert push(client, webhook_payload(), event="pull_request").json == {"status": "ignored"}

    payload = webhook_payload()
    payload["repository"]["private"] = True
    denied = push(client, payload)
    assert denied.status_code == 403 and denied.json["error"]["code"] == "PUBLIC_REPOSITORY_REQUIRED"

    monkeypatch.delenv("ZEROVANT_HOSTED_WEBHOOK_REPOS")
    assert push(client, webhook_payload()).status_code == 403
    monkeypatch.setenv("ZEROVANT_HOSTED_WEBHOOK_REPOS", "example/different")
    assert push(client, webhook_payload()).status_code == 403


def test_push_advances_only_matching_active_monitors_and_survives_restart(hosted):
    account_store = hosted.extensions["hosted_accounts"]
    account_store.add("alice", "a test-only account passphrase")
    account_store.add("bob", "a test-only account passphrase")
    store = hosted.extensions["hosted_monitors"]
    now = int(time.time())
    future = now + 10000
    with closing(get_db_connection(account_store.db_path)) as conn:
        alice, bob = [row[0] for row in conn.execute("SELECT id FROM accounts ORDER BY username")]
    store.add(alice, "example/public", 6)
    store.add(alice, "example/another", 6)
    store.add(bob, "example/public", 6)
    assert account_store.disable("bob")
    with closing(get_db_connection(account_store.db_path)) as conn, conn:
        conn.execute("UPDATE monitors SET next_check = ?, last_checked = ?", (future, now))
    endpoint = hosted.test_client()
    assert push(endpoint, webhook_payload()).status_code == 202
    monitored = {row["repository"]: row["next_check"] for row in store.list(alice)}
    assert monitored == {"example/public": now + WAKE_INTERVAL, "example/another": future}
    assert store.list(bob)[0]["next_check"] == future

    resumed = create_app("testing", {
        "ZEROVANT_MODE": "hosted", "PUBLIC_ORIGIN": ORIGIN, "HOSTED_DATA_DIR": str(account_store.root),
    })
    result = push(resumed.test_client(), webhook_payload())
    assert result.status_code == 202 and result.json == {"status": "duplicate"}
    assert len(list(account_store.root.rglob("*.db"))) == 1


def test_scheduler_tick_rejects_stale_and_replayed_requests(hosted, monkeypatch):
    called = []
    monkeypatch.setattr(
        automation, "run_due_monitors", lambda accounts, store, limit, **kwargs: called.append(limit) or Counter(),
    )
    client = hosted.test_client()
    now = int(time.time())
    assert tick(client, now - 301).status_code == 400
    assert tick(client, now + 60).status_code == 400
    assert tick(client, now, key=PUSH_SECRET).status_code == 401
    assert tick(client, now).status_code == 200
    assert tick(client, now).json == {"status": "duplicate"}
    limited = tick(client, now + 1)
    assert limited.status_code == 429 and limited.headers["Retry-After"] == str(TICK_COOLDOWN)

    restarted = MonitorStore(hosted.extensions["hosted_accounts"].db_path)
    assert restarted.accept_tick(now, now + TICK_COOLDOWN) == "duplicate"
    assert restarted.accept_tick(now + TICK_COOLDOWN, now + TICK_COOLDOWN) == "accepted"
    assert called == [1]
