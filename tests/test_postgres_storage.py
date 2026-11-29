"""Integration tests against a disposable local PostgreSQL database."""

# ruff: noqa: E402

import os
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from uuid import uuid4

import pytest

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

from app.storage.postgres import (
    WorkspaceAccessError,
    WorkspacePrincipal,
    create_postgres_engine,
    workspace_transaction,
)
from app.storage.postgres_import import import_scan_database, main
from app.storage.postgres_repository import PostgresScanRepository

WORKFLOW = """name: Import fixture
on: push
permissions: read-all
jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - run: echo test
"""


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
