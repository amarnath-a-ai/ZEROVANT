"""Exercise the managed role setup without changing a remote database."""

from unittest.mock import MagicMock

import pytest

from deploy import bootstrap_managed_postgres as setup


def test_bootstrap_creates_only_dedicated_roles_with_verifiers(monkeypatch):
    connection = MagicMock()
    connection.execute.return_value.fetchall.return_value = []
    connection.execute.return_value.fetchone.return_value = (False,)
    connection.pgconn.encrypt_password.return_value = b"fake-verifier"
    cursor_context = MagicMock()
    monkeypatch.setattr(setup, "ClientCursor", cursor_context)

    setup.bootstrap_roles(connection, "migration-text", "runtime-text")

    assert connection.pgconn.encrypt_password.call_count == 2
    cursor = cursor_context.return_value.__enter__.return_value
    assert cursor.execute.call_count == 2
    submitted = str(cursor.execute.call_args_list) + str(connection.execute.call_args_list)
    assert "migration-text" not in submitted and "runtime-text" not in submitted
    assert "fake-verifier" in submitted
    connection.execute.assert_any_call("GRANT CREATE ON DATABASE postgres TO zv_migration")
    connection.execute.assert_any_call("GRANT zerovant_runtime TO zv_runtime")


@pytest.mark.parametrize("roles, grants", [
    ([(setup.MIGRATION, True, True)], []),
    ([(setup.GROUP, False, False), (setup.MIGRATION, True, False), (setup.RUNTIME, True, False)],
     [(setup.RUNTIME, setup.GROUP), (setup.MIGRATION, "postgres")]),
])
def test_bootstrap_refuses_unexpected_existing_roles(roles, grants):
    connection = MagicMock()
    connection.execute.return_value.fetchall.side_effect = [roles, grants]

    with pytest.raises(ValueError, match="Unexpected role configuration"):
        setup.bootstrap_roles(connection, "migration-text", "runtime-text")
    connection.pgconn.encrypt_password.assert_not_called()


def test_bootstrap_does_not_take_over_an_existing_schema():
    connection = MagicMock()
    connection.execute.return_value.fetchall.return_value = []
    connection.execute.return_value.fetchone.return_value = (True,)

    with pytest.raises(ValueError, match="application schema already exists"):
        setup.bootstrap_roles(connection, "migration-text", "runtime-text")
    connection.pgconn.encrypt_password.assert_not_called()
