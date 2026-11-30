"""Use the existing scan persistence contract within a PostgreSQL workspace."""

from sqlalchemy.engine import Engine
from sqlalchemy.exc import IntegrityError, SQLAlchemyError

from app.storage.errors import DatabaseIntegrityError, StorageError
from app.storage.postgres import WorkspacePrincipal, workspace_transaction
from app.storage.repository import ScanRepository

INTERNAL_COLUMNS = {"workspace_id", "sort_order", "installation_id", "github_repo_id"}


def _legacy_record(row):
    return {key: value for key, value in row.items() if key not in INTERNAL_COLUMNS}


class _Result:
    def __init__(self, result):
        self._result = result
        self.rowcount = result.rowcount

    def fetchone(self):
        row = self._result.mappings().fetchone()
        return _legacy_record(row) if row is not None else None

    def fetchall(self):
        return [_legacy_record(row) for row in self._result.mappings()]


class _ScopedConnection:
    """Keep the shared repository's DB-API calls inside one scoped transaction."""

    def __init__(self, engine: Engine, principal: WorkspacePrincipal):
        self._scope = workspace_transaction(engine, principal)
        self._connection = self._scope.__enter__()
        self.execute("SET LOCAL search_path TO pg_catalog, zerovant")

    def execute(self, statement, values=()):
        # ScanRepository supplies constant SQL. Values stay bound by the psycopg driver.
        try:
            return _Result(self._connection.exec_driver_sql(statement.replace("?", "%s"), tuple(values)))
        except IntegrityError:
            error = DatabaseIntegrityError("A scan record violated a database constraint.")
            self.__exit__(type(error), error, None)
            raise error from None
        except SQLAlchemyError:
            error = StorageError("A PostgreSQL scan query failed.")
            self.__exit__(type(error), error, None)
            raise error from None

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, traceback):
        if self._scope is not None:
            scope, self._scope = self._scope, None
            try:
                return scope.__exit__(exc_type, exc, traceback)
            except SQLAlchemyError:
                raise StorageError("A PostgreSQL scan transaction failed.") from None
        return False

    def close(self):
        self.__exit__(None, None, None)


class PostgresScanRepository(ScanRepository):
    """ScanRepository for an identity already authenticated by the server."""

    _scan_order_column = "sort_order"

    def __init__(self, engine: Engine, principal: WorkspacePrincipal):
        self._engine = engine
        self._principal = principal
        self._conn = None

    def _connect(self):
        return _ScopedConnection(self._engine, self._principal)

    def claim_webhook(self, digest: str) -> str:
        raise StorageError("Legacy webhook receipts use the local SQLite integration.")
