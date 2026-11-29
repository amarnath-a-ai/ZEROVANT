"""Hosted identities and revocable session records in a separate SQLite database."""

import hashlib
import re
import secrets
import sqlite3
import time
import uuid
from contextlib import closing
from pathlib import Path

from werkzeug.security import check_password_hash, generate_password_hash

from app.storage.db import get_db_connection

PASSWORD_METHOD = "scrypt:32768:8:3"
SESSION_TTL = 8 * 60 * 60
MAX_SESSIONS = 5
MAX_HOSTED_ACCOUNTS = 8
USERNAME = re.compile(r"[a-z0-9][a-z0-9_.-]{2,63}", re.ASCII)
SESSION_ID = re.compile(r"[A-Za-z0-9_-]{43}", re.ASCII)

SCHEMA = """
CREATE TABLE IF NOT EXISTS accounts (
    id TEXT PRIMARY KEY,
    username TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    active INTEGER NOT NULL DEFAULT 1 CHECK (active IN (0, 1))
);
CREATE TABLE IF NOT EXISTS account_sessions (
    digest TEXT PRIMARY KEY,
    account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    expires_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_account_sessions_expiry ON account_sessions(expires_at);
CREATE INDEX IF NOT EXISTS idx_account_sessions_owner ON account_sessions(account_id);
"""


def normalize_username(username: str) -> str | None:
    """Use one ASCII identifier spelling for lookup and rate limiting."""
    if len(username) > 64 or not username.isascii():
        return None
    normalized = username.lower()
    return normalized if USERNAME.fullmatch(normalized) else None


def _password_hash(password: str) -> str:
    if len(password) < 14 or len(password.encode("utf-8")) > 256:
        raise ValueError("Use at least 14 characters and at most 256 UTF-8 bytes.")
    return generate_password_hash(password, method=PASSWORD_METHOD)


def _session_digest(value: str) -> str:
    return hashlib.sha256(value.encode("ascii")).hexdigest()


class AccountStore:
    def __init__(self, root: Path):
        self.root = root
        self.db_path = root / "accounts.db"
        with closing(get_db_connection(self.db_path)) as conn:
            conn.executescript(SCHEMA)
        self._dummy_hash = _password_hash(secrets.token_urlsafe(32))

    def add(self, username: str, password: str) -> None:
        normalized = normalize_username(username)
        if normalized is None:
            raise ValueError("Use 3–64 ASCII letters, numbers, periods, underscores or hyphens.")
        password_hash = _password_hash(password)
        try:
            with closing(get_db_connection(self.db_path)) as conn, conn:
                conn.execute("BEGIN IMMEDIATE")
                if conn.execute("SELECT COUNT(*) FROM accounts").fetchone()[0] >= MAX_HOSTED_ACCOUNTS:
                    raise ValueError("This hosted instance has reached its account limit.")
                conn.execute(
                    "INSERT INTO accounts (id, username, password_hash) VALUES (?, ?, ?)",
                    (uuid.uuid4().hex, normalized, password_hash),
                )
        except sqlite3.IntegrityError:
            raise ValueError("That account already exists.") from None

    def reset_password(self, username: str, password: str) -> bool:
        password_hash = _password_hash(password)
        with closing(get_db_connection(self.db_path)) as conn, conn:
            updated = conn.execute(
                "UPDATE accounts SET password_hash = ? WHERE username = ? AND active = 1",
                (password_hash, normalize_username(username)),
            )
            self._revoke_for_user(conn, normalize_username(username))
            return updated.rowcount == 1

    def disable(self, username: str) -> bool:
        normalized = normalize_username(username)
        with closing(get_db_connection(self.db_path)) as conn, conn:
            updated = conn.execute("UPDATE accounts SET active = 0 WHERE username = ?", (normalized,))
            self._revoke_for_user(conn, normalized)
            return updated.rowcount == 1

    @staticmethod
    def _revoke_for_user(conn: sqlite3.Connection, username: str | None) -> None:
        conn.execute(
            "DELETE FROM account_sessions WHERE account_id IN (SELECT id FROM accounts WHERE username = ?)",
            (username,),
        )

    def authenticate(self, username: str, password: str) -> str | None:
        if len(password.encode("utf-8")) > 256:
            return None
        with closing(get_db_connection(self.db_path)) as conn:
            account = conn.execute(
                "SELECT id, password_hash FROM accounts WHERE username = ? AND active = 1",
                (normalize_username(username),),
            ).fetchone()
            password_hash = account["password_hash"] if account else self._dummy_hash
            if not check_password_hash(password_hash, password) or not account:
                return None

            token = secrets.token_urlsafe(32)
            now = int(time.time())
            with conn:
                # Recheck under a write lock so a concurrent password reset or disable wins.
                result = conn.execute(
                    """
                    INSERT INTO account_sessions (digest, account_id, expires_at)
                    SELECT ?, id, ? FROM accounts
                    WHERE id = ? AND password_hash = ? AND active = 1
                    """,
                    (_session_digest(token), now + SESSION_TTL, account["id"], password_hash),
                )
                if not result.rowcount:
                    return None
                conn.execute("DELETE FROM account_sessions WHERE expires_at <= ?", (now,))
                conn.execute(
                    """
                    DELETE FROM account_sessions WHERE account_id = ? AND digest NOT IN (
                        SELECT digest FROM account_sessions WHERE account_id = ?
                        ORDER BY expires_at DESC, rowid DESC LIMIT ?
                    )
                    """,
                    (account["id"], account["id"], MAX_SESSIONS),
                )
            return token

    def account_for_session(self, token: str) -> str | None:
        if not SESSION_ID.fullmatch(token):
            return None
        with closing(get_db_connection(self.db_path)) as conn:
            account = conn.execute(
                """
                SELECT accounts.id FROM account_sessions
                JOIN accounts ON accounts.id = account_sessions.account_id
                WHERE digest = ? AND expires_at > ? AND accounts.active = 1
                """,
                (_session_digest(token), int(time.time())),
            ).fetchone()
            return account["id"] if account else None

    def revoke_session(self, token: str) -> None:
        if SESSION_ID.fullmatch(token):
            with closing(get_db_connection(self.db_path)) as conn, conn:
                conn.execute("DELETE FROM account_sessions WHERE digest = ?", (_session_digest(token),))

    def workspace_path(self, account_id: str) -> Path:
        if not re.fullmatch(r"[0-9a-f]{32}", account_id):
            raise ValueError("Invalid workspace identity.")
        return self.root / "workspaces" / (account_id + ".db")

    def repository_for(self, account_id: str):
        from app.storage.repository import ScanRepository

        return ScanRepository(self.workspace_path(account_id), hosted_workspace=True)
