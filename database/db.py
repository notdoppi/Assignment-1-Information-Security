"""Tiny sqlite3 layer (stdlib). Every query on files is scoped by user_id."""
from __future__ import annotations
import sqlite3
from pathlib import Path

SCHEMA = Path(__file__).with_name("schema.sql")


def connect(path: str) -> sqlite3.Connection:
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def _column_exists(conn: sqlite3.Connection, table: str, column: str) -> bool:
    """Check if a column exists in the given table."""
    info = conn.execute(f"PRAGMA table_info({table})").fetchall()
    return any(row["name"] == column for row in info)


def _migrate(conn: sqlite3.Connection) -> None:
    """Apply incremental migrations for existing databases.

    New databases get the full schema from schema.sql (which includes
    all columns).  Existing databases that pre-date the registration
    upgrade are patched here so that existing user rows are preserved.
    """
    if not _column_exists(conn, "users", "full_name"):
        conn.execute("ALTER TABLE users ADD COLUMN full_name TEXT NOT NULL DEFAULT ''")
    if not _column_exists(conn, "users", "email"):
        conn.execute("ALTER TABLE users ADD COLUMN email TEXT NOT NULL DEFAULT ''")
    if not _column_exists(conn, "users", "email_hash"):
        conn.execute("ALTER TABLE users ADD COLUMN email_hash TEXT NOT NULL DEFAULT ''")
    # Partial unique index: enforces uniqueness only for non-empty email_hash
    # values.  Legacy users (email_hash='') are excluded so multiple
    # pre-migration rows coexist.  Always run with IF NOT EXISTS so it is
    # safe on both fresh and migrated databases.
    conn.execute(
        "CREATE UNIQUE INDEX IF NOT EXISTS idx_users_email_hash "
        "ON users(email_hash) WHERE email_hash != ''"
    )
    if not _column_exists(conn, "users", "date_of_birth"):
        conn.execute("ALTER TABLE users ADD COLUMN date_of_birth TEXT NOT NULL DEFAULT ''")


def init_db(path: str) -> None:
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    conn = connect(path)
    with conn:
        conn.executescript(SCHEMA.read_text(encoding="utf-8"))
        _migrate(conn)
    conn.close()


if __name__ == "__main__":  # python -m database.db [path]
    import os, sys
    target = sys.argv[1] if len(sys.argv) > 1 else os.environ.get("DATABASE_PATH", "instance/vault.db")
    init_db(target)
    print(f"Database initialised at {target}")
