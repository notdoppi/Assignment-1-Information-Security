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


def _table_exists(conn: sqlite3.Connection, table: str) -> bool:
    """Check if a table exists."""
    row = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (table,)
    ).fetchone()
    return row is not None


def _migrate(conn: sqlite3.Connection) -> None:
    """Apply incremental migrations for existing databases.

    New databases get the full schema from schema.sql (which includes
    all columns).  Existing databases that pre-date the registration
    upgrade are patched here so that existing user rows are preserved.
    """
    # --- Assignment 1: registration PII columns ---
    if not _column_exists(conn, "users", "full_name"):
        conn.execute("ALTER TABLE users ADD COLUMN full_name TEXT NOT NULL DEFAULT ''")
    if not _column_exists(conn, "users", "email"):
        conn.execute("ALTER TABLE users ADD COLUMN email TEXT NOT NULL DEFAULT ''")
    if not _column_exists(conn, "users", "email_hash"):
        conn.execute("ALTER TABLE users ADD COLUMN email_hash TEXT NOT NULL DEFAULT ''")
    conn.execute(
        "CREATE UNIQUE INDEX IF NOT EXISTS idx_users_email_hash "
        "ON users(email_hash) WHERE email_hash != ''"
    )
    if not _column_exists(conn, "users", "date_of_birth"):
        conn.execute("ALTER TABLE users ADD COLUMN date_of_birth TEXT NOT NULL DEFAULT ''")

    # --- Assignment 2: RSA key pair columns ---
    if not _column_exists(conn, "users", "public_key"):
        conn.execute("ALTER TABLE users ADD COLUMN public_key TEXT NOT NULL DEFAULT ''")
    if not _column_exists(conn, "users", "private_key_enc"):
        conn.execute("ALTER TABLE users ADD COLUMN private_key_enc TEXT NOT NULL DEFAULT ''")

    # --- Assignment 2: sharing tables (created by schema.sql for new DBs,
    #     but executescript uses IF NOT EXISTS so this is safe) ---
    if not _table_exists(conn, "share_requests"):
        conn.executescript("""
            CREATE TABLE share_requests (
                id            INTEGER PRIMARY KEY AUTOINCREMENT,
                requester_id  INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                owner_id      INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                message       TEXT    NOT NULL DEFAULT '',
                status        TEXT    NOT NULL DEFAULT 'pending'
                              CHECK (status IN ('pending','approved','rejected')),
                created_at    TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now')),
                responded_at  TEXT
            );
            CREATE INDEX idx_share_req_owner ON share_requests(owner_id);
            CREATE INDEX idx_share_req_requester ON share_requests(requester_id);
        """)
    if not _table_exists(conn, "shared_files"):
        conn.executescript("""
            CREATE TABLE shared_files (
                id                INTEGER PRIMARY KEY AUTOINCREMENT,
                share_request_id  INTEGER NOT NULL REFERENCES share_requests(id) ON DELETE CASCADE,
                owner_id          INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                recipient_id      INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                original_file_id  INTEGER NOT NULL REFERENCES encrypted_files(id) ON DELETE CASCADE,
                original_filename TEXT    NOT NULL,
                mime_type         TEXT    NOT NULL,
                category          TEXT    NOT NULL,
                sharing_key_enc   TEXT    NOT NULL,
                encrypted_content BLOB   NOT NULL,
                plaintext_size    INTEGER NOT NULL,
                format_version    INTEGER NOT NULL DEFAULT 2,
                expires_at        TEXT,
                revoked_at        TEXT,
                created_at        TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now'))
            );
            CREATE INDEX idx_shared_recipient ON shared_files(recipient_id);
            CREATE INDEX idx_shared_owner ON shared_files(owner_id);
        """)


    # --- Key-storage hardening ---
    # Existing rows were encrypted without AAD, so they keep format_version 1.
    if not _column_exists(conn, "shared_files", "format_version"):
        conn.execute("ALTER TABLE shared_files ADD COLUMN format_version INTEGER NOT NULL DEFAULT 1")
    if not _column_exists(conn, "shared_files", "expires_at"):
        conn.execute("ALTER TABLE shared_files ADD COLUMN expires_at TEXT")
    if not _column_exists(conn, "shared_files", "revoked_at"):
        conn.execute("ALTER TABLE shared_files ADD COLUMN revoked_at TEXT")
    # sharing_key_stored kept a server-decryptable copy of every sharing key and
    # was never read. Drop it (SQLite >= 3.35); on older SQLite, wipe the values.
    if _column_exists(conn, "shared_files", "sharing_key_stored"):
        try:
            conn.execute("ALTER TABLE shared_files DROP COLUMN sharing_key_stored")
        except sqlite3.OperationalError:
            conn.execute("UPDATE shared_files SET sharing_key_stored = ''")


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
