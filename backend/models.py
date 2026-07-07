"""Database models and schema initialization.

Uses raw SQLite — no ORM. Simple, fast, zero dependencies beyond Python stdlib.
"""

import sqlite3
import os
from flask import g
from config import Config


SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS user (
    id          INTEGER PRIMARY KEY,
    username    TEXT UNIQUE NOT NULL DEFAULT 'admin',
    auth_hash   TEXT NOT NULL,       -- Argon2id of SHA-256(password + salt)
    auth_salt   TEXT NOT NULL,       -- unique salt for auth hash
    enc_salt    TEXT NOT NULL,       -- salt for PBKDF2 key derivation
    wrapped_key TEXT NOT NULL,       -- AES-256 wrapped encryption key (hex)
    totp_secret TEXT,                -- encrypted TOTP seed (Fernet)
    totp_enabled INTEGER DEFAULT 0
);

CREATE TABLE IF NOT EXISTS notes (
    id               INTEGER PRIMARY KEY,
    encrypted_data   BLOB NOT NULL,  -- AES-256-GCM ciphertext
    iv               TEXT NOT NULL,  -- hex
    auth_tag         TEXT NOT NULL,  -- GCM auth tag (hex)
    created_at       TEXT NOT NULL,  -- ISO 8601
    updated_at       TEXT NOT NULL,  -- ISO 8601
    user_id          INTEGER NOT NULL REFERENCES user(id)
);

CREATE TABLE IF NOT EXISTS sessions (
    id         TEXT PRIMARY KEY,     -- random token (64 bytes hex)
    user_id    INTEGER NOT NULL REFERENCES user(id),
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS banned_ips (
    ip         TEXT PRIMARY KEY,
    reason     TEXT,
    banned_at  TEXT NOT NULL,
    expires_at TEXT               -- NULL = permanent
);

CREATE TABLE IF NOT EXISTS backup_codes (
    code_hash TEXT PRIMARY KEY,   -- Argon2id hash
    used      INTEGER DEFAULT 0
);
"""


def init_db(db_path: str):
    """Initialize the database with the schema."""
    os.makedirs(os.path.dirname(db_path), exist_ok=True)
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    conn.executescript(SCHEMA_SQL)
    conn.commit()
    conn.close()
    return db_path


def get_connection(db_path: str) -> sqlite3.Connection:
    """Get a connection to the database."""
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    return conn


def get_db():
    """Get a database connection, cached in Flask's g context.

    Use this in Flask request handlers — it reuses the same connection
    across all modules within a single request.
    """
    if 'shared_db' not in g:
        g.shared_db = get_connection(Config.DATABASE)
    return g.shared_db


def close_db(exception=None):
    """Close the database connection. Use as teardown_appcontext handler."""
    db = g.pop('shared_db', None)
    if db is not None:
        db.close()
