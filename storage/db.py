"""
db.py — SQLite persistence for the storage service.

Parameterized queries only. Tables:
  accounts(login, role, secret_hash, created_at)
  pubkeys(login, key_version, rsa_n, rsa_e, eg_p, eg_g, eg_y, rsa_fpr, eg_fpr, created_at)
  records(record_id, sender_login, recipient_login, sealed_json, created_at)
"""

from __future__ import annotations

import os
import sqlite3
import time
from contextlib import contextmanager

DEFAULT_DB = os.environ.get(
    "SECUREEXAM_DB",
    os.path.join(os.path.dirname(__file__), "data", "secureexam.sqlite3"),
)

SCHEMA = """
CREATE TABLE IF NOT EXISTS accounts (
    login       TEXT PRIMARY KEY,
    role        TEXT NOT NULL,
    secret_hash TEXT NOT NULL,
    created_at  REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS pubkeys (
    login       TEXT NOT NULL,
    key_version INTEGER NOT NULL,
    rsa_n       TEXT NOT NULL,
    rsa_e       TEXT NOT NULL,
    eg_p        TEXT,
    eg_g        TEXT,
    eg_y        TEXT,
    rsa_fpr     TEXT NOT NULL,
    eg_fpr      TEXT,
    created_at  REAL NOT NULL,
    PRIMARY KEY (login, key_version)
);
CREATE TABLE IF NOT EXISTS records (
    record_id       TEXT PRIMARY KEY,
    sender_login    TEXT NOT NULL,
    recipient_login TEXT NOT NULL,
    sealed_json     TEXT NOT NULL,
    created_at      REAL NOT NULL
);
"""


def connect(db_path: str = DEFAULT_DB) -> sqlite3.Connection:
    os.makedirs(os.path.dirname(os.path.abspath(db_path)), exist_ok=True)
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA foreign_keys=ON;")
    return conn


def init_db(db_path: str = DEFAULT_DB) -> None:
    with connect(db_path) as conn:
        conn.executescript(SCHEMA)
        conn.commit()


@contextmanager
def cursor(db_path: str = DEFAULT_DB):
    conn = connect(db_path)
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


# ---- accounts ----
def create_account(db_path, login, role, secret_hash) -> None:
    with cursor(db_path) as c:
        c.execute(
            "INSERT INTO accounts(login, role, secret_hash, created_at) VALUES (?,?,?,?)",
            (login, role, secret_hash, time.time()),
        )


def get_account(db_path, login):
    with cursor(db_path) as c:
        row = c.execute("SELECT * FROM accounts WHERE login=?", (login,)).fetchone()
    return row


# ---- pubkeys ----
def upsert_pubkey(db_path, login, key_version, rsa_n, rsa_e, eg, rsa_fpr, eg_fpr) -> None:
    eg_p = eg_g = eg_y = None
    if eg is not None:
        eg_p, eg_g, eg_y = str(eg["p"]), str(eg["g"]), str(eg["y"])
    with cursor(db_path) as c:
        c.execute(
            """INSERT OR REPLACE INTO pubkeys
               (login, key_version, rsa_n, rsa_e, eg_p, eg_g, eg_y, rsa_fpr, eg_fpr, created_at)
               VALUES (?,?,?,?,?,?,?,?,?,?)""",
            (login, key_version, str(rsa_n), str(rsa_e), eg_p, eg_g, eg_y,
             rsa_fpr, eg_fpr, time.time()),
        )


def get_pubkey(db_path, login):
    with cursor(db_path) as c:
        row = c.execute(
            "SELECT * FROM pubkeys WHERE login=? ORDER BY key_version DESC LIMIT 1",
            (login,),
        ).fetchone()
    return row


def list_directory(db_path):
    with cursor(db_path) as c:
        rows = c.execute(
            """SELECT a.login, a.role, p.rsa_fpr, p.eg_fpr, p.key_version
               FROM accounts a LEFT JOIN pubkeys p ON a.login=p.login
               ORDER BY a.created_at ASC"""
        ).fetchall()
    return rows


# ---- records ----
def insert_record(db_path, record_id, sender_login, recipient_login, sealed_json) -> str:
    """Insert a sealed record. Returns 'created' or 'duplicate' (idempotent)."""
    with cursor(db_path) as c:
        existing = c.execute(
            "SELECT sender_login FROM records WHERE record_id=?", (record_id,)
        ).fetchone()
        if existing is not None:
            return "duplicate"
        c.execute(
            """INSERT INTO records(record_id, sender_login, recipient_login, sealed_json, created_at)
               VALUES (?,?,?,?,?)""",
            (record_id, sender_login, recipient_login, sealed_json, time.time()),
        )
    return "created"


def list_records_for_recipient(db_path, recipient_login):
    with cursor(db_path) as c:
        rows = c.execute(
            "SELECT * FROM records WHERE recipient_login=? ORDER BY created_at ASC",
            (recipient_login,),
        ).fetchall()
    return rows


def get_record(db_path, record_id):
    with cursor(db_path) as c:
        row = c.execute("SELECT * FROM records WHERE record_id=?", (record_id,)).fetchone()
    return row


def list_all_records(db_path):
    with cursor(db_path) as c:
        rows = c.execute("SELECT * FROM records ORDER BY created_at ASC").fetchall()
    return rows
