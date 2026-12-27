from contextlib import contextmanager
import os
import sqlite3
from pathlib import Path


DB_PATH = Path(
    os.environ.get(
        "IP_REGISTRY_DB",
        str(Path.home() / ".ip_registry" / "registry.sqlite3"),
    )
).expanduser()
LEGACY_DB_PATH = Path.home() / ".blockchain_ip_history.db"


def connect(db_path=DB_PATH):
    path = Path(db_path).expanduser()
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path, timeout=30, isolation_level=None)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


@contextmanager
def db_connection(db_path=DB_PATH):
    conn = connect(db_path)
    try:
        yield conn
    finally:
        conn.close()


@contextmanager
def _legacy_connection():
    conn = sqlite3.connect(LEGACY_DB_PATH)
    try:
        with conn:
            yield conn
    finally:
        conn.close()


def initialize_database(db_path=DB_PATH):
    with db_connection(db_path) as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS blocks (
                block_index INTEGER PRIMARY KEY,
                timestamp_utc TEXT NOT NULL,
                previous_hash TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                nonce INTEGER NOT NULL,
                difficulty INTEGER NOT NULL CHECK (difficulty >= 0),
                block_hash TEXT NOT NULL UNIQUE
            );

            CREATE TABLE IF NOT EXISTS ip_assets (
                sha256 TEXT PRIMARY KEY CHECK (length(sha256) = 64),
                title TEXT NOT NULL,
                created_at TEXT NOT NULL,
                current_owner_public_key TEXT NOT NULL,
                storage_uri TEXT,
                registration_block_index INTEGER NOT NULL
                    REFERENCES blocks(block_index)
            );

            CREATE TABLE IF NOT EXISTS ownership_events (
                event_id INTEGER PRIMARY KEY AUTOINCREMENT,
                asset_sha256 TEXT NOT NULL REFERENCES ip_assets(sha256),
                event_type TEXT NOT NULL
                    CHECK (event_type IN ('REGISTER', 'TRANSFER')),
                previous_owner_public_key TEXT,
                new_owner_public_key TEXT NOT NULL,
                signed_payload TEXT NOT NULL,
                signature_hex TEXT NOT NULL,
                nonce TEXT NOT NULL UNIQUE,
                timestamp_utc TEXT NOT NULL,
                block_index INTEGER NOT NULL REFERENCES blocks(block_index)
            );

            CREATE INDEX IF NOT EXISTS ownership_events_asset_order
                ON ownership_events(asset_sha256, event_id);

            CREATE TABLE IF NOT EXISTS similarity_fingerprints (
                asset_sha256 TEXT PRIMARY KEY REFERENCES ip_assets(sha256),
                text_simhash TEXT,
                image_phash TEXT
            );

            CREATE TABLE IF NOT EXISTS signing_challenges (
                nonce TEXT PRIMARY KEY,
                operation TEXT NOT NULL CHECK (operation IN ('REGISTER', 'TRANSFER')),
                asset_sha256 TEXT NOT NULL,
                issued_at TEXT NOT NULL,
                consumed_at TEXT
            );
            """
        )


def init_legacy_history():
    with _legacy_connection() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS registrations (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                filename TEXT,
                hash TEXT UNIQUE,
                tx TEXT,
                algorithm TEXT,
                timestamp TEXT,
                status TEXT
            )
            """
        )


def save_registration(filename, hash_val, tx, algorithm, status="Registered"):
    init_legacy_history()
    with _legacy_connection() as conn:
        conn.execute(
            """
            INSERT OR REPLACE INTO registrations
                (filename, hash, tx, algorithm, timestamp, status)
            VALUES (?, ?, ?, ?, datetime('now'), ?)
            """,
            (filename, hash_val, tx, algorithm, status),
        )


def load_registrations(search=""):
    init_legacy_history()
    with _legacy_connection() as conn:
        if search:
            return conn.execute(
                """
                SELECT filename, hash, tx, algorithm, timestamp, status
                FROM registrations
                WHERE filename LIKE ? OR hash LIKE ?
                ORDER BY id DESC
                """,
                (f"%{search}%", f"%{search}%"),
            ).fetchall()
        return conn.execute(
            """
            SELECT filename, hash, tx, algorithm, timestamp, status
            FROM registrations
            ORDER BY id DESC
            """
        ).fetchall()


def delete_registration(hash_val):
    init_legacy_history()
    with _legacy_connection() as conn:
        conn.execute("DELETE FROM registrations WHERE hash = ?", (hash_val,))


def clear_registrations():
    init_legacy_history()
    with _legacy_connection() as conn:
        conn.execute("DELETE FROM registrations")
