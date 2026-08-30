"""SQLite database helper implementation for Week 3.

This module provides a safe SQLite-backed database layer for the
application. It enforces foreign keys on each connection, uses
parameterized queries only, and centralizes all database functionality
required by Week 3.

Design notes:
- Timestamps are stored as ISO 8601 UTC strings (e.g. 2026-08-14T12:00:00+00:00)
- Functions raise `DatabaseError` or `IntegrityError` for callers to handle.
"""
from pathlib import Path
import sqlite3
import datetime
from contextlib import closing
from typing import Optional, Any, Dict


# Default database directory and path (can be overridden in tests)
DB_DIR = Path(__file__).resolve().parents[1] / "database"
DB_PATH = DB_DIR / "app.db"


class DatabaseError(Exception):
    pass


class IntegrityError(DatabaseError):
    pass


def _utc_now_iso() -> str:
    # Use timezone-aware UTC now to avoid deprecation of utcnow()
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def ensure_db_dir(db_path: Optional[Path] = None) -> None:
    path = Path(db_path) if db_path is not None else DB_PATH
    path.parent.mkdir(parents=True, exist_ok=True)


def get_connection(db_path: Optional[Path] = None) -> sqlite3.Connection:
    """Return a SQLite connection with foreign keys enabled.

    Caller is responsible for closing the connection. Use the connection
    as a context manager for atomic transactions and rely on explicit
    close() in finally blocks or `with closing(conn)`. The returned
    connection uses `sqlite3.Row` for row access.
    """
    path = Path(db_path) if db_path is not None else DB_PATH
    ensure_db_dir(path)
    conn = sqlite3.connect(str(path), detect_types=sqlite3.PARSE_DECLTYPES)
    conn.row_factory = sqlite3.Row
    # Enforce foreign keys for this connection
    conn.execute("PRAGMA foreign_keys = ON;")
    return conn


def initialize_database(db_path: Optional[Path] = None) -> None:
    """Create required tables if they do not exist.

    This function is safe to run multiple times.
    """
    path = Path(db_path) if db_path is not None else DB_PATH
    ensure_db_dir(path)
    conn = get_connection(path)
    try:
        with conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS devices (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    device_id TEXT UNIQUE NOT NULL,
                    username TEXT UNIQUE NOT NULL,
                    password_hash TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'active',
                    created_at TEXT NOT NULL
                )
                """
            )

            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS sessions (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    device_id TEXT NOT NULL,
                    token TEXT UNIQUE NOT NULL,
                    created_at TEXT NOT NULL,
                    expires_at TEXT NOT NULL,
                    active INTEGER NOT NULL DEFAULT 1,
                    FOREIGN KEY(device_id) REFERENCES devices(device_id) ON DELETE CASCADE
                )
                """
            )

            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS sensor_data (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    device_id TEXT NOT NULL,
                    temperature REAL NOT NULL,
                    humidity REAL NOT NULL,
                    timestamp TEXT NOT NULL,
                    FOREIGN KEY(device_id) REFERENCES devices(device_id) ON DELETE CASCADE
                )
                """
            )

            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS security_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    device_id TEXT,
                    event_type TEXT NOT NULL,
                    description TEXT NOT NULL,
                    timestamp TEXT NOT NULL
                )
                """
            )
    except sqlite3.Error as e:
        raise DatabaseError(f"Failed to initialize database: {e}")
    finally:
        conn.close()


def _row_to_dict(row: sqlite3.Row) -> Dict[str, Any]:
    return dict(row) if row is not None else None


def create_device(device_id: str, username: str, password_hash: str, status: str = "active") -> Dict[str, Any]:
    """Insert a new device and return the created row as a dict.

    Raises IntegrityError on duplicate device_id or username.
    """
    created_at = _utc_now_iso()
    conn = get_connection()
    try:
        try:
            with conn:
                cur = conn.execute(
                    """INSERT INTO devices (device_id, username, password_hash, status, created_at)
                    VALUES (?, ?, ?, ?, ?)""",
                    (device_id, username, password_hash, status, created_at),
                )
                rowid = cur.lastrowid
                row = conn.execute("SELECT * FROM devices WHERE id = ?", (rowid,)).fetchone()
                return _row_to_dict(row)
        except sqlite3.IntegrityError as e:
            raise IntegrityError(str(e))
    except sqlite3.Error as e:
        raise DatabaseError(str(e))
    finally:
        conn.close()


def get_device(device_id: Optional[str] = None, username: Optional[str] = None) -> Optional[Dict[str, Any]]:
    """Retrieve a device by `device_id` or `username`.

    Exactly one of `device_id` or `username` must be provided.
    Returns a dict or None if not found.
    """
    if (device_id is None) == (username is None):
        raise ValueError("Provide exactly one of device_id or username")
    conn = get_connection()
    try:
        if device_id is not None:
            row = conn.execute("SELECT * FROM devices WHERE device_id = ?", (device_id,)).fetchone()
        else:
            row = conn.execute("SELECT * FROM devices WHERE username = ?", (username,)).fetchone()
        return _row_to_dict(row)
    except sqlite3.Error as e:
        raise DatabaseError(str(e))
    finally:
        conn.close()


def create_session(device_id: str, token: str, expires_at: str) -> Dict[str, Any]:
    """Create a session for a device. `expires_at` should be ISO8601 UTC string.

    Raises IntegrityError if token is duplicate or foreign-key fails.
    """
    created_at = _utc_now_iso()
    conn = get_connection()
    try:
        try:
            with conn:
                cur = conn.execute(
                    """INSERT INTO sessions (device_id, token, created_at, expires_at, active)
                    VALUES (?, ?, ?, ?, 1)""",
                    (device_id, token, created_at, expires_at),
                )
                rowid = cur.lastrowid
                row = conn.execute("SELECT * FROM sessions WHERE id = ?", (rowid,)).fetchone()
                return _row_to_dict(row)
        except sqlite3.IntegrityError as e:
            raise IntegrityError(str(e))
    except sqlite3.Error as e:
        raise DatabaseError(str(e))
    finally:
        conn.close()


def get_session(token: str) -> Optional[Dict[str, Any]]:
    conn = get_connection()
    try:
        row = conn.execute("SELECT * FROM sessions WHERE token = ?", (token,)).fetchone()
        return _row_to_dict(row)
    except sqlite3.Error as e:
        raise DatabaseError(str(e))
    finally:
        conn.close()


def invalidate_session(token: str) -> bool:
    """Mark session `active` to 0. Returns True if a row was updated."""
    conn = get_connection()
    try:
        try:
            with conn:
                cur = conn.execute("UPDATE sessions SET active = 0 WHERE token = ? AND active = 1", (token,))
                return cur.rowcount > 0
        except sqlite3.Error as e:
            raise DatabaseError(str(e))
    finally:
        conn.close()


def save_sensor_data(device_id: str, temperature: float, humidity: float, timestamp: Optional[str] = None) -> Dict[str, Any]:
    ts = timestamp if timestamp is not None else _utc_now_iso()
    conn = get_connection()
    try:
        try:
            with conn:
                cur = conn.execute(
                    """INSERT INTO sensor_data (device_id, temperature, humidity, timestamp)
                    VALUES (?, ?, ?, ?)""",
                    (device_id, float(temperature), float(humidity), ts),
                )
                rowid = cur.lastrowid
                row = conn.execute("SELECT * FROM sensor_data WHERE id = ?", (rowid,)).fetchone()
                return _row_to_dict(row)
        except sqlite3.IntegrityError as e:
            raise IntegrityError(str(e))
    except sqlite3.Error as e:
        raise DatabaseError(str(e))
    finally:
        conn.close()


def save_security_event(device_id: Optional[str], event_type: str, description: str, timestamp: Optional[str] = None) -> Dict[str, Any]:
    ts = timestamp if timestamp is not None else _utc_now_iso()
    conn = get_connection()
    try:
        with conn:
            cur = conn.execute(
                """INSERT INTO security_events (device_id, event_type, description, timestamp)
                VALUES (?, ?, ?, ?)""",
                (device_id, event_type, description, ts),
            )
            rowid = cur.lastrowid
            row = conn.execute("SELECT * FROM security_events WHERE id = ?", (rowid,)).fetchone()
            return _row_to_dict(row)
    except sqlite3.Error as e:
        raise DatabaseError(str(e))
    finally:
        conn.close()
