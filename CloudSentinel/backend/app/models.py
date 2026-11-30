import os
import sqlite3
from pathlib import Path
from datetime import datetime, timezone

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_DB = ROOT / "cloudsentinel.db"

def get_connection():
    db_path = os.environ.get("CLOUDSENTINEL_DB", str(DEFAULT_DB))
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn

def init_db():
    with get_connection() as conn:
        conn.executescript("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            email TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT 'user',
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS records (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            original_name TEXT NOT NULL,
            stored_name TEXT NOT NULL UNIQUE,
            owner_id INTEGER NOT NULL,
            visibility TEXT NOT NULL DEFAULT 'private',
            created_at TEXT NOT NULL,
            FOREIGN KEY(owner_id) REFERENCES users(id)
        );
        CREATE TABLE IF NOT EXISTS activity_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER,
            event_type TEXT NOT NULL,
            status TEXT NOT NULL,
            details TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL,
            FOREIGN KEY(user_id) REFERENCES users(id)
        );
        CREATE TABLE IF NOT EXISTS alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER,
            alert_type TEXT NOT NULL,
            message TEXT NOT NULL,
            severity TEXT NOT NULL,
            risk_points INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL
        );
        """)
        conn.commit()

def now_iso():
    return datetime.now(timezone.utc).astimezone().isoformat()

def log_event(user_id, event_type, status="SUCCESS", details=""):
    with get_connection() as conn:
        cur = conn.execute(
            """INSERT INTO activity_logs
            (user_id, event_type, status, details, created_at)
            VALUES (?, ?, ?, ?, ?)""",
            (user_id, event_type, status, details, now_iso())
        )
        conn.commit()
        return cur.lastrowid

def add_alert(user_id, alert_type, message, severity, risk_points):
    with get_connection() as conn:
        cur = conn.execute(
            """INSERT INTO alerts
            (user_id, alert_type, message, severity, risk_points, created_at)
            VALUES (?, ?, ?, ?, ?, ?)""",
            (user_id, alert_type, message, severity, risk_points, now_iso())
        )
        conn.commit()
        return cur.lastrowid
