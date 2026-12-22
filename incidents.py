import os
import sqlite3
from datetime import datetime

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, os.getenv("INCIDENTS_DB", "incidents.db"))


def _connect():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = _connect()
    try:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS incidents (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts TEXT NOT NULL,
                ip TEXT,
                reason TEXT,
                severity TEXT,
                source TEXT,
                action TEXT,
                dry_run INTEGER DEFAULT 0,
                discord_message_id TEXT
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS processed_messages (
                message_id TEXT PRIMARY KEY,
                ts TEXT NOT NULL
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS reputation (
                ip TEXT PRIMARY KEY,
                score INTEGER,
                country TEXT,
                isp TEXT,
                total_reports INTEGER,
                checked_at REAL
            )
        """)
        conn.commit()
    finally:
        conn.close()


def record_incident(ip, reason, severity="medium", source="auto", action="blocked", dry_run=False):
    init_db()
    conn = _connect()
    try:
        cur = conn.execute(
            "INSERT INTO incidents (ts, ip, reason, severity, source, action, dry_run) VALUES (?,?,?,?,?,?,?)",
            (datetime.now().isoformat(timespec="seconds"), ip, reason, severity, source, action, int(bool(dry_run)))
        )
        conn.commit()
        return cur.lastrowid
    finally:
        conn.close()


def set_discord_message_id(ip, message_id):
    init_db()
    conn = _connect()
    try:
        conn.execute("""
            UPDATE incidents SET discord_message_id = ?
            WHERE id = (
                SELECT id FROM incidents
                WHERE ip = ? AND discord_message_id IS NULL
                ORDER BY id DESC LIMIT 1
            )
        """, (str(message_id), ip))
        conn.commit()
    finally:
        conn.close()


def set_discord_message_id_by_id(incident_id, message_id):
    init_db()
    conn = _connect()
    try:
        conn.execute(
            "UPDATE incidents SET discord_message_id = ? WHERE id = ?",
            (str(message_id), int(incident_id))
        )
        conn.commit()
    finally:
        conn.close()


def find_by_discord_message(message_id):
    init_db()
    conn = _connect()
    try:
        row = conn.execute(
            "SELECT * FROM incidents WHERE discord_message_id = ? ORDER BY id DESC LIMIT 1",
            (str(message_id),)
        ).fetchone()
        return dict(row) if row else None
    finally:
        conn.close()


def recent_incidents(limit=5):
    init_db()
    conn = _connect()
    try:
        rows = conn.execute(
            "SELECT * FROM incidents ORDER BY id DESC LIMIT ?", (int(limit),)
        ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def stats():
    init_db()
    conn = _connect()
    try:
        rows = conn.execute(
            "SELECT action, COUNT(*) AS n FROM incidents GROUP BY action"
        ).fetchall()
        return {r["action"]: r["n"] for r in rows}
    finally:
        conn.close()


def is_message_processed(message_id):
    init_db()
    conn = _connect()
    try:
        row = conn.execute(
            "SELECT 1 FROM processed_messages WHERE message_id = ?", (str(message_id),)
        ).fetchone()
        return row is not None
    finally:
        conn.close()


def mark_message_processed(message_id):
    init_db()
    conn = _connect()
    try:
        conn.execute(
            "INSERT OR IGNORE INTO processed_messages (message_id, ts) VALUES (?, ?)",
            (str(message_id), datetime.now().isoformat(timespec="seconds"))
        )
        conn.commit()
    finally:
        conn.close()


def count_processed():
    init_db()
    conn = _connect()
    try:
        row = conn.execute("SELECT COUNT(*) AS n FROM processed_messages").fetchone()
        return row["n"] if row else 0
    finally:
        conn.close()


def get_cached_reputation(ip, ttl_seconds=86400):
    import time
    init_db()
    conn = _connect()
    try:
        row = conn.execute(
            "SELECT score, country, isp, total_reports, checked_at FROM reputation WHERE ip = ?",
            (ip,)
        ).fetchone()
        if not row:
            return None
        if time.time() - float(row["checked_at"]) > ttl_seconds:
            return None
        return dict(row)
    finally:
        conn.close()


def save_reputation(ip, score, country="", isp="", total_reports=0):
    import time
    init_db()
    conn = _connect()
    try:
        conn.execute("""
            INSERT INTO reputation (ip, score, country, isp, total_reports, checked_at)
            VALUES (?, ?, ?, ?, ?, ?)
            ON CONFLICT(ip) DO UPDATE SET
              score=excluded.score,
              country=excluded.country,
              isp=excluded.isp,
              total_reports=excluded.total_reports,
              checked_at=excluded.checked_at
        """, (ip, int(score), country, isp, int(total_reports), time.time()))
        conn.commit()
    finally:
        conn.close()
