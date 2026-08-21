"""
SQLite persistence for honeypot events.

Stores login attempts, shell commands, and geolocation metadata.
"""

import sqlite3
import threading
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Any

import config


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


class Database:
    """Thread-safe SQLite wrapper for honeypot telemetry."""

    def __init__(self, db_path: str | None = None):
        self.db_path = db_path or config.DATABASE_PATH
        self._lock = threading.Lock()
        self._init_schema()

    @contextmanager
    def _connect(self):
        conn = sqlite3.connect(self.db_path, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        try:
            yield conn
            conn.commit()
        finally:
            conn.close()

    def _init_schema(self) -> None:
        with self._lock, self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS login_attempts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    session_id TEXT NOT NULL,
                    ip_address TEXT NOT NULL,
                    username TEXT NOT NULL,
                    password TEXT NOT NULL,
                    country TEXT,
                    city TEXT,
                    timestamp TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS commands (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    session_id TEXT NOT NULL,
                    ip_address TEXT NOT NULL,
                    command TEXT NOT NULL,
                    timestamp TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS alerts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ip_address TEXT NOT NULL,
                    attempt_count INTEGER NOT NULL,
                    message TEXT NOT NULL,
                    timestamp TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_login_ip_time
                    ON login_attempts(ip_address, timestamp);
                CREATE INDEX IF NOT EXISTS idx_login_timestamp
                    ON login_attempts(timestamp);
                CREATE INDEX IF NOT EXISTS idx_commands_session
                    ON commands(session_id);
                """
            )

    def create_session_id(self) -> str:
        return str(uuid.uuid4())

    def log_login(
        self,
        session_id: str,
        ip_address: str,
        username: str,
        password: str,
        country: str | None = None,
        city: str | None = None,
    ) -> int:
        ts = _utc_now_iso()
        with self._lock, self._connect() as conn:
            cursor = conn.execute(
                """
                INSERT INTO login_attempts
                    (session_id, ip_address, username, password, country, city, timestamp)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (session_id, ip_address, username, password, country, city, ts),
            )
            return cursor.lastrowid

    def log_command(
        self,
        session_id: str,
        ip_address: str,
        command: str,
    ) -> int:
        ts = _utc_now_iso()
        with self._lock, self._connect() as conn:
            cursor = conn.execute(
                """
                INSERT INTO commands (session_id, ip_address, command, timestamp)
                VALUES (?, ?, ?, ?)
                """,
                (session_id, ip_address, command, ts),
            )
            return cursor.lastrowid

    def log_alert(self, ip_address: str, attempt_count: int, message: str) -> int:
        ts = _utc_now_iso()
        with self._lock, self._connect() as conn:
            cursor = conn.execute(
                """
                INSERT INTO alerts (ip_address, attempt_count, message, timestamp)
                VALUES (?, ?, ?, ?)
                """,
                (ip_address, attempt_count, message, ts),
            )
            return cursor.lastrowid

    def count_recent_attempts_by_ip(
        self,
        ip_address: str,
        window_minutes: int,
    ) -> int:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                """
                SELECT COUNT(*) AS cnt
                FROM login_attempts
                WHERE ip_address = ?
                  AND datetime(timestamp) >= datetime('now', ?)
                """,
                (ip_address, f"-{window_minutes} minutes"),
            ).fetchone()
            return int(row["cnt"]) if row else 0

    def get_stats(self) -> dict[str, Any]:
        with self._lock, self._connect() as conn:
            total = conn.execute(
                "SELECT COUNT(*) AS cnt FROM login_attempts"
            ).fetchone()["cnt"]
            today = conn.execute(
                """
                SELECT COUNT(*) AS cnt FROM login_attempts
                WHERE date(timestamp) = date('now')
                """
            ).fetchone()["cnt"]
            total_commands = conn.execute(
                "SELECT COUNT(*) AS cnt FROM commands"
            ).fetchone()["cnt"]
            unique_ips = conn.execute(
                "SELECT COUNT(DISTINCT ip_address) AS cnt FROM login_attempts"
            ).fetchone()["cnt"]
            return {
                "total_attempts": total,
                "today_attempts": today,
                "total_commands": total_commands,
                "unique_ips": unique_ips,
            }

    def get_recent_attempts(self, limit: int = 50) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                """
                SELECT ip_address, username, password, country, city, timestamp, session_id
                FROM login_attempts
                ORDER BY timestamp DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
            return [dict(row) for row in rows]

    def get_top_usernames(self, limit: int = 10) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                """
                SELECT username, COUNT(*) AS count
                FROM login_attempts
                GROUP BY username
                ORDER BY count DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
            return [dict(row) for row in rows]

    def get_top_passwords(self, limit: int = 10) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                """
                SELECT password, COUNT(*) AS count
                FROM login_attempts
                GROUP BY password
                ORDER BY count DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
            return [dict(row) for row in rows]

    def get_top_ips(self, limit: int = 10) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                """
                SELECT ip_address, COUNT(*) AS count
                FROM login_attempts
                GROUP BY ip_address
                ORDER BY count DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
            return [dict(row) for row in rows]

    def get_top_countries(self, limit: int = 10) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                """
                SELECT COALESCE(country, 'Unknown') AS country, COUNT(*) AS count
                FROM login_attempts
                GROUP BY country
                ORDER BY count DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
            return [dict(row) for row in rows]

    def get_geo_locations(self) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                """
                SELECT ip_address,
                       COALESCE(country, 'Unknown') AS country,
                       COALESCE(city, 'Unknown') AS city,
                       COUNT(*) AS count
                FROM login_attempts
                GROUP BY ip_address, country, city
                ORDER BY count DESC
                """
            ).fetchall()
            return [dict(row) for row in rows]

    def get_recent_commands(self, limit: int = 50) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                """
                SELECT session_id, ip_address, command, timestamp
                FROM commands
                ORDER BY timestamp DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
            return [dict(row) for row in rows]

    def get_recent_alerts(self, limit: int = 20) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                """
                SELECT ip_address, attempt_count, message, timestamp
                FROM alerts
                ORDER BY timestamp DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
            return [dict(row) for row in rows]

    def get_hourly_timeline(self, hours: int = 24) -> list[dict[str, Any]]:
        """Return attempt counts grouped by hour for the last N hours."""
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                """
                SELECT strftime('%Y-%m-%dT%H:00', timestamp) AS hour,
                       COUNT(*) AS count
                FROM login_attempts
                WHERE datetime(timestamp) >= datetime('now', ?)
                GROUP BY hour
                ORDER BY hour ASC
                """,
                (f"-{hours} hours",),
            ).fetchall()
            return [dict(row) for row in rows]

    def get_attack_heatmap(self) -> list[dict[str, Any]]:
        """Return attempt counts by day-of-week and hour for heatmap."""
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                """
                SELECT
                    CAST(strftime('%w', timestamp) AS INTEGER) AS dow,
                    CAST(strftime('%H', timestamp) AS INTEGER) AS hour,
                    COUNT(*) AS count
                FROM login_attempts
                GROUP BY dow, hour
                ORDER BY dow, hour
                """
            ).fetchall()
            return [dict(row) for row in rows]

    def get_session_stats(self) -> dict[str, Any]:
        """Return average session duration proxy (commands per session)."""
        with self._lock, self._connect() as conn:
            row = conn.execute(
                """
                SELECT
                    COUNT(DISTINCT session_id) AS total_sessions,
                    COUNT(*) AS total_commands,
                    CAST(COUNT(*) AS REAL) / MAX(COUNT(DISTINCT session_id), 1) AS avg_commands
                FROM commands
                """
            ).fetchone()
            return dict(row) if row else {}
