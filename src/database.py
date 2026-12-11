
import sqlite3
from datetime import datetime

DATABASE_NAME = "network_traffic.db"
DATABASE_TIMEOUT = 10


def get_connection():
    """Create a database connection with a busy timeout."""
    connection = sqlite3.connect(
        DATABASE_NAME,
        timeout=DATABASE_TIMEOUT
    )
    connection.execute("PRAGMA busy_timeout = 10000")
    return connection


def initialize_database():
    """Create all NetGuard database tables and indexes."""

    with get_connection() as connection:

        connection.execute("""
            CREATE TABLE IF NOT EXISTS packets (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                source_ip TEXT,
                destination_ip TEXT,
                protocol TEXT,
                packet_size INTEGER,
                capture_time TEXT
            )
        """)

        connection.execute("""
            CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                alert_message TEXT,
                alert_time TEXT
            )
        """)

        connection.execute("""
            CREATE TABLE IF NOT EXISTS activity_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                activity TEXT NOT NULL,
                details TEXT,
                activity_time TEXT NOT NULL
            )
        """)

        connection.execute("""
            CREATE INDEX IF NOT EXISTS idx_packets_capture_time
            ON packets(capture_time)
        """)

        connection.execute("""
            CREATE INDEX IF NOT EXISTS idx_packets_source_ip
            ON packets(source_ip)
        """)

        connection.execute("""
            CREATE INDEX IF NOT EXISTS idx_alerts_alert_time
            ON alerts(alert_time)
        """)

        connection.commit()


def save_packet(packet):
    """Save one captured packet."""

    if not isinstance(packet, dict):
        raise TypeError("Packet information must be a dictionary.")

    with get_connection() as connection:

        connection.execute("""
            INSERT INTO packets (
                source_ip,
                destination_ip,
                protocol,
                packet_size,
                capture_time
            )
            VALUES (?, ?, ?, ?, ?)
        """, (
            str(packet.get("source", "")),
            str(packet.get("destination", "")),
            str(packet.get("protocol", "Unknown")),
            int(packet.get("size", 0)),
            str(
                packet.get(
                    "time",
                    datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                )
            )
        ))

        connection.commit()


def save_alert(message):
    """Save one anomaly or security alert."""

    with get_connection() as connection:

        connection.execute("""
            INSERT INTO alerts (alert_message, alert_time)
            VALUES (?, ?)
        """, (
            str(message),
            datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        ))

        connection.commit()


def save_activity(activity, details=""):
    """Save an application activity or security event."""

    with get_connection() as connection:

        connection.execute("""
            INSERT INTO activity_logs (
                activity,
                details,
                activity_time
            )
            VALUES (?, ?, ?)
        """, (
            str(activity),
            str(details),
            datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        ))

        connection.commit()


def get_all_packets(limit=5000):
    """Retrieve recent packet records."""

    limit = max(1, min(int(limit), 50000))

    with get_connection() as connection:

        cursor = connection.execute("""
            SELECT *
            FROM packets
            ORDER BY id DESC
            LIMIT ?
        """, (limit,))

        return cursor.fetchall()


def get_all_alerts(limit=5000):
    """Retrieve recent alert records."""

    limit = max(1, min(int(limit), 50000))

    with get_connection() as connection:

        cursor = connection.execute("""
            SELECT *
            FROM alerts
            ORDER BY id DESC
            LIMIT ?
        """, (limit,))

        return cursor.fetchall()


def get_all_activities(limit=5000):
    """Retrieve recent application activity records."""

    limit = max(1, min(int(limit), 50000))

    with get_connection() as connection:

        cursor = connection.execute("""
            SELECT *
            FROM activity_logs
            ORDER BY id DESC
            LIMIT ?
        """, (limit,))

        return cursor.fetchall()


def clear_old_packets(days=30):
    """Delete packet records older than the specified number of days."""

    days = max(1, int(days))

    with get_connection() as connection:

        connection.execute("""
            DELETE FROM packets
            WHERE capture_time < datetime('now', ?)
        """, (f"-{days} days",))

        connection.commit()


if __name__ == "__main__":
    initialize_database()
    print("NetGuard database initialized successfully.")
    print(f"Database file: {DATABASE_NAME}")
