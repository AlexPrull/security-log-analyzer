import sqlite3
from pathlib import Path

DB_PATH = Path(__file__).resolve().parent.parent / "storage" / "auth_events.db"

def detect_password_spraying(threshold=4, window_minutes=10):
    detections = []
    conn = None

    try:
        conn = sqlite3.connect(DB_PATH)
        cursor = conn.cursor()

        cursor.execute("""
            SELECT source_ip, COUNT(DISTINCT username) AS unique_users, COUNT(*) AS failures, MIN(timestamp), MAX(timestamp)
            FROM auth_events
            WHERE outcome = 'FAILURE'
            AND username IS NOT NULL
            AND timestamp >= (
            SELECT datetime(MAX(timestamp), ?)
            FROM auth_events)
            GROUP BY source_ip
            HAVING unique_users >= ?
        """, (f"-{window_minutes} minutes", threshold))

        results = cursor.fetchall()
    
        for ip, unique_users, failures, first_seen, last_seen in results:
            detections.append({
                "type": "password_spray",
                "ip": ip,
                "username": None,
                "metadata": {
                    "unique_users": unique_users,
                    "failures": failures,
                    "window_minutes": window_minutes,
                    "first_seen": first_seen,
                    "last_seen": last_seen
                }
            })

    except sqlite3.Error as e:
        print(f"[DB ERROR] Brute force detection failed: {e}")
        return []

    finally:
        if conn:
            conn.close()

    return detections
