import sqlite3
from pathlib import Path

DB_PATH = Path(__file__).resolve().parent.parent / "storage" / "auth_events.db"

def detect_user_brute_force(threshold=5, window_minutes=2):
    detections = []
    conn = None

    try:
        conn = sqlite3.connect(DB_PATH)
        cursor = conn.cursor()

        cursor.execute("""
            SELECT username, COUNT(*) AS failures, MIN(timestamp), MAX(timestamp)
            FROM auth_events
            WHERE outcome = 'FAILURE'
            AND timestamp >= (
            SELECT datetime(MAX(timestamp), ?)
            FROM auth_events)
            GROUP BY username
            HAVING failures >= ?
        """, (f"-{window_minutes} minutes", threshold))

        results = cursor.fetchall()
    
        for username, failures, first_seen, last_seen in results:
            detections.append({
                "type": "ip_brute_force",
                "ip": None,
                "username": username,
                "metadata": {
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