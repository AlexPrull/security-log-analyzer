import sqlite3
from pathlib import Path

DB_PATH = Path(__file__).resolve().parent.parent / "storage" / "auth_events.db"

def detect_success_after_failures(threshold=3, window_minutes=5):
    detections = []
    conn = None

    try:
        conn = sqlite3.connect(DB_PATH)
        cursor = conn.cursor()

        cursor.execute(f"""
            SELECT s.username, s.source_ip, COUNT(f.id) AS failures, MIN(f.timestamp) AS first_failure, s.timestamp AS success_time
            FROM auth_events AS s
            JOIN auth_events AS f
                ON s.username = f.username
            WHERE 
                s.outcome = 'SUCCESS'
                AND f.outcome = 'FAILURE'
                AND f.timestamp < s.timestamp
                AND f.timestamp >= datetime(s.timestamp, ?)
            GROUP BY s.username, s.source_ip, s.timestamp
            HAVING failures >= ?
        """, (f"-{window_minutes} minutes", threshold))

        results = cursor.fetchall()
    
        for username, ip, failures, first_seen, success_time in results:
            detections.append({
                "type": "login_after_failures",
                "ip": ip,
                "username": username,
                "metadata": {
                    "failures": failures,
                    "window_minutes": window_minutes,
                    "first_seen": first_seen,
                    "last_seen": success_time
                }
            })

    except sqlite3.Error as e:
        print(f"[DB ERROR] Brute force detection failed: {e}")
        return []

    finally:
        if conn:
            conn.close()

    return detections