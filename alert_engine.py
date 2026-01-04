import sqlite3
from pathlib import Path

DB_PATH = Path(__file__).resolve().parent / "storage" / "auth_events.db"

def create_alert(ip, username, risk_score, severity, detections):
    conn = None

    try:
        conn = sqlite3.connect(DB_PATH)
        cursor = conn.cursor()

        detection_types = ",".join(d["type"] for d in detections)

        cursor.execute("""
            INSERT INTO alerts (
                alert_type,
                severity,
                username,
                source_ip,
                risk_score,
                detections
            ) VALUES(?, ?, ?, ?, ?, ?) """,
            (
            "correlated_auth_attack",
            severity,
            username,
            ip,
            risk_score,
            detection_types
            )
        )

        conn.commit()
    
    except sqlite3.Error as e:
        print(f"[DB ERROR] Alert engine failed: {e}")
        return []

    finally:
        if conn:
            conn.close()