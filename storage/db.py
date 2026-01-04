import sqlite3
from pathlib import Path

DB_PATH = Path(__file__).resolve().parent / "auth_events.db"

def initialize_db():
    try:
        conn = sqlite3.connect(DB_PATH)
        cursor = conn.cursor()

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS auth_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                event_category TEXT NOT NULL,
                outcome TEXT NOT NULL,
                auth_method TEXT NOT NULL,
                username TEXT,
                source_ip TEXT,
                service TEXT NOT NULL,
                raw_log TEXT NOT NULL,
                ingested_at TEXT DEFAULT CURRENT_TIMESTAMP,
                UNIQUE(timestamp, username, source_ip, service, raw_log)
            )
        """)
        conn.commit()

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                alert_type TEXT NOT NULL,
                severity TEXT NOT NULL,
                username TEXT,
                source_ip TEXT,
                risk_score INTEGER NOT NULL,
                detections TEXT NOT NULL,
                created_at TEXT DEFAULT CURRENT_TIMESTAMP
            )
        """)
        conn.commit()

    except sqlite3.Error as e:
        print(f"[DB ERROR] Failed to initialize db: {e}")
    
    finally:
        if conn:
            conn.close()

def insert_auth_event(event: dict):
    try:
        conn = sqlite3.connect(DB_PATH)
        cursor = conn.cursor()

        cursor.execute("""
            INSERT INTO auth_events (
                timestamp,
                event_category,
                outcome,
                auth_method,
                username,
                source_ip,
                service,
                raw_log
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?) """, (
            event["timestamp"].isoformat(sep=" "),
            event["event_category"],
            event["outcome"],
            event["auth_method"],
            event.get("username"),
            event.get("source_ip"),
            event["service"],
            event["raw_log"]
            )
        )
        conn.commit()
    
    except KeyError as e:
        print(f"[DATA ERROR] Missing field in event: {e}")
    
    except sqlite3.IntegrityError as e:
        print(f"[DB WARNING] Integrity error, event skipped: {e}")
    
    except sqlite3.Error as e:
        print(f"[DB ERROR] Failed to insert event: {e}")
    
    except Exception as e:
        print(f"[UNEXPECTED ERROR] {e}")

    finally:
        if conn:
            conn.close()