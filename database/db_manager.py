import sqlite3
from contextlib import contextmanager
from config import DB_PATH

@contextmanager
def connection():
    conn = sqlite3.connect(DB_PATH, timeout=15)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()

def initialize_database():
    with connection() as c:
        c.executescript("""
        CREATE TABLE IF NOT EXISTS alerts (
          id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp TEXT NOT NULL,
          rule_id TEXT NOT NULL, severity TEXT NOT NULL, source_ip TEXT,
          destination_ip TEXT, description TEXT NOT NULL, evidence TEXT,
          status TEXT NOT NULL DEFAULT 'Open', confidence REAL DEFAULT 0.5);
        CREATE INDEX IF NOT EXISTS idx_alert_time ON alerts(timestamp);
        CREATE TABLE IF NOT EXISTS analysis_runs (
          id INTEGER PRIMARY KEY AUTOINCREMENT, started_at TEXT NOT NULL,
          source_name TEXT NOT NULL, packets_analyzed INTEGER NOT NULL,
          alerts_generated INTEGER NOT NULL);
        """)
        columns = {row["name"] for row in c.execute("PRAGMA table_info(alerts)")}
        if "confidence" not in columns:
            c.execute("ALTER TABLE alerts ADD COLUMN confidence REAL DEFAULT 0.5")

def save_alerts(alerts):
    if not alerts:
        return 0
    inserted = 0
    with connection() as c:
        for a in alerts:
            exists = c.execute("""SELECT 1 FROM alerts WHERE timestamp=? AND rule_id=?
                AND COALESCE(source_ip,'')=COALESCE(?,'')
                AND COALESCE(destination_ip,'')=COALESCE(?,'') LIMIT 1""",
                (a["timestamp"], a["rule_id"], a.get("source_ip"), a.get("destination_ip"))).fetchone()
            if exists:
                continue
            c.execute("""INSERT INTO alerts
                (timestamp,rule_id,severity,source_ip,destination_ip,description,evidence,status,confidence)
                VALUES (?,?,?,?,?,?,?,?,?)""",
                (a["timestamp"], a["rule_id"], a["severity"], a.get("source_ip"),
                 a.get("destination_ip"), a["description"], a.get("evidence", ""),
                 "Open", a.get("confidence", 0.5)))
            inserted += 1
    return inserted

def save_analysis_run(started, source, packets, count):
    with connection() as c:
        c.execute("INSERT INTO analysis_runs(started_at,source_name,packets_analyzed,alerts_generated) VALUES(?,?,?,?)",
                  (started, source, packets, count))

def get_alerts(limit=1000):
    with connection() as c:
        return [dict(r) for r in c.execute("SELECT * FROM alerts ORDER BY timestamp DESC LIMIT ?", (limit,))]

def get_analysis_runs(limit=100):
    with connection() as c:
        return [dict(r) for r in c.execute("SELECT * FROM analysis_runs ORDER BY id DESC LIMIT ?", (limit,))]

def update_alert_status(alert_id, status):
    if status not in {"Open", "Investigating", "Resolved", "False Positive"}:
        raise ValueError("Invalid status")
    with connection() as c:
        c.execute("UPDATE alerts SET status=? WHERE id=?", (status, alert_id))

def clear_alerts():
    with connection() as c:
        c.execute("DELETE FROM alerts")
