import sqlite3
from config import DATABASE_PATH

def _connect(db_path=None):
    return sqlite3.connect(str(db_path or DATABASE_PATH))

def get_dashboard_data(db_path=None):
    conn = _connect(db_path)
    try:
        total_packets = conn.execute("SELECT COUNT(*) FROM packets").fetchone()[0]
        total_alerts = conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
        protocols = conn.execute(
            "SELECT protocol, COUNT(*) AS count FROM packets GROUP BY protocol ORDER BY count DESC"
        ).fetchall()
        recent_alerts = conn.execute(
            "SELECT timestamp, source_ip, alert_type, description FROM alerts ORDER BY id DESC LIMIT 50"
        ).fetchall()
        top_talkers = conn.execute(
            """SELECT source_ip, COUNT(*) AS count FROM packets
               GROUP BY source_ip ORDER BY count DESC LIMIT 10"""
        ).fetchall()
        return {
            "total_packets": total_packets,
            "total_alerts": total_alerts,
            "protocols": protocols,
            "recent_alerts": recent_alerts,
            "top_talkers": top_talkers,
        }
    finally:
        conn.close()

def show_cli_dashboard():
    data = get_dashboard_data()
    print("\\n=== Traffic Summary ===")
    print("Packets:", data["total_packets"], "| Alerts:", data["total_alerts"])
    print("Protocols:", data["protocols"])
    print("Top source IPs:", data["top_talkers"])
    print("Recent alerts:", data["recent_alerts"][:10])
