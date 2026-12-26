import sqlite3
from contextlib import contextmanager
from pathlib import Path
from config import DATABASE_PATH

SCHEMA = """
CREATE TABLE IF NOT EXISTS packets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    source_ip TEXT NOT NULL,
    destination_ip TEXT NOT NULL,
    protocol TEXT NOT NULL,
    source_port INTEGER,
    destination_port INTEGER,
    packet_size INTEGER NOT NULL,
    tcp_flags TEXT,
    source_file TEXT
);
CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    source_ip TEXT NOT NULL,
    alert_type TEXT NOT NULL,
    description TEXT NOT NULL,
    source_file TEXT
);
"""

@contextmanager
def get_connection(db_path=DATABASE_PATH):
    Path(db_path).parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()

def initialize_database(db_path=DATABASE_PATH):
    with get_connection(db_path) as conn:
        conn.executescript(SCHEMA)

def save_packet(data, db_path=DATABASE_PATH):
    sql = """INSERT INTO packets
    (timestamp, source_ip, destination_ip, protocol, source_port,
     destination_port, packet_size, tcp_flags, source_file)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)"""
    with get_connection(db_path) as conn:
        conn.execute(sql, data)

def save_alert(data, db_path=DATABASE_PATH):
    sql = """INSERT INTO alerts
    (timestamp, source_ip, alert_type, description, source_file)
    VALUES (?, ?, ?, ?, ?)"""
    with get_connection(db_path) as conn:
        conn.execute(sql, data)
