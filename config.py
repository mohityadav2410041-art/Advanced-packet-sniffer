from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"
REPORT_DIR = BASE_DIR / "reports"
DATABASE_PATH = DATA_DIR / "packets.db"

INTERFACE = r"\Device\NPF_{CF88FD7E-4481-404F-A55F-4EA683A938FF}"         # Set to an interface name, e.g. "Wi-Fi", or leave None
PORT_SCAN_THRESHOLD = 15  # Distinct destination ports per source within the time window
SYN_THRESHOLD = 100       # SYN packets per source within the time window
TIME_WINDOW_SECONDS = 10
SUSPICIOUS_PORTS = {21, 23, 445, 3389, 4444}
