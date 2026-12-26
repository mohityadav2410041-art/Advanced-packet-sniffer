from pathlib import Path
from scapy.utils import PcapReader, PcapNgReader
from database import initialize_database, save_alert
from packet_analyzer import analyze_packet
from intrusion_detection import IntrusionDetector

def analyze_pcap(pcap_path, db_path=None):
    path = Path(pcap_path)
    if not path.is_file():
        raise FileNotFoundError(f"PCAP file not found: {path}")
    initialize_database(db_path) if db_path else initialize_database()
    alert_writer = (lambda row: save_alert(row, db_path)) if db_path else save_alert
    detector = IntrusionDetector(alert_writer)
    processed = 0
    # PCAPNG has a distinct magic value; select the matching Scapy reader.
    with path.open("rb") as handle:
        magic = handle.read(4)
    reader_class = PcapNgReader if magic == b"\\x0a\\x0d\\x0d\\x0a" else PcapReader
    with reader_class(str(path)) as reader:
        for packet in reader:
            if analyze_packet(packet, detector, db_path, source_file=path.name):
                processed += 1
    return processed
