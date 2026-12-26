from scapy.all import sniff
from config import INTERFACE
from database import initialize_database, save_alert
from packet_analyzer import analyze_packet
from intrusion_detection import IntrusionDetector

def start_live_capture(interface=INTERFACE, db_path=None, packet_limit=0):
    initialize_database(db_path) if db_path else initialize_database()
    alert_writer = (lambda row: save_alert(row, db_path)) if db_path else save_alert
    detector = IntrusionDetector(alert_writer)
    print(f"[*] Capturing on {interface or 'default interface'}. Ctrl+C to stop.")
    try:
        sniff(
            iface=interface,
            prn=lambda packet: analyze_packet(packet, detector, db_path),
            store=False,
            count=packet_limit
        )
    except KeyboardInterrupt:
        print("\n[*] Capture stopped.")
