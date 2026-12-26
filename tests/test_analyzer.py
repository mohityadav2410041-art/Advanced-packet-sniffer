from pathlib import Path
from scapy.all import Ether, IP, TCP, UDP, DNS, DNSQR, wrpcap
from database import initialize_database, get_connection
from packet_analyzer import analyze_packet
from intrusion_detection import IntrusionDetector
from pcap_analyzer import analyze_pcap

def test_packet_is_parsed_and_saved(tmp_path):
    db = tmp_path / "test.db"
    initialize_database(db)
    packet = Ether()/IP(src="192.0.2.1", dst="198.51.100.1")/TCP(sport=1234, dport=443, flags="S")
    packet.time = 1700000000
    record = analyze_packet(packet, db_path=db)
    assert record[1:7] == ("192.0.2.1", "198.51.100.1", "TCP", 1234, 443, len(packet))
    with get_connection(db) as conn:
        assert conn.execute("SELECT COUNT(*) FROM packets").fetchone()[0] == 1

def test_pcap_import_and_port_scan_alert(tmp_path):
    db = tmp_path / "test.db"
    pcap = tmp_path / "test.pcap"
    packets = []
    for i, port in enumerate(range(2000, 2018)):
        p = Ether()/IP(src="192.0.2.99", dst="198.51.100.2")/TCP(sport=40000+i, dport=port, flags="S")
        p.time = 1700000000 + i * 0.1
        packets.append(p)
    wrpcap(str(pcap), packets)
    assert analyze_pcap(pcap, db_path=db) == 18
    with get_connection(db) as conn:
        alerts = conn.execute("SELECT alert_type FROM alerts").fetchall()
        assert any(row[0] == "Possible Port Scan" for row in alerts)

def test_dns_protocol_identification(tmp_path):
    db = tmp_path / "dns.db"
    initialize_database(db)
    p = Ether()/IP(src="192.0.2.5", dst="198.51.100.53")/UDP(sport=53000, dport=53)/DNS(rd=1, qd=DNSQR(qname="example.test"))
    p.time = 1700000000
    record = analyze_packet(p, db_path=db)
    assert record[3] == "DNS"
