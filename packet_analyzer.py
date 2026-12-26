from datetime import datetime, timezone
from scapy.all import IP, TCP, UDP, ICMP, DNS, DNSQR
from database import save_packet

def packet_to_record(packet, source_file=None):
    if IP not in packet:
        return None

    ip = packet[IP]
    protocol = "OTHER"
    source_port = destination_port = None
    tcp_flags = None

    if TCP in packet:
        protocol = "TCP"
        source_port = int(packet[TCP].sport)
        destination_port = int(packet[TCP].dport)
        tcp_flags = str(packet[TCP].flags)
    elif UDP in packet:
        protocol = "UDP"
        source_port = int(packet[UDP].sport)
        destination_port = int(packet[UDP].dport)
    elif ICMP in packet:
        protocol = "ICMP"

    if DNS in packet:
        protocol = "DNS"

    timestamp = datetime.fromtimestamp(float(packet.time), timezone.utc).isoformat()
    return (
        timestamp, ip.src, ip.dst, protocol, source_port, destination_port,
        len(packet), tcp_flags, source_file
    )

def analyze_packet(packet, detector=None, db_path=None, source_file=None):
    record = packet_to_record(packet, source_file)
    if record is None:
        return None

    if db_path is None:
        save_packet(record)
    else:
        save_packet(record, db_path)

    if detector is not None:
        destination_port = record[5]
        is_syn = False
        if TCP in packet:
            flags = int(packet[TCP].flags)
            is_syn = bool(flags & 0x02) and not bool(flags & 0x10)
        detector.inspect(
            float(packet.time), record[1], destination_port,
            is_tcp_syn=is_syn, source_file=source_file
        )
    return record
