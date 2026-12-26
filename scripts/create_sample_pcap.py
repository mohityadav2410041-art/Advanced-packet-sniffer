"""Create a deterministic synthetic PCAP for local testing; no network traffic is sent."""
from pathlib import Path
from scapy.all import Ether, IP, TCP, UDP, DNS, DNSQR, wrpcap

out = Path(__file__).resolve().parents[1] / "samples" / "sample_traffic.pcap"
out.parent.mkdir(parents=True, exist_ok=True)
packets = []
base = 1_700_000_000.0

# A few normal-looking examples plus repeated connections to distinct ports
packets.append(Ether()/IP(src="192.0.2.10", dst="198.51.100.20")/TCP(sport=51515, dport=443, flags="S"))
packets.append(Ether()/IP(src="192.0.2.10", dst="198.51.100.53")/UDP(sport=53000, dport=53)/DNS(rd=1, qd=DNSQR(qname="example.test")))
packets.append(Ether()/IP(src="192.0.2.11", dst="198.51.100.20")/TCP(sport=51516, dport=80, flags="PA"))
packets.append(Ether()/IP(src="192.0.2.12", dst="198.51.100.20")/TCP(sport=51517, dport=445, flags="S"))
for i, port in enumerate(range(2000, 2020), start=4):
    packets.append(Ether()/IP(src="192.0.2.99", dst="198.51.100.20")/TCP(sport=40000+i, dport=port, flags="S"))
for i, packet in enumerate(packets):
    packet.time = base + i * 0.2
wrpcap(str(out), packets)
print(f"Created {len(packets)} synthetic packets at {out}")
