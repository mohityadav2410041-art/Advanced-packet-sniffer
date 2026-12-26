# Network Packet Analyzer & IDS
 
A Python tool that captures or imports network traffic, stores packet details in SQLite and flags suspicious patterns with simple, explainable rules. It includes a command-line menu and a Streamlit dashboard.
 
> This is an educational project. Alerts are heuristic indicators, not proof of an attack or compromise.
 
## Features
 
- Live packet capture with Scapy
- Offline analysis of `.pcap` and `.pcapng` files
- IPv4 parsing with TCP, UDP, ICMP and DNS identification
- SQLite storage for packets and alerts
- CSV report export
- Web dashboard with protocol distribution, top source IPs, recent alerts and packet records
 
## Detection rules
 
| Alert | Default trigger |
|---|---|
| Possible Port Scan | A source contacts 15 or more distinct destination ports within 10 seconds (reported once per source per run) |
| High SYN Activity | A source sends 100 or more TCP SYN packets within 10 seconds |
| Sensitive Port Activity | A packet is sent to port 21, 23, 445, 3389 or 4444 |
 
Thresholds and ports can be changed in `config.py`.
 
## Requirements
 
- Python 3
- For live capture: [Npcap](https://npcap.com/) on Windows, and administrator or root privileges
 
## Installation
 
```bash
git clone https://github.com/mohityadav2410041-art/Advanced-packet-sniffer.git
```
 
```bash
cd Advanced-packet-sniffer
```
 
```bash
python -m venv .venv
```
 
Activate the virtual environment:
 
Windows:
 
```bash
.venv\Scripts\activate
```
 
Linux / macOS:
 
```bash
source .venv/bin/activate
```
 
Install the dependencies:
 
```bash
pip install -r requirements.txt
```
 
## Configuration
 
For live capture, set `INTERFACE` in `config.py` to your network interface name (for example `"Wi-Fi"` or `"eth0"`), or to `None` to use the default interface.
 
To list the available interfaces:
 
```bash
python -c "from scapy.all import show_interfaces; show_interfaces()"
```
 
## Usage
 
### Command-line menu
 
```bash
python main.py
```
 
1. Start live capture (press `Ctrl+C` to stop)
2. Analyze a PCAP file
3. View summary
4. Export CSV reports to `reports/`
5. Exit
 
### Try it with sample traffic
 
Generate a synthetic capture (no network traffic is sent):
 
```bash
python scripts/create_sample_pcap.py
```
 
Then run `python main.py`, choose option 2 and enter `samples/sample_traffic.pcap`. On an empty database, this records 24 packets and raises two alerts: one port scan and one sensitive port access.
 
### Web dashboard
 
```bash
streamlit run streamlit_app.py
```
 
Capture or import some traffic first so there is data to display.
 
## Running tests
 
```bash
python -m pytest
```
 
## Project structure
 
```
.
├── main.py                  # Command-line menu
├── streamlit_app.py         # Web dashboard
├── config.py                # Paths, interface and detection thresholds
├── packet_capture.py        # Live capture
├── pcap_analyzer.py         # PCAP file analysis
├── packet_analyzer.py       # Packet parsing
├── intrusion_detection.py   # Detection rules
├── database.py              # SQLite schema and storage
├── dashboard.py             # Summary queries and CLI view
├── report_generator.py      # CSV export
├── test_analyzer.py         # Tests
├── requirements.txt
└── scripts/
    └── create_sample_pcap.py
```
 
The `data/`, `reports/` and `samples/` folders are created when needed.
 
## Limitations
 
- Only IPv4 packets are analyzed.
- Data accumulates across runs, so analyzing the same file twice creates duplicate records.
- Sensitive Port Activity raises an alert for every matching packet, which can be noisy.
- Each packet is written to the database individually, so this is not suited to high-volume traffic.
 
## Responsible use
 
Capture traffic only on networks you own or have permission to monitor. Captures and databases can contain private information, so check them before sharing.
 
