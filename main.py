from database import initialize_database
from packet_capture import start_live_capture
from pcap_analyzer import analyze_pcap
from dashboard import show_cli_dashboard
from report_generator import export_reports

def main():
    initialize_database()
    while True:
        print("\\n=== Advanced Network Packet Analyzer & IDS ===")
        print("1. Start live capture")
        print("2. Analyze a PCAP file")
        print("3. View summary")
        print("4. Export CSV reports")
        print("5. Exit")
        choice = input("Select: ").strip()
        try:
            if choice == "1":
                start_live_capture()
            elif choice == "2":
                path = input("Path to .pcap/.pcapng file: ").strip().strip('"')
                count = analyze_pcap(path)
                print(f"[+] Analyzed {count} IPv4 packets.")
            elif choice == "3":
                show_cli_dashboard()
            elif choice == "4":
                print(f"[+] Reports saved in: {export_reports()}")
            elif choice == "5":
                break
            else:
                print("Invalid selection.")
        except (OSError, ValueError) as exc:
            print(f"[!] {exc}")

if __name__ == "__main__":
    main()
