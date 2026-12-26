from collections import defaultdict, deque
from datetime import datetime, timezone
from time import time
from config import PORT_SCAN_THRESHOLD, SYN_THRESHOLD, TIME_WINDOW_SECONDS, SUSPICIOUS_PORTS

class IntrusionDetector:
    """Simple, explainable heuristics; alerts indicate patterns, not confirmed attacks."""

    def __init__(self, alert_callback, port_threshold=PORT_SCAN_THRESHOLD,
                 syn_threshold=SYN_THRESHOLD, window_seconds=TIME_WINDOW_SECONDS,
                 suspicious_ports=None):
        self.alert_callback = alert_callback
        self.port_threshold = port_threshold
        self.syn_threshold = syn_threshold
        self.window_seconds = window_seconds
        self.suspicious_ports = SUSPICIOUS_PORTS if suspicious_ports is None else suspicious_ports
        self.port_events = defaultdict(deque)
        self.syn_events = defaultdict(deque)
        self.alerted_scans = set()

    def _trim(self, events, now):
        while events and now - events[0][0] > self.window_seconds:
            events.popleft()

    def inspect(self, timestamp, source_ip, destination_port=None, is_tcp_syn=False,
                source_file=None):
        # PCAP timestamps and live capture timestamps are normalized to epoch seconds.
        now = float(timestamp) if isinstance(timestamp, (int, float)) else time()

        if destination_port is not None:
            events = self.port_events[source_ip]
            events.append((now, destination_port))
            self._trim(events, now)
            distinct_ports = {port for _, port in events}
            if len(distinct_ports) >= self.port_threshold and source_ip not in self.alerted_scans:
                self.alert_callback((
                    datetime.fromtimestamp(now, timezone.utc).isoformat(),
                    source_ip, "Possible Port Scan",
                    f"{len(distinct_ports)} distinct destination ports observed within "
                    f"{self.window_seconds} seconds", source_file
                ))
                self.alerted_scans.add(source_ip)

            if destination_port in self.suspicious_ports:
                self.alert_callback((
                    datetime.fromtimestamp(now, timezone.utc).isoformat(),
                    source_ip, "Sensitive Port Activity",
                    f"Traffic observed to destination port {destination_port}", source_file
                ))

        if is_tcp_syn:
            events = self.syn_events[source_ip]
            events.append((now, 1))
            self._trim(events, now)
            if len(events) >= self.syn_threshold:
                self.alert_callback((
                    datetime.fromtimestamp(now, timezone.utc).isoformat(),
                    source_ip, "High SYN Activity",
                    f"{len(events)} TCP SYN packets observed within "
                    f"{self.window_seconds} seconds", source_file
                ))
                events.clear()
