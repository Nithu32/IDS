from collections import defaultdict, deque
from logger_utils import log_alert

class Detector:
    def __init__(self, syn_threshold=100, syn_window=10, scan_port_threshold=50, scan_window=10):

        self.syn_counts = defaultdict(deque)
        self.syn_threshold = syn_threshold
        self.syn_window = syn_window

        self.probe_events = defaultdict(deque)
        self.scan_port_threshold = scan_port_threshold
        self.scan_window = scan_window

    def _purge_old(self, dq, window, now):
        """Purge timestamps older than window seconds from left"""
        while dq and (now - dq[0]) > window:
            dq.popleft()

    def analyze_tcp(self, src, dst, sport, dport, flags, ts):
        """Analyze TCP packets for SYN flood and port scanning"""
        syn_flag = flags & 0x02  
        ack_flag = flags & 0x10
        if syn_flag and not ack_flag:
            dq = self.syn_counts[src]
            dq.append(ts)
            self._purge_old(dq, self.syn_window, ts)
            if len(dq) >= self.syn_threshold:
                alert_msg = f"Possible SYN Flood from {src} — {len(dq)} SYNs in last {self.syn_window}s"
                log_alert(ts, alert_msg)

        if dport is not None:
            events = self.probe_events[src]
            events.append((ts, dst, dport))
            while events and (ts - events[0][0]) > self.scan_window:
                events.popleft()
            port_map = {}
            for _, d, p in events:
                port_map.setdefault(d, set()).add(p)
            for d, ports in port_map.items():
                if len(ports) >= self.scan_port_threshold:
                    alert_msg = f"Possible Port Scan by {src} against {d} — {len(ports)} unique ports in last {self.scan_window}s"
                    log_alert(ts, alert_msg)
                    events.clear()
                    break
