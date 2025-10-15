import csv
import os
from datetime import datetime

LOG_DIR = os.path.join(os.path.dirname(__file__), "..", "logs")
os.makedirs(LOG_DIR, exist_ok=True)
PACKET_LOG = os.path.join(LOG_DIR, "packets.csv")
ALERT_LOG = os.path.join(LOG_DIR, "alerts.csv")

# Initialize CSV headers if not present
if not os.path.exists(PACKET_LOG):
    with open(PACKET_LOG, "w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["timestamp", "src", "dst", "proto", "sport", "dport"])

if not os.path.exists(ALERT_LOG):
    with open(ALERT_LOG, "w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["timestamp", "alert_message"])

def log_packet(ts, src, dst, proto, sport, dport):
    t = datetime.fromtimestamp(ts).isoformat()
    with open(PACKET_LOG, "a", newline="") as f:
        writer = csv.writer(f)
        writer.writerow([t, src, dst, proto, sport, dport])
    # optional console
    # print(f"[PKT] {t} {src} -> {dst} proto={proto} dport={dport}")

def log_alert(ts, message):
    t = datetime.fromtimestamp(ts).isoformat()
    with open(ALERT_LOG, "a", newline="") as f:
        writer = csv.writer(f)
        writer.writerow([t, message])
    print(f"[ALERT] {t} - {message}")
