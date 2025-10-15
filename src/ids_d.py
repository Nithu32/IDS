from scapy.all import sniff, TCP, IP, get_if_list
import time, os, csv
from collections import defaultdict, deque
from datetime import datetime


INTERFACE = r"\Device\NPF_Loopback"  
SYN_THRESHOLD = 5
SYN_WINDOW = 10  


LOG_DIR = os.path.join(os.path.dirname(__file__), "..", "logs")
os.makedirs(LOG_DIR, exist_ok=True)
ALERT_LOG = os.path.join(LOG_DIR, "alerts.csv")
if not os.path.exists(ALERT_LOG):
    with open(ALERT_LOG, "w", newline="") as f:
        csv.writer(f).writerow(["timestamp","alert"])

syn_counts = defaultdict(deque)

def log_alert(msg):
    t = datetime.now().isoformat()
    with open(ALERT_LOG, "a", newline="") as f:
        csv.writer(f).writerow([t, msg])
    print(f"[ALERT] {t} - {msg}")

def purge_old(dq, window, now):
    while dq and (now - dq[0]) > window:
        dq.popleft()

def analyze_tcp(src, flags, ts):
    syn_flag = flags & 0x02
    ack_flag = flags & 0x10
    if syn_flag and not ack_flag:
        dq = syn_counts[src]
        dq.append(ts)
        purge_old(dq, SYN_WINDOW, ts)
        if len(dq) >= SYN_THRESHOLD:
            log_alert(f"Possible SYN Flood from {src} — {len(dq)} SYNs in last {SYN_WINDOW}s")
            dq.clear()

def process_packet(pkt):
    
    if not pkt.haslayer(TCP) or not pkt.haslayer(IP):
        return  

    src = pkt[IP].src
    dst = pkt[IP].dst
    flags = pkt[TCP].flags
    ts = time.time()


    if flags & 0x02: 
        print(f"TCP SYN {src}:{pkt[TCP].sport} -> {dst}:{pkt[TCP].dport}")

    analyze_tcp(src, flags, ts)


def main():
    print("[*] Debug IDS (TCP-only) starting...")
    print("[*] Available interfaces:")
    for i in get_if_list():
        print(" -", i)
    print("[*] Using iface:", INTERFACE)
    print("[*] Starting sniff (filter=tcp) ... (run as Administrator)")

    try:
        sniff(prn=process_packet, iface=INTERFACE, store=False, filter="tcp")
    except Exception as e:
        print("Sniff failed (filter):", e)
        print("Falling back to capture-all with software TCP filter.")
        sniff(prn=process_packet, iface=INTERFACE, store=False)

if __name__ == "__main__":
    main()
