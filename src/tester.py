# src/tester.py
"""
Simple tester to send SYN packets in a loop (simulate SYN flood) or port scans.
Run with root/admin privileges.
"""
from scapy.all import IP, TCP, send
import time

def syn_flood(dst="127.0.0.1", dst_port=80, count=200, delay=0.01):
    pkt = IP(dst=dst)/TCP(dport=dst_port, flags="S")
    for i in range(count):
        send(pkt, verbose=False)
        time.sleep(delay)
    print("Done sending SYNs")

if __name__ == "__main__":
    syn_flood(dst="127.0.0.1", dst_port=80, count=30, delay=0.02)
