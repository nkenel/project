import re
import struct
import socket
import subprocess
import time
from collections import defaultdict
from netfilterqueue import NetfilterQueue

# ================================
# THRESHOLDS & SIGNATURES
# ================================
PORT_SCAN_THRESHOLD = 15      # distinct ports in window
TIME_WINDOW = 5.0             # seconds
SYN_FLOOD_THRESHOLD = 50      # SYN packets without ACK in window

SQLI_PATTERNS = [
    re.compile(rb"(\%27)|(\')|(\-\-)|(\%23)|(#)", re.IGNORECASE),
    re.compile(rb"\b(UNION(\s+ALL)?|SELECT|INSERT|DELETE|UPDATE|DROP)\b", re.IGNORECASE)
]
XSS_PATTERNS = [
    re.compile(rb"<script\b[^>]*>(.*?)<\/script>", re.IGNORECASE),
    re.compile(rb"javascript:[a-z0-9_]+", re.IGNORECASE),
    re.compile(rb"onerror\s*=", re.IGNORECASE)
]

port_scan_tracker = defaultdict(lambda: {"ports": set(), "first_seen": time.time()})
syn_flood_tracker = defaultdict(lambda: {"syn_count": 0, "first_seen": time.time()})
blacklisted_ips = set()

def execute_kernel_block(ip_address: str):
    """Enforces a drop rule at the kernel firewall level."""
    if ip_address not in blacklisted_ips:
        blacklisted_ips.add(ip_address)
        print(f"[ACTION] *** Blacklisting IP at Kernel Level: {ip_address} ***")
        try:
            subprocess.run(
                ["iptables", "-I", "INPUT", "-s", ip_address, "-j", "DROP"],
                check=True
            )
        except Exception as e:
            print(f"[ERROR] Failed to insert iptables rule: {e}")

def detect_port_scan(src_ip: str, dst_port: int) -> bool:
    current_time = time.time()
    record = port_scan_tracker[src_ip]
    if current_time - record["first_seen"] > TIME_WINDOW:
        record["ports"] = set()
        record["first_seen"] = current_time

    record["ports"].add(dst_port)
    return len(record["ports"]) > PORT_SCAN_THRESHOLD

def detect_syn_flood(src_ip: str, tcp_flags: int) -> bool:
    if (tcp_flags & 0x02) and not (tcp_flags & 0x10):
        current_time = time.time()
        record = syn_flood_tracker[src_ip]
        if current_time - record["first_seen"] > TIME_WINDOW:
            record["syn_count"] = 0
            record["first_seen"] = current_time

        record["syn_count"] += 1
        return record["syn_count"] > SYN_FLOOD_THRESHOLD
    return False

def inspect_payload(payload_bytes: bytes) -> tuple[bool, str]:
    for pattern in SQLI_PATTERNS:
        if pattern.search(payload_bytes):
            return True, "SQL Injection Attempt"
    for pattern in XSS_PATTERNS:
        if pattern.search(payload_bytes):
            return True, "Cross-Site Scripting (XSS) Attempt"
    return False, ""

def packet_callback(pkt):
    raw_payload = pkt.get_payload()
    if len(raw_payload) < 20:
        pkt.accept()
        return

    # Unpack IPv4 Header
    ip_header = struct.unpack("!BBHHHBBH4s4s", raw_payload[:20])
    ihl = (ip_header[0] & 0xF) * 4
    protocol = ip_header[6]
    src_ip = socket.inet_ntoa(ip_header[8])
    dst_ip = socket.inet_ntoa(ip_header[9])

    if src_ip in blacklisted_ips:
        pkt.drop()
        return

    # Inspect TCP Traffic
    if protocol == 6 and len(raw_payload) >= ihl + 20:
        tcp_header = struct.unpack("!HHLLBBHHH", raw_payload[ihl:ihl+20])
        dst_port = tcp_header[1]
        data_offset = (tcp_header[4] >> 4) * 4
        tcp_flags = tcp_header[5]

        # 1. State Heuristics
        if detect_port_scan(src_ip, dst_port):
            print(f"[THREAT] Port Scan detected from {src_ip} (Target Port: {dst_port}) -> DROPPING")
            execute_kernel_block(src_ip)
            pkt.drop()
            return

        if detect_syn_flood(src_ip, tcp_flags):
            print(f"[THREAT] SYN Flood detected from {src_ip} -> DROPPING")
            execute_kernel_block(src_ip)
            pkt.drop()
            return

        # 2. Deep Packet Inspection
        payload_start = ihl + data_offset
        app_payload = raw_payload[payload_start:]
        if app_payload:
            is_threat, threat_name = inspect_payload(app_payload)
            if is_threat:
                print(f"[THREAT] {threat_name} from {src_ip} -> {dst_ip}:{dst_port} -> DROPPING")
                execute_kernel_block(src_ip)
                pkt.drop()
                return

    pkt.accept()

def main():
    print("==================================================")
    print("      REAL-TIME INTRUSION PREVENTION SYSTEM       ")
    print("==================================================")
    nfqueue = NetfilterQueue()
    nfqueue.bind(1, packet_callback)
    try:
        print("[STATUS] In-line inspection loop active on Queue 1...")
        nfqueue.run()
    except KeyboardInterrupt:
        print("\n[STATUS] Terminating IPS daemon...")
        nfqueue.unbind()

if __name__ == "__main__":
    main()
