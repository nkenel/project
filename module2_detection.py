import time
import re
from collections import defaultdict, deque

class DetectionEngine:
    def __init__(self, port_scan_threshold=10, window_seconds=5.0, syn_ratio_threshold=3.0, whitelist=None, max_age=300):
        self.port_scan_threshold = port_scan_threshold
        self.window_seconds = window_seconds
        self.syn_ratio_threshold = syn_ratio_threshold
        self.whitelist = set(whitelist or [])
        self.max_age = max_age  # seconds before evicting stale tracker entries

        # Sliding window state storage: src_ip -> deque of (timestamp, dst_port)
        self.port_scan_tracker = defaultdict(deque)

        # SYN Flood tracking: src_ip -> deque of (timestamp, flag_type)
        self.syn_tracker = defaultdict(deque)

        # Signatures for SQLi and XSS
        self.sqli_patterns = [
            # quote + OR/AND/||/&& + operand + comparison  (' OR '1'='1, ' || 1=1)
            re.compile(r"['\"]\s*(?:(?:or|and)\s+|\|\||&&)\s*['\"]?(?:\w+['\"]?\s*(?:=|like\b)|\d+['\"]?\s*[<>])", re.IGNORECASE),
            # numeric-context tautology (1 OR 1=1)
            re.compile(r"\b(?:or|and)\s+\d+\s*=\s*\d+", re.IGNORECASE),
            re.compile(r"\bunion(?:\s+all)?\s+select\b", re.IGNORECASE),
            # quote followed by a comment terminator (admin'--, x'#)
            re.compile(r"['\"]\s*(?:--|#)", re.IGNORECASE),
            # stacked / destructive statements
            re.compile(r";\s*(?:drop|truncate|alter)\s+table\b", re.IGNORECASE),
            re.compile(r";\s*(?:delete\s+from|insert\s+into|update\s+\w+\s+set)\b", re.IGNORECASE),
            # time-based blind injection
            re.compile(r"\b(?:sleep|pg_sleep|benchmark)\s*\(\s*\d|\bwaitfor\s+delay\b", re.IGNORECASE),
        ]
        self.xss_patterns = [
            re.compile(r"<\s*script\b", re.IGNORECASE),
            re.compile(r"<\s*(?:iframe|object|embed)\b", re.IGNORECASE),
            # known event-handler attributes (generic on\w+= would flag ?online=1)
            re.compile(r"\bon(?:error|load|click|dblclick|mouseover|mouseout|mouseenter|focus|blur|change|submit|"
                       r"keydown|keyup|keypress|input|toggle|animationstart|pointerover|begin)\s*=", re.IGNORECASE),
            # javascript: only inside a URL-bearing attribute
            re.compile(r"\b(?:href|src|action|formaction|data)\s*=\s*['\"]?\s*javascript\s*:", re.IGNORECASE),
        ]

    def is_whitelisted(self, ip):
        return ip in self.whitelist

    def _clean_window(self, tracker_deque, current_time):
        """Removes entries older than window_seconds."""
        while tracker_deque and (current_time - tracker_deque[0][0]) > self.window_seconds:
            tracker_deque.popleft()

    def _evict_stale(self, current_time):
        """Remove tracker entries for IPs not seen in max_age seconds."""
        for tracker in (self.port_scan_tracker, self.syn_tracker):
            stale = [ip for ip, dq in tracker.items()
                     if not dq or (current_time - dq[-1][0]) > self.max_age]
            for ip in stale:
                del tracker[ip]

    def check_port_scan(self, src_ip, dst_port, current_time):
        """Detects > N distinct ports queried within T seconds."""
        if self.is_whitelisted(src_ip):
            return False, ""

        records = self.port_scan_tracker[src_ip]
        records.append((current_time, dst_port))
        self._clean_window(records, current_time)

        distinct_ports = {port for _, port in records}
        if len(distinct_ports) > self.port_scan_threshold:
            return True, f"Horizontal Port Scan detected: {len(distinct_ports)} ports scanned in {self.window_seconds}s"
        return False, ""

    def check_syn_flood(self, src_ip, is_syn, is_ack, current_time):
        """Detects abnormal SYN to ACK/SYN-ACK ratio."""
        if self.is_whitelisted(src_ip):
            return False, ""

        records = self.syn_tracker[src_ip]
        if is_syn and not is_ack:
            records.append((current_time, "SYN"))
        elif is_ack:
            records.append((current_time, "ACK"))

        self._clean_window(records, current_time)

        syn_count = sum(1 for _, kind in records if kind == "SYN")
        ack_count = sum(1 for _, kind in records if kind == "ACK")

        if syn_count > 15 and (ack_count == 0 or (syn_count / (ack_count + 1)) > self.syn_ratio_threshold):
            return True, f"SYN Flood detected: {syn_count} SYNs vs {ack_count} ACKs"
        return False, ""

    def check_signatures(self, normalized_payload):
        """Inspects normalized HTTP/application text for SQLi and XSS."""
        if not normalized_payload:
            return False, ""

        for pattern in self.sqli_patterns:
            if pattern.search(normalized_payload):
                return True, "SQL Injection signature matched!"

        for pattern in self.xss_patterns:
            if pattern.search(normalized_payload):
                return True, "XSS signature matched!"

        return False, ""