#!/usr/bin/env python3
"""
ids_validation.py - measures the REAL detection logic in module1_parser.py and
module2_detection.py. Nothing here is hardcoded: every number printed comes from
running the engine on the test corpus below.

Run from the repo root (the folder containing module2_detection.py):
    python ids_validation.py                 # print report
    python ids_validation.py --json out.json # also save machine-readable results
"""
import argparse, json, os, socket, struct, sys, time

sys.path.insert(0, os.getcwd())
import module1_parser as P                     # noqa: E402
from module2_detection import DetectionEngine  # noqa: E402

# Must match main_ids.py. If the team changes these, change them here too.
PORT_SCAN_THRESHOLD = 5
WINDOW_SECONDS = 3.0


def engine():
    return DetectionEngine(port_scan_threshold=PORT_SCAN_THRESHOLD,
                           window_seconds=WINDOW_SECONDS)


# 1. SIGNATURE CORPUS: (category, label, payload, is_attack)
CORPUS = [
    ("sqli", "classic OR 1=1",        "GET /?id=1' OR '1'='1", True),
    ("sqli", "url-encoded OR",        "GET /?id=1%27%20OR%20%271%27=%271", True),
    ("sqli", "double-encoded quote",  "GET /?id=1%2527%20OR%201=1", True),
    ("sqli", "UNION SELECT",          "GET /?id=1 UNION SELECT password FROM users", True),
    ("sqli", "UNION ALL SELECT",      "GET /?id=1 UNION ALL SELECT password FROM users", True),
    ("sqli", "comment-split UNION",   "GET /?id=1 UNION/**/SELECT password FROM users", True),
    ("sqli", "comment auth bypass",   "GET /?user=admin'--", True),
    ("sqli", "stacked DROP TABLE",    "GET /?id=1; DROP TABLE users", True),
    ("sqli", "|| operator",           "GET /?id=1' || 1=1 --", True),
    ("sqli", "time-based SLEEP",      "GET /?id=1 AND SLEEP(5)", True),
    ("xss", "script tag",             "GET /?q=<script>alert(1)</script>", True),
    ("xss", "img onerror",            "GET /?q=<img src=x onerror=alert(1)>", True),
    ("xss", "svg onload",             "GET /?q=<svg/onload=alert(1)>", True),
    ("xss", "onclick handler",        "GET /?q=<a onclick=alert(1)>x</a>", True),
    ("xss", "onmouseover handler",    "GET /?q=<div onmouseover=alert(1)>", True),
    ("xss", "javascript: href",       "GET /?q=<a href=javascript:alert(1)>x</a>", True),
    ("xss", "iframe src",             "GET /?q=<iframe src=//evil.example>", True),
    ("benign", "plain search",        "GET /search?q=laptops HTTP/1.1", False),
    ("benign", "login form",          "POST /login user=alice&pass=hunter2", False),
    ("benign", "possessives + >",     "GET /?q=the dogs' and cats' food > 5", False),
    ("benign", "SQL tutorial text",   "GET /blog/how-to-select-and-union-sets", False),
    ("benign", "JSON with equals",    'POST /api {"note":"it\'s or maybe a=b"}', False),
    ("benign", "price filter",        "GET /?price>10&sort=asc", False),
    ("benign", "email address",       "GET /?email=o'brien@example.com", False),
]


def run_signatures():
    d = engine()
    rows, tp, fn, fp, tn = [], 0, 0, 0, 0
    for cat, label, payload, is_attack in CORPUS:
        hit, _ = d.check_signatures(P.normalize_payload(payload.encode()))
        if is_attack and hit:       tp += 1; res = "caught"
        elif is_attack and not hit: fn += 1; res = "MISSED"
        elif not is_attack and hit: fp += 1; res = "FALSE POSITIVE"
        else:                       tn += 1; res = "ok"
        rows.append({"category": cat, "case": label, "result": res})
    dr = tp / (tp + fn) if tp + fn else 0
    fpr = fp / (fp + tn) if fp + tn else 0
    return {"rows": rows, "tp": tp, "fn": fn, "fp": fp, "tn": tn,
            "detection_rate": dr, "false_positive_rate": fpr}


# 2. BEHAVIOURAL SCENARIOS (simulated timestamps, so they run instantly)
def syn_flood_detected(rate, secs=10, spoof=False):
    d, n = engine(), int(rate * secs)
    for i in range(n):
        src = f"10.1.{(i >> 8) & 255}.{i & 255}" if spoof else "192.0.2.1"
        if d.check_syn_flood(src, True, False, 100 + i / rate)[0]:
            return True
    return False


def port_scan_detected(ports_per_sec, secs=60):
    d, n = engine(), int(ports_per_sec * secs)
    for i in range(n):
        if d.check_port_scan("192.0.2.1", 1000 + i, 100 + i / ports_per_sec)[0]:
            return True
    return False


def run_behaviour():
    out = {"syn_flood_single_source": {}, "port_scan_speed": {}}
    for r in (3, 5, 8, 20, 500):
        out["syn_flood_single_source"][f"{r}/s"] = syn_flood_detected(r)
    out["syn_flood_spoofed_sources_1000ps"] = syn_flood_detected(1000, 5, spoof=True)
    for r in (0.5, 1, 1.5, 1.7, 2, 5, 100):
        out["port_scan_speed"][f"{r}/s"] = port_scan_detected(r)

    d = engine()
    ports = [443, 80, 53, 22, 8080, 587, 993]
    out["fp_user_7_normal_ports_in_1.4s"] = any(
        d.check_port_scan("10.0.0.50", p, 100 + i * 0.2)[0] for i, p in enumerate(ports))
    d = engine()
    fl = False
    for i in range(20):
        t = 100 + i * 0.1
        fl |= d.check_syn_flood("10.0.0.50", True, False, t)[0]
        fl |= d.check_syn_flood("10.0.0.50", False, True, t + 0.02)[0]
    out["fp_20_completed_connections"] = fl
    return out


# 3. PARSER ROBUSTNESS: non-first IP fragments
def run_fragment_test():
    def frag(src, data):
        hdr = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20 + len(data), 1234, 185,
                          64, 6, 0, socket.inet_aton(src), socket.inet_aton('10.0.0.5'))
        return hdr + data
    d = engine()
    for i in range(10):
        ip = P.parse_ipv4_header(frag('203.0.113.9', os.urandom(40)))
        if ip is None or ip.get("frag_offset", 0) != 0:
            continue
        tcp = P.parse_tcp_header(ip["payload"])
        if d.check_port_scan(ip["src_ip"], tcp["dst_port"], 100 + i * 0.1)[0]:
            return True
    return False


# 4. PERFORMANCE / RESOURCE USE
def run_perf():
    res = {"us_per_packet_single_source": {}}
    for n in (1000, 5000, 20000):
        d = engine()
        s = time.perf_counter()
        for i in range(n):
            d.check_port_scan("198.51.100.1", 80 + (i % 50), 100 + i * 0.00001)
        res["us_per_packet_single_source"][str(n)] = round(
            (time.perf_counter() - s) / n * 1e6, 1)
    import tracemalloc
    tracemalloc.start()
    d = engine()
    for i in range(100000):
        ip = f"{(i >> 16) & 255}.{(i >> 8) & 255}.{i & 255}.1"
        d.check_port_scan(ip, 80, 100.0)
        d.check_syn_flood(ip, True, False, 100.0)
    cur, _ = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    res["mb_held_after_100k_spoofed_sources"] = round(cur / 1e6)
    res["tracked_ips_never_evicted"] = len(d.port_scan_tracker)
    return res


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--json", help="save results to this file")
    a = ap.parse_args()

    sig, beh = run_signatures(), run_behaviour()
    frag, perf = run_fragment_test(), run_perf()

    print("=" * 66)
    print("SIGNATURE DETECTION")
    for r in sig["rows"]:
        print(f"  [{r['result']:14}] {r['category']:7} {r['case']}")
    print(f"  attacks caught: {sig['tp']}/{sig['tp'] + sig['fn']}  "
          f"(detection rate {sig['detection_rate']:.0%})")
    print(f"  benign flagged: {sig['fp']}/{sig['fp'] + sig['tn']}  "
          f"(false-positive rate {sig['false_positive_rate']:.0%})")
    print("\nBEHAVIOURAL (settings: ports>%d in %.0fs; SYN>15 and ratio>3)"
          % (PORT_SCAN_THRESHOLD, WINDOW_SECONDS))
    print("  SYN flood by rate        :", beh["syn_flood_single_source"])
    print("  SYN flood, spoofed srcs  :", beh["syn_flood_spoofed_sources_1000ps"])
    print("  port scan by speed       :", beh["port_scan_speed"])
    print("  FP: user on 7 normal ports:", beh["fp_user_7_normal_ports_in_1.4s"])
    print("  FP: 20 completed conns    :", beh["fp_20_completed_connections"])
    print("\nPARSER")
    print("  random non-first IP fragment raises a port-scan alert:", frag)
    print("\nRESOURCE USE")
    print("  us/packet vs packets in window:", perf["us_per_packet_single_source"])
    print("  MB held after 100k spoofed sources:", perf["mb_held_after_100k_spoofed_sources"])
    print("  tracked IPs never evicted         :", perf["tracked_ips_never_evicted"])

    if a.json:
        with open(a.json, "w") as f:
            json.dump({"signatures": sig, "behaviour": beh,
                       "fragment_false_alert": frag, "perf": perf}, f, indent=2)
        print(f"\nsaved -> {a.json}")


if __name__ == "__main__":
    main()