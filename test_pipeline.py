#!/usr/bin/env python3
"""
test_pipeline.py - end-to-end regression test for main_ids.py + module4.py.

Runs on Windows or Linux with NO netfilterqueue, scapy, ipset or root: those are
replaced by stubs, and every system command is recorded instead of executed.
It exists to catch wiring mistakes that unit checks on module2 cannot see
(e.g. a ban call that was deleted, a duplicated callback, a missing firewall init).

Run from the repo root:   python test_pipeline.py
Exit code 0 = all passed, 1 = something failed.
"""
import os, socket, struct, subprocess, sys, types

sys.path.insert(0, os.getcwd())

# ---- stubs for Linux-only dependencies ------------------------------------
class FakeQueue:
    bound = None
    def bind(self, num, cb): FakeQueue.bound = (num, cb)
    def run(self): pass
    def unbind(self): pass

sys.modules["netfilterqueue"] = types.SimpleNamespace(NetfilterQueue=FakeQueue)
if "scapy" not in sys.modules:
    try:
        import scapy.all  # noqa: F401
    except ImportError:
        sc = types.ModuleType("scapy.all")
        sc.IP = sc.TCP = sc.send = object
        sys.modules["scapy"] = types.ModuleType("scapy")
        sys.modules["scapy.all"] = sc

COMMANDS = []
subprocess.run = lambda cmd, *a, **k: COMMANDS.append(list(cmd))

import main_ids   # noqa: E402
import module4    # noqa: E402


# ---- helpers ---------------------------------------------------------------
class FakePacket:
    def __init__(self, raw): self.raw, self.verdict = raw, None
    def get_payload(self): return self.raw
    def accept(self): self.verdict = "accept"
    def drop(self): self.verdict = "drop"


def make_packet(src, payload=b"", dport=80, flags=0x18, frag=0):
    tcp = struct.pack("!HHIIBBHHH", 40000, dport, 1, 1, 5 << 4, flags, 8192, 0, 0) + payload
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp), 1, frag, 64, 6, 0,
                     socket.inet_aton(src), socket.inet_aton("10.0.0.5"))
    return ip + tcp


def fresh():
    COMMANDS.clear()
    main_ids.detector.port_scan_tracker.clear()
    main_ids.detector.syn_tracker.clear()
    main_ids._last_cleanup = 0


def ban_commands():
    return [c for c in COMMANDS if "ipset" in c and "add" in c]


RESULTS = []
def check(name, ok):
    RESULTS.append(ok)
    print(f"  [{'PASS' if ok else 'FAIL'}] {name}")


# ---- tests -----------------------------------------------------------------
print("module4")
COMMANDS.clear()
ret = module4.blacklist_ip("203.0.113.50", timeout=600, whitelist={"127.0.0.1"})
check("blacklist_ip issues an 'ipset add' for a normal IP", len(ban_commands()) == 1)
check("blacklist_ip returns True when it bans", ret is True)
COMMANDS.clear()
module4.blacklist_ip("127.0.0.1", timeout=600, whitelist={"127.0.0.1"})
check("blacklist_ip never bans a whitelisted IP", ban_commands() == [])

print("main_ids structure")
src = open("main_ids.py").read()
check("exactly one packet_callback definition (no shadowing)", src.count("def packet_callback") == 1)
COMMANDS.clear()
main_ids.run_ids()
check("run_ids() creates the ipset and DROP rule at startup",
      any("ipset" in c and "create" in c for c in COMMANDS)
      and any("iptables" in c and "DROP" in c for c in COMMANDS))
check("run_ids() binds the callback to NFQUEUE 1", FakeQueue.bound and FakeQueue.bound[0] == 1)

print("packet pipeline")
fresh()
p = FakePacket(make_packet("203.0.113.9", b"GET /?id=1' OR '1'='1 HTTP/1.1"))
main_ids.packet_callback(p)
check("SQLi packet from unknown IP is dropped", p.verdict == "drop")
check("...and the source IP is banned via ipset", len(ban_commands()) == 1)

fresh()
p = FakePacket(make_packet("203.0.113.9", b"GET /search?q=laptops HTTP/1.1"))
main_ids.packet_callback(p)
check("benign packet is accepted", p.verdict == "accept")
check("...and nobody is banned", ban_commands() == [])

fresh()
p = FakePacket(make_packet("127.0.0.1", b"GET /?id=1' OR '1'='1"))
main_ids.packet_callback(p)
check("SQLi from a whitelisted IP is NOT banned", ban_commands() == [])

fresh()
p = FakePacket(make_packet("203.0.113.9", os.urandom(40), frag=185))
main_ids.packet_callback(p)
check("later IP fragment is accepted, not parsed as TCP", p.verdict == "accept")

fresh()
for port in range(1000, 1010):
    p = FakePacket(make_packet("198.51.100.7", b"", dport=port, flags=0x02))
    main_ids.packet_callback(p)
check("fast port scan is eventually dropped and banned", p.verdict == "drop" and ban_commands())

print("eviction")
fresh()
main_ids.detector.port_scan_tracker["192.0.2.77"].append((1.0, 80))   # long idle
main_ids.packet_callback(FakePacket(make_packet("203.0.113.9", b"GET / HTTP/1.1")))
check("idle tracker entries are evicted by the live callback",
      "192.0.2.77" not in main_ids.detector.port_scan_tracker)

failed = RESULTS.count(False)
print(f"\n{len(RESULTS) - failed}/{len(RESULTS)} passed")
sys.exit(1 if failed else 0)
