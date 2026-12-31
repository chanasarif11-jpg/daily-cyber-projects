"""Enterprise network firewall + SIEM simulation engine.

Models the Nexora Technologies network: zones/VLANs, a stateful-style
first-match firewall ruleset, traffic scenarios, syslog generation and
Wazuh-style detection rules (correlation over the generated events).
Pure standard library.
"""
import ipaddress, json
from collections import Counter, defaultdict
from dataclasses import dataclass, field, asdict
from datetime import datetime, timedelta
from pathlib import Path

BASE = Path(__file__).resolve().parents[1]

ZONES = {
    "LAN-IT":       {"vlan": 10, "network": "10.10.10.0/24", "gateway": "10.10.10.1", "trust": "high"},
    "LAN-HR":       {"vlan": 20, "network": "10.10.20.0/24", "gateway": "10.10.20.1", "trust": "medium"},
    "LAN-FINANCE":  {"vlan": 30, "network": "10.10.30.0/24", "gateway": "10.10.30.1", "trust": "high"},
    "LAN-SALES":    {"vlan": 40, "network": "10.10.40.0/24", "gateway": "10.10.40.1", "trust": "medium"},
    "SERVERS":      {"vlan": 50, "network": "10.10.50.0/24", "gateway": "10.10.50.1", "trust": "high"},
    "DMZ":          {"vlan": 60, "network": "10.10.60.0/24", "gateway": "10.10.60.1", "trust": "low"},
    "GUEST-WIFI":   {"vlan": 70, "network": "10.10.70.0/24", "gateway": "10.10.70.1", "trust": "untrusted"},
    "MANAGEMENT":   {"vlan": 99, "network": "10.10.99.0/24", "gateway": "10.10.99.1", "trust": "critical"},
    "SOC":          {"vlan": 80, "network": "10.10.80.0/24", "gateway": "10.10.80.1", "trust": "critical"},
    "INTERNET":     {"vlan": None, "network": "0.0.0.0/0", "gateway": None, "trust": "untrusted"},
}

def zone_of(ip):
    addr = ipaddress.ip_address(ip)
    for name, z in ZONES.items():
        if name == "INTERNET":
            continue
        if addr in ipaddress.ip_network(z["network"]):
            return name
    return "INTERNET"

@dataclass
class Rule:
    id: int; name: str; src_zone: str; dst_zone: str; protocol: str
    dst_port: object; action: str; log: bool = True; description: str = ""

    def matches(self, src_zone, dst_zone, protocol, dst_port):
        if self.src_zone not in ("ANY", src_zone): return False
        if self.dst_zone not in ("ANY", dst_zone): return False
        if self.protocol not in ("ANY", protocol.upper()): return False
        if self.dst_port != "ANY" and int(self.dst_port) != int(dst_port): return False
        return True

def load_rules(path=None):
    path = Path(path) if path else BASE / "firewall" / "firewall_rules.json"
    return [Rule(**r) for r in json.loads(path.read_text())["rules"]]

@dataclass
class Event:
    time: str; src_ip: str; dst_ip: str; src_zone: str; dst_zone: str
    protocol: str; dst_port: int; action: str; rule: str; message: str

    def syslog(self):
        return (f"{self.time} ASA-FW %ASA-6-302013: {self.action.upper()} {self.protocol} "
                f"{self.src_zone}/{self.src_ip} -> {self.dst_zone}/{self.dst_ip}:{self.dst_port} "
                f"rule={self.rule}")

class Firewall:
    """First-match ruleset with implicit deny, like a Cisco ASA ACL."""
    def __init__(self, rules=None):
        self.rules = rules or load_rules()
        self.events = []

    def evaluate(self, src_ip, dst_ip, protocol="TCP", dst_port=443, when=None):
        src_zone, dst_zone = zone_of(src_ip), zone_of(dst_ip)
        when = when or datetime(2026, 12, 31, 9, 0, 0)
        for rule in self.rules:
            if rule.matches(src_zone, dst_zone, protocol, dst_port):
                ev = Event(when.isoformat(timespec="seconds"), src_ip, dst_ip, src_zone,
                           dst_zone, protocol.upper(), int(dst_port), rule.action, rule.name,
                           rule.description)
                self.events.append(ev)
                return ev
        ev = Event(when.isoformat(timespec="seconds"), src_ip, dst_ip, src_zone, dst_zone,
                   protocol.upper(), int(dst_port), "deny", "IMPLICIT-DENY",
                   "No rule matched; default deny")
        self.events.append(ev)
        return ev

# ---------------- SIEM detection (Wazuh-style correlation) ----------------

@dataclass
class Alert:
    rule_id: str; level: int; title: str; mitre: str; src_ip: str
    count: int; first_seen: str; description: str

def detect(events):
    """Correlate firewall events into SIEM alerts, mirroring siem/wazuh_rules.xml."""
    alerts = []
    denied = [e for e in events if e.action == "deny"]
    # 100101: port scan - one source denied on >=5 distinct ports
    ports_by_src = defaultdict(set)
    for e in denied: ports_by_src[e.src_ip].add(e.dst_port)
    for src, ports in ports_by_src.items():
        if len(ports) >= 5:
            alerts.append(Alert("100101", 10, "Possible port scan detected",
                                "T1046 Network Service Discovery", src, len(ports),
                                min(e.time for e in denied if e.src_ip == src),
                                f"{src} was denied on {len(ports)} distinct ports"))
    # 100102: brute force - >=5 denied SSH/RDP attempts from one source
    bf = Counter(e.src_ip for e in denied if e.dst_port in (22, 3389))
    for src, n in bf.items():
        if n >= 5:
            alerts.append(Alert("100102", 12, "Brute-force attempt on remote access",
                                "T1110 Brute Force", src, n,
                                min(e.time for e in denied if e.src_ip == src),
                                f"{n} denied SSH/RDP attempts from {src}"))
    # 100103: DMZ / Guest trying to reach internal LAN (segmentation breach attempt)
    for e in denied:
        if e.src_zone in ("DMZ", "GUEST-WIFI") and e.dst_zone.startswith("LAN"):
            alerts.append(Alert("100103", 12, "Untrusted zone attempted internal access",
                                "T1021 Remote Services / lateral movement", e.src_ip, 1, e.time,
                                f"{e.src_zone} {e.src_ip} -> {e.dst_zone} {e.dst_ip}:{e.dst_port} denied"))
    # 100104: management plane access from non-management zone
    for e in denied:
        if e.dst_zone == "MANAGEMENT" and e.dst_port in (22, 443, 161):
            alerts.append(Alert("100104", 13, "Unauthorised management-plane access attempt",
                                "T1078 Valid Accounts", e.src_ip, 1, e.time,
                                f"{e.src_ip} tried {e.dst_ip}:{e.dst_port} in MANAGEMENT"))
    # 100105: allowed DMZ -> database (should never happen; rule error if seen)
    for e in events:
        if e.action == "allow" and e.src_zone == "DMZ" and e.dst_port in (3306, 5432, 1433):
            alerts.append(Alert("100105", 14, "DMZ allowed directly to database",
                                "T1190 Exploit Public-Facing Application", e.src_ip, 1, e.time,
                                "Firewall rule review required"))
    return sorted(alerts, key=lambda a: -a.level)

SCENARIOS = {
    "normal-business": [
        ("10.10.40.25", "10.10.50.10", "TCP", 443),   # Sales -> intranet server
        ("10.10.20.15", "8.8.8.8", "UDP", 53),        # HR -> DNS
        ("10.10.30.12", "10.10.50.20", "TCP", 5432),  # Finance -> DB app tier ok? (servers)
        ("10.10.70.33", "142.250.72.14", "TCP", 443), # Guest -> internet
    ],
    "attacker-scan": [("203.0.113.66", "10.10.60.10", "TCP", p) for p in (21, 22, 23, 80, 443, 3306, 3389, 8080)],
    "brute-force": [("203.0.113.99", "10.10.60.10", "TCP", 22)] * 6,
    "lateral-movement": [
        ("10.10.60.10", "10.10.30.12", "TCP", 445),   # compromised DMZ web -> Finance
        ("10.10.60.10", "10.10.50.20", "TCP", 5432),  # DMZ -> database
        ("10.10.70.33", "10.10.99.5", "TCP", 22),     # Guest -> management
    ],
}

def run_scenario(name, firewall=None):
    fw = firewall or Firewall()
    start = datetime(2026, 12, 31, 9, 0, 0)
    results = []
    for i, (src, dst, proto, port) in enumerate(SCENARIOS[name]):
        results.append(fw.evaluate(src, dst, proto, port, start + timedelta(seconds=7 * i)))
    return results, detect(fw.events)

if __name__ == "__main__":
    import sys
    fw = Firewall()
    for name in SCENARIOS:
        events, alerts = run_scenario(name, fw)
        print(f"\n=== Scenario: {name} ===")
        for e in events: print(" ", e.syslog())
    print("\n=== SIEM alerts (Wazuh-style) ===")
    for a in detect(fw.events):
        print(f"  [{a.rule_id}] level {a.level} {a.title} | {a.mitre} | src={a.src_ip} count={a.count}")
