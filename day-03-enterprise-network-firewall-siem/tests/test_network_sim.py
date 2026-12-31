import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from network_sim import Firewall, zone_of, run_scenario, detect

def test_zones():
    assert zone_of("10.10.30.12") == "LAN-FINANCE"
    assert zone_of("10.10.60.10") == "DMZ"
    assert zone_of("8.8.8.8") == "INTERNET"

def test_internet_only_reaches_dmz_web():
    fw = Firewall()
    assert fw.evaluate("203.0.113.5", "10.10.60.10", "TCP", 443).action == "allow"
    assert fw.evaluate("203.0.113.5", "10.10.60.10", "TCP", 22).action == "deny"
    assert fw.evaluate("203.0.113.5", "10.10.30.12", "TCP", 443).action == "deny"

def test_dmz_cannot_reach_lan_or_db():
    fw = Firewall()
    assert fw.evaluate("10.10.60.10", "10.10.30.12", "TCP", 445).action == "deny"
    assert fw.evaluate("10.10.60.10", "10.10.50.20", "TCP", 5432).action == "deny"
    assert fw.evaluate("10.10.60.10", "10.10.50.10", "TCP", 8443).action == "allow"

def test_guest_isolated():
    fw = Firewall()
    assert fw.evaluate("10.10.70.33", "142.250.72.14", "TCP", 443).action == "allow"
    assert fw.evaluate("10.10.70.33", "10.10.99.5", "TCP", 22).action == "deny"

def test_siem_detects_scan_and_bruteforce():
    fw = Firewall()
    run_scenario("attacker-scan", fw)
    run_scenario("brute-force", fw)
    ids = {a.rule_id for a in detect(fw.events)}
    assert "100101" in ids and "100102" in ids

def test_siem_detects_lateral_movement():
    fw = Firewall()
    run_scenario("lateral-movement", fw)
    ids = {a.rule_id for a in detect(fw.events)}
    assert "100103" in ids and "100104" in ids

def test_normal_business_no_high_alerts():
    fw = Firewall()
    run_scenario("normal-business", fw)
    assert all(a.level < 10 for a in detect(fw.events))
