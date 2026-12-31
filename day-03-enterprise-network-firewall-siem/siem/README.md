# SIEM layer — Wazuh

- **Manager/indexer/dashboard:** `10.10.80.10` in SOC VLAN 80 (isolated, critical trust).
- **Collection:** ASA firewall, core/access switches and servers send syslog (UDP 514)
  to the manager; servers also run the Wazuh agent (`wazuh-agent-ossec.conf`).
- **Custom rules:** `wazuh_rules.xml` (IDs 100100–100105) — port scan, brute force,
  DMZ/Guest → LAN breach attempt, management-plane access, DMZ → database.
  Each rule is mapped to MITRE ATT&CK.
- **The simulator mirrors these rules** in `src/network_sim.py::detect()`, so you can
  see the same alerts the Wazuh dashboard would raise, without installing Wazuh.
- **Active response (optional):** block brute-force source at the ASA for 30 minutes
  via Wazuh active-response + firewall-drop.
