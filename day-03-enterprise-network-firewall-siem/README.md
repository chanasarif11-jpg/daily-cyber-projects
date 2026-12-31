# Day 03 — Enterprise Network Architecture + Firewall + Wazuh SIEM

A full advanced project: the complete network architecture of a fictional
organisation (**Nexora Technologies**), designed for **Cisco Packet Tracer**,
protected by a **Cisco ASA firewall policy**, and monitored through a
**Wazuh SIEM** in an isolated SOC VLAN.

Because Packet Tracer and Wazuh cannot run everywhere, the project also ships a
working **Python simulation engine + advanced GUI** that reproduces the exact
firewall decisions and Wazuh-style detection alerts — so the whole design can be
demoed and tested anywhere.

## Architecture

```mermaid
flowchart TB
    Internet --> ASA[ASA Firewall<br/>NAT + ACL policy]
    ASA --> DMZ[DMZ VLAN 60<br/>Web server 10.10.60.10]
    ASA --> CORE[Core Switch<br/>Inter-VLAN routing + DHCP]
    CORE --> IT[IT VLAN 10]
    CORE --> HR[HR VLAN 20]
    CORE --> FIN[Finance VLAN 30]
    CORE --> SALES[Sales VLAN 40]
    CORE --> SRV[Servers VLAN 50<br/>App · DB · DNS]
    CORE --> GUEST[Guest WiFi VLAN 70<br/>Internet only]
    CORE --> MGMT[Management VLAN 99]
    CORE --> SOC[SOC VLAN 80<br/>Wazuh Manager 10.10.80.10]
    ASA -. syslog .-> SOC
    CORE -. syslog .-> SOC
    SRV -. Wazuh agent .-> SOC
```

| Zone | VLAN | Network | Trust |
|---|---|---|---|
| IT | 10 | 10.10.10.0/24 | High |
| HR | 20 | 10.10.20.0/24 | Medium |
| Finance | 30 | 10.10.30.0/24 | High |
| Sales | 40 | 10.10.40.0/24 | Medium |
| Servers | 50 | 10.10.50.0/24 | High |
| DMZ | 60 | 10.10.60.0/24 | Low |
| Guest WiFi | 70 | 10.10.70.0/24 | Untrusted |
| SOC (Wazuh) | 80 | 10.10.80.0/24 | Critical |
| Management | 99 | 10.10.99.0/24 | Critical |

## Packet Tracer file

**`nexora-enterprise-network.pkt`** — open this directly in Cisco Packet Tracer. It contains all 16 devices (Internet cloud, ASA firewall, core + 2 access switches, DMZ web, app/DB servers, Wazuh manager, department PCs, guest AP/laptop), 14 cables, IOS/ASA configs and IP addressing.

## What's inside

- `docs/packet-tracer-build-guide.md` — step-by-step Packet Tracer topology, devices, cabling, addressing and verification tests
- `configs/` — ready-to-paste Cisco configs: core switch (VLANs, SVIs, DHCP, trunks, port security, syslog), access switches, ASA firewall (interfaces, NAT, ACLs, logging to Wazuh)
- `firewall/firewall_rules.json` — the 15-rule first-match policy with implicit deny (mirrors the ASA ACLs)
- `siem/` — Wazuh custom rules (`wazuh_rules.xml`, IDs 100100–100105, MITRE ATT&CK mapped), agent config, SIEM design notes
- `src/network_sim.py` — simulation engine: zone lookup, firewall evaluation, syslog generation, traffic scenarios, Wazuh-style correlation detections
- `gui.py` — advanced dashboard GUI: architecture zones, firewall packet tester, scenario runner, SIEM alerts, event log, full ruleset
- `tests/` — 7 automated tests (segmentation, DMZ isolation, guest isolation, scan/brute-force/lateral-movement detection)

## Firewall policy highlights

- Internet → DMZ web HTTPS only; everything else inbound denied and logged
- DMZ → app tier API (8443) only; DMZ can never initiate into LAN or database
- Guest WiFi → internet only, fully isolated from internal zones
- Finance → database; departments → intranet; DNS allowed
- Management plane reachable only from Management VLAN
- Every allow/deny is sent as syslog to the Wazuh manager in the SOC

## SIEM detections (Wazuh rules 100101–100105)

Port scan (T1046) · SSH/RDP brute force (T1110) · DMZ/Guest → LAN breach
attempt (T1021) · management-plane access (T1078) · DMZ → database (T1190)

## Run it

```bash
python3 src/network_sim.py     # run all traffic scenarios + SIEM alerts
python3 gui.py                 # GUI at http://127.0.0.1:8003
python3 -m pytest -q           # tests
```

Example output:

```text
DENY TCP DMZ/10.10.60.10 -> LAN-FINANCE/10.10.30.12:445 rule=DENY-DMZ-TO-LAN
[100103] level 12 Untrusted zone attempted internal access | T1021 | src=10.10.60.10
```

## Skills shown

Network architecture · Cisco Packet Tracer · VLANs & inter-VLAN routing ·
Cisco ASA firewall policy · NAT · network segmentation · Wazuh SIEM ·
syslog collection · MITRE ATT&CK · Python simulation & GUI
