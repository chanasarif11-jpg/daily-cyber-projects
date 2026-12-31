# Packet Tracer Build Guide — Nexora Technologies

Build this exact topology in Cisco Packet Tracer, then paste the configs from `../configs/`.

## Devices to add

| Device | Packet Tracer model | Role |
|---|---|---|
| ASA-FW | ASA 5506-X | Perimeter firewall, NAT, DMZ |
| CORE-SW1 | Catalyst 3650 | Inter-VLAN routing, DHCP, trunks |
| ACCESS-SW-FLOOR1/2 | Catalyst 2960 | Department PCs, port security |
| DMZ-WEB | Server | Public website 10.10.60.10 |
| APP-SERVER | Server | Intranet/app 10.10.50.10 |
| DB-SERVER | Server | Database 10.10.50.20 |
| DNS-SERVER | Server | 10.10.50.53 |
| WAZUH-MANAGER | Server | SIEM 10.10.80.10 (SOC VLAN) |
| PCs | PC-PT | IT, HR, Finance, Sales, Admin (Mgmt), SOC analyst |
| GUEST-AP | Access Point | Guest WiFi VLAN 70 |
| Internet | Cloud / router | Outside 203.0.113.0/29 |

## Cabling

Internet → ASA outside · ASA dmz → DMZ-WEB · ASA inside → CORE-SW1 ·
CORE-SW1 → ACCESS switches (trunks) · CORE-SW1 → Servers / SOC / Management.

## Addressing (all /24, gateway .1 on core, ASA guards DMZ/Internet)

IT VLAN10 10.10.10.0 · HR VLAN20 10.10.20.0 · Finance VLAN30 10.10.30.0 ·
Sales VLAN40 10.10.40.0 · Servers VLAN50 10.10.50.0 · DMZ VLAN60 10.10.60.0 ·
Guest VLAN70 10.10.70.0 · SOC VLAN80 10.10.80.0 · Management VLAN99 10.10.99.0

## Steps

1. Create VLANs and SVIs on CORE-SW1 (`configs/core-switch.cfg`), enable DHCP pools.
2. Configure access ports per department (`configs/access-switch.cfg`), enable port security.
3. Configure ASA interfaces, NAT and ACLs (`configs/asa-firewall.cfg`).
4. Set static IPs: DMZ-WEB .60.10, APP .50.10, DB .50.20, DNS .50.53, Wazuh .80.10.
5. Point every device's syslog to **10.10.80.10** (already in the configs).
6. Verify in Packet Tracer simulation mode:
   - Sales PC → APP-SERVER HTTPS ✅ allowed
   - Guest laptop → Finance PC ❌ denied (firewall + VLAN isolation)
   - Internet PC → DMZ-WEB HTTPS ✅, SSH ❌ denied
   - DMZ-WEB → DB-SERVER ❌ denied (only app tier 8443 allowed)
7. In a real lab, install Wazuh manager on 10.10.80.10, add `siem/wazuh_rules.xml`,
   install agents on servers (`siem/wazuh-agent-ossec.conf`), and watch the dashboard.
   The included Python simulator + GUI reproduce the same firewall decisions and
   SIEM alerts so you can demo it anywhere.
