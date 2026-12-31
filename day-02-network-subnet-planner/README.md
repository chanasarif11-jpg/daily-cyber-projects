# Day 02 — Network Subnet & Security Planner

**Area:** Network Security · Computer Networks (subnetting, zones, ACL thinking)

A fully working tool to plan IPv4 subnets the way you would design them in
Cisco Packet Tracer: assign each subnet to a security zone (LAN, DMZ,
Management, Guest, Server, IoT), spot overlapping subnets before they break
your network, split a network into smaller subnets, and get practical
security notes for each zone.

No dependencies — Python 3.9+ standard library only.

## Run the GUI (recommended)

```bash
python3 gui.py
```

Then open <http://127.0.0.1:8002>. The GUI has dashboard cards (plans, total
usable hosts, zones used, overlap warnings), a subnet calculator, an
add-plan form, live search and zone filter, delete, and CSV export. Five
example plans are loaded on first run.

## Run the CLI

```bash
python3 subnet_planner.py analyze 192.168.10.0/24 --zone LAN
python3 subnet_planner.py split 192.168.1.0/24 26
python3 subnet_planner.py add "Guest Wi-Fi" 192.168.50.0/24 --zone Guest --purpose "Visitors"
python3 subnet_planner.py list
python3 subnet_planner.py delete 3
python3 subnet_planner.py export --out plans.csv
```

## Example output

```text
$ python3 subnet_planner.py analyze 192.168.10.0/24 --zone LAN
            cidr: 192.168.10.0/24
         network: 192.168.10.0
       broadcast: 192.168.10.255
         netmask: 255.255.255.0
        wildcard: 0.0.0.255
 total_addresses: 256
    usable_hosts: 254
      first_host: 192.168.10.1
       last_host: 192.168.10.254
           scope: Private (RFC 1918)

Security notes:
  [LOW] Size and scope look reasonable. Apply least-privilege ACLs between zones and document the gateway.
```

```text
$ python3 subnet_planner.py split 192.168.1.0/24 26
192.168.1.0/26     hosts 192.168.1.1 - 192.168.1.62  (62 usable)
192.168.1.64/26    hosts 192.168.1.65 - 192.168.1.126  (62 usable)
192.168.1.128/26   hosts 192.168.1.129 - 192.168.1.190  (62 usable)
192.168.1.192/26   hosts 192.168.1.193 - 192.168.1.254  (62 usable)
```

## Tests

```bash
python3 -m unittest discover -s tests -v
```

10 tests cover subnet maths, splitting, overlap detection, security notes,
and add/delete of saved plans.

## Skills shown

- IPv4 subnetting: network/broadcast addresses, netmask and wildcard mask
  (for ACLs), usable host ranges, RFC 1918 private space
- Network segmentation by security zone (LAN / DMZ / Management / Guest)
- Overlap checking to avoid addressing conflicts
- Python CLI + web GUI with JSON storage and CSV export
