#!/usr/bin/env python3
"""Network Subnet & Security Planner.

Plan IPv4 subnets for a small network (the way you would in Cisco Packet
Tracer), check them for overlaps, and get simple security notes for each
zone. Dependency-free: Python 3.9+ standard library only.
"""
import argparse
import csv
import ipaddress
import json
import os
import sys

ZONES = ["LAN", "DMZ", "Management", "Guest", "Server", "IoT"]
DATA_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "plans.json")


def analyze(cidr):
    """Return a dict describing one IPv4 network."""
    net = ipaddress.ip_network(cidr, strict=False)
    if net.version != 4:
        raise ValueError("Only IPv4 networks are supported.")
    hosts = list(net.hosts())
    first = str(hosts[0]) if hosts else "-"
    last = str(hosts[-1]) if hosts else "-"
    usable = max(net.num_addresses - 2, 0) if net.prefixlen < 31 else net.num_addresses
    return {
        "cidr": str(net),
        "network": str(net.network_address),
        "broadcast": str(net.broadcast_address),
        "netmask": str(net.netmask),
        "wildcard": str(net.hostmask),
        "prefix": net.prefixlen,
        "total_addresses": net.num_addresses,
        "usable_hosts": usable,
        "first_host": first,
        "last_host": last,
        "is_private": net.is_private,
        "scope": "Private (RFC 1918)" if net.is_private else "Public",
    }


def split(cidr, new_prefix):
    """Split a network into equal subnets of the given prefix length."""
    net = ipaddress.ip_network(cidr, strict=False)
    if new_prefix <= net.prefixlen or new_prefix > 30:
        raise ValueError(
            f"New prefix must be between /{net.prefixlen + 1} and /30.")
    return [analyze(str(s)) for s in net.subnets(new_prefix=new_prefix)]


def security_notes(cidr, zone):
    """Simple, practical security notes for a planned subnet."""
    info = analyze(cidr)
    notes = []
    if not info["is_private"]:
        notes.append(("high", "Public address space: put a firewall in front "
                              "of this subnet and document every exposed service."))
    if info["prefix"] < 16:
        notes.append(("high", "Very large broadcast domain: split it into "
                              "smaller subnets to limit broadcast storms and lateral movement."))
    elif info["prefix"] < 24:
        notes.append(("medium", "Large subnet: consider /24 or smaller per "
                                "department for easier firewall rules."))
    if zone == "Guest" and info["is_private"]:
        notes.append(("medium", "Guest zone must be isolated: allow internet "
                                "only, block traffic to LAN and Management."))
    if zone == "Management":
        notes.append(("medium", "Management zone: allow only admin hosts, "
                                "enable SSH (not Telnet) and log all access."))
    if zone == "DMZ":
        notes.append(("medium", "DMZ: no direct inbound access from DMZ to LAN; "
                                "allow only the specific ports the servers need."))
    if zone == "IoT":
        notes.append(("medium", "IoT zone: block device-to-device traffic and "
                                "give devices no route to LAN or Management."))
    if not notes:
        notes.append(("low", "Size and scope look reasonable. Apply least-"
                             "privilege ACLs between zones and document the gateway."))
    return notes


def overlaps(cidr_a, cidr_b):
    a = ipaddress.ip_network(cidr_a, strict=False)
    b = ipaddress.ip_network(cidr_b, strict=False)
    return a.overlaps(b)


# ---- saved plans -----------------------------------------------------------
def load_plans(path=DATA_FILE):
    if not os.path.exists(path):
        return []
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def save_plans(plans, path=DATA_FILE):
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(plans, fh, indent=2)


def add_plan(name, cidr, zone, purpose="", path=DATA_FILE):
    if zone not in ZONES:
        raise ValueError(f"Zone must be one of: {', '.join(ZONES)}")
    info = analyze(cidr)  # validates the CIDR
    plans = load_plans(path)
    clash = [p["name"] for p in plans if overlaps(p["cidr"], info["cidr"])]
    plan = {"id": (max([p["id"] for p in plans], default=0) + 1),
            "name": name, "cidr": info["cidr"], "zone": zone,
            "purpose": purpose, "usable_hosts": info["usable_hosts"],
            "scope": info["scope"], "overlaps_with": clash}
    plans.append(plan)
    save_plans(plans, path)
    return plan


def delete_plan(plan_id, path=DATA_FILE):
    plans = load_plans(path)
    kept = [p for p in plans if p["id"] != plan_id]
    if len(kept) == len(plans):
        return False
    save_plans(kept, path)
    return True


def export_csv(path=DATA_FILE, out="plans.csv"):
    plans = load_plans(path)
    with open(out, "w", newline="", encoding="utf-8") as fh:
        writer = csv.writer(fh)
        writer.writerow(["id", "name", "cidr", "zone", "purpose",
                         "usable_hosts", "scope", "overlaps_with"])
        for p in plans:
            writer.writerow([p["id"], p["name"], p["cidr"], p["zone"],
                             p["purpose"], p["usable_hosts"], p["scope"],
                             "; ".join(p["overlaps_with"])])
    return out


# ---- CLI -------------------------------------------------------------------
def print_analysis(info):
    for key in ("cidr", "network", "broadcast", "netmask", "wildcard",
                "total_addresses", "usable_hosts", "first_host", "last_host",
                "scope"):
        print(f"{key:>16}: {info[key]}")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("analyze", help="describe one CIDR")
    p.add_argument("cidr")
    p.add_argument("--zone", default="LAN", choices=ZONES)

    p = sub.add_parser("split", help="split a network into equal subnets")
    p.add_argument("cidr")
    p.add_argument("new_prefix", type=int)

    p = sub.add_parser("add", help="save a subnet plan")
    p.add_argument("name"); p.add_argument("cidr")
    p.add_argument("--zone", default="LAN", choices=ZONES)
    p.add_argument("--purpose", default="")

    sub.add_parser("list", help="list saved plans")

    p = sub.add_parser("delete", help="delete a saved plan by id")
    p.add_argument("id", type=int)

    p = sub.add_parser("export", help="export saved plans to CSV")
    p.add_argument("--out", default="plans.csv")

    args = parser.parse_args(argv)
    try:
        if args.cmd == "analyze":
            print_analysis(analyze(args.cidr))
            print("\nSecurity notes:")
            for level, note in security_notes(args.cidr, args.zone):
                print(f"  [{level.upper()}] {note}")
        elif args.cmd == "split":
            for s in split(args.cidr, args.new_prefix):
                print(f"{s['cidr']:<18} hosts {s['first_host']} - "
                      f"{s['last_host']}  ({s['usable_hosts']} usable)")
        elif args.cmd == "add":
            plan = add_plan(args.name, args.cidr, args.zone, args.purpose)
            print(f"Saved plan #{plan['id']}: {plan['name']} {plan['cidr']} "
                  f"[{plan['zone']}]")
            if plan["overlaps_with"]:
                print("WARNING: overlaps with " + ", ".join(plan["overlaps_with"]))
        elif args.cmd == "list":
            plans = load_plans()
            if not plans:
                print("No plans saved yet. Add one with: add <name> <cidr>")
            for p in plans:
                warn = "  OVERLAP!" if p["overlaps_with"] else ""
                print(f"#{p['id']} {p['name']:<20} {p['cidr']:<18} "
                      f"{p['zone']:<12} {p['usable_hosts']} hosts{warn}")
        elif args.cmd == "delete":
            print("Deleted." if delete_plan(args.id) else "No plan with that id.")
        elif args.cmd == "export":
            print(f"Exported to {export_csv(out=args.out)}")
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
