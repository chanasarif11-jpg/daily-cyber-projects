#!/usr/bin/env python3
"""Web GUI for the Network Subnet & Security Planner.

Run:  python3 gui.py        then open http://127.0.0.1:8002
Standard library only.
"""
import html
import json
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlparse

import subnet_planner as sp

PORT = 8002
SEED = [
    ("Staff LAN", "192.168.10.0/24", "LAN", "Office workstations"),
    ("Servers", "192.168.20.0/24", "Server", "File and print servers"),
    ("Web DMZ", "192.168.30.0/28", "DMZ", "Public web server"),
    ("Management", "192.168.40.0/28", "Management", "Switches and routers"),
    ("Guest Wi-Fi", "192.168.50.0/24", "Guest", "Visitors, internet only"),
]

CSS = """
*{box-sizing:border-box}body{margin:0;font-family:Segoe UI,Arial,sans-serif;
background:#eef2f7;color:#12233f}
header{background:linear-gradient(120deg,#0b2340,#0f766e);color:#fff;
padding:28px 36px}header h1{margin:0;font-size:28px}
header p{margin:6px 0 0;opacity:.9}
main{max-width:1100px;margin:24px auto;padding:0 20px 40px}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));
gap:16px;margin-bottom:20px}
.card{background:#fff;border-radius:14px;padding:18px;
box-shadow:0 4px 14px rgba(11,35,64,.10);transition:transform .15s}
.card:hover{transform:translateY(-3px)}
.card .num{font-size:32px;font-weight:700;color:#0b2340}
.card .lbl{color:#5b6b82;font-size:14px}
.panel{background:#fff;border-radius:14px;padding:20px;margin-bottom:20px;
box-shadow:0 4px 14px rgba(11,35,64,.10)}
h2{margin:0 0 14px;font-size:19px;color:#0b2340}
form.row{display:flex;flex-wrap:wrap;gap:10px}
input,select{padding:10px 12px;border:1px solid #cfd9e6;border-radius:9px;
font-size:14px}input:focus,select:focus{outline:2px solid #14b8a6}
button{background:linear-gradient(120deg,#123a6d,#0f766e);color:#fff;border:0;
padding:10px 18px;border-radius:9px;font-size:14px;cursor:pointer}
button:hover{opacity:.92}
table{width:100%;border-collapse:collapse;font-size:14px}
th{text-align:left;color:#5b6b82;padding:8px;border-bottom:2px solid #e7edf4}
td{padding:9px 8px;border-bottom:1px solid #eef2f7}
tr:hover td{background:#fbfdff}
.badge{padding:3px 10px;border-radius:20px;font-size:12px;font-weight:600}
.zone-LAN{background:#e8f4f4;color:#0f766e}
.zone-DMZ{background:#fde8e5;color:#b42318}
.zone-Management{background:#fef0e0;color:#b54708}
.zone-Guest{background:#fff3bf;color:#8a6d00}
.zone-Server{background:#dcfae6;color:#067647}
.zone-IoT{background:#e7edf4;color:#40536e}
.warn{color:#b42318;font-weight:700}
.del{background:#b42318;padding:6px 12px}
a.btn{display:inline-block;background:linear-gradient(120deg,#123a6d,#0f766e);
color:#fff;text-decoration:none;padding:10px 18px;border-radius:9px;font-size:14px}
.msg{background:#dcfae6;color:#067647;padding:12px 16px;border-radius:10px;
margin-bottom:16px}.err{background:#fde8e5;color:#b42318}
.calc{background:#eef6f6;border-radius:10px;padding:14px;font-size:14px;
margin-top:14px;line-height:1.7}
"""


def esc(value):
    return html.escape(str(value))


def render(query, message="", error=""):
    plans = sp.load_plans()
    search = query.get("q", [""])[0].lower()
    zone = query.get("zone", [""])[0]
    shown = [p for p in plans
             if (not zone or p["zone"] == zone)
             and (search in p["name"].lower() or search in p["cidr"]
                  or search in p["purpose"].lower())]
    total_hosts = sum(p["usable_hosts"] for p in plans)
    warnings = sum(1 for p in plans if p["overlaps_with"])
    zones_used = len({p["zone"] for p in plans})

    calc_html = ""
    calc = query.get("calc", [""])[0]
    if calc:
        try:
            info = sp.analyze(calc)
            notes = "".join(
                f"<div>[{esc(level.upper())}] {esc(note)}</div>"
                for level, note in sp.security_notes(calc, "LAN"))
            calc_html = (f'<div class="calc"><b>{esc(info["cidr"])}</b> · '
                         f'network {esc(info["network"])} · broadcast '
                         f'{esc(info["broadcast"])} · netmask '
                         f'{esc(info["netmask"])} · wildcard '
                         f'{esc(info["wildcard"])}<br>Usable hosts: '
                         f'<b>{info["usable_hosts"]}</b> '
                         f'({esc(info["first_host"])} – {esc(info["last_host"])})'
                         f' · {esc(info["scope"])}{notes}</div>')
        except ValueError as exc:
            calc_html = f'<div class="calc err">{esc(exc)}</div>'

    zone_options = "".join(
        f'<option {"selected" if zone == z else ""}>{z}</option>'
        for z in sp.ZONES)
    rows = "".join(
        f"<tr><td>{p['id']}</td><td><b>{esc(p['name'])}</b></td>"
        f"<td>{esc(p['cidr'])}</td>"
        f"<td><span class='badge zone-{esc(p['zone'])}'>{esc(p['zone'])}</span></td>"
        f"<td>{esc(p['purpose'])}</td><td>{p['usable_hosts']}</td>"
        f"<td>{esc(p['scope'])}</td>"
        f"<td class='warn'>{'OVERLAP: ' + esc(', '.join(p['overlaps_with'])) if p['overlaps_with'] else ''}</td>"
        f"<td><form method='post' action='/delete'>"
        f"<input type='hidden' name='id' value='{p['id']}'>"
        f"<button class='del'>Delete</button></form></td></tr>"
        for p in shown) or "<tr><td colspan='9'>No plans match.</td></tr>"

    banner = ""
    if message:
        banner = f'<div class="msg">{esc(message)}</div>'
    if error:
        banner = f'<div class="msg err">{esc(error)}</div>'

    return f"""<!DOCTYPE html><html><head><meta charset="utf-8">
<title>Network Subnet &amp; Security Planner</title><style>{CSS}</style></head>
<body><header><h1>Network Subnet &amp; Security Planner</h1>
<p>Plan subnets by security zone, spot overlaps, and check any CIDR.</p></header>
<main>{banner}
<div class="cards">
<div class="card"><div class="num">{len(plans)}</div><div class="lbl">Subnet plans</div></div>
<div class="card"><div class="num">{total_hosts}</div><div class="lbl">Total usable hosts</div></div>
<div class="card"><div class="num">{zones_used}</div><div class="lbl">Security zones used</div></div>
<div class="card"><div class="num">{warnings}</div><div class="lbl">Overlap warnings</div></div>
</div>

<div class="panel"><h2>Subnet calculator</h2>
<form class="row" method="get" action="/">
<input name="calc" placeholder="e.g. 192.168.10.0/24" value="{esc(calc)}" required>
<button>Calculate</button></form>{calc_html}</div>

<div class="panel"><h2>Add a subnet plan</h2>
<form class="row" method="post" action="/add">
<input name="name" placeholder="Name" required>
<input name="cidr" placeholder="CIDR e.g. 10.0.5.0/24" required>
<select name="zone">{zone_options}</select>
<input name="purpose" placeholder="Purpose">
<button>Add plan</button></form></div>

<div class="panel"><h2>Saved plans</h2>
<form class="row" method="get" action="/" style="margin-bottom:14px">
<input name="q" placeholder="Search name, CIDR, purpose" value="{esc(search)}">
<select name="zone"><option value="">All zones</option>{zone_options}</select>
<button>Search / filter</button>
<a class="btn" href="/export">Export CSV</a></form>
<table><tr><th>#</th><th>Name</th><th>CIDR</th><th>Zone</th><th>Purpose</th>
<th>Hosts</th><th>Scope</th><th>Warning</th><th></th></tr>{rows}</table>
</div></main></body></html>"""


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        parsed = urlparse(self.path)
        query = parse_qs(parsed.query)
        if parsed.path == "/export":
            sp.export_csv(out="plans.csv")
            with open("plans.csv", "rb") as fh:
                body = fh.read()
            self.send_response(200)
            self.send_header("Content-Type", "text/csv")
            self.send_header("Content-Disposition",
                             "attachment; filename=plans.csv")
            self.end_headers()
            self.wfile.write(body)
            return
        self.reply(render(query))

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        form = parse_qs(self.rfile.read(length).decode())
        get = lambda k: form.get(k, [""])[0].strip()
        try:
            if self.path == "/add":
                plan = sp.add_plan(get("name"), get("cidr"), get("zone"),
                                   get("purpose"))
                msg = f"Added {plan['name']} ({plan['cidr']})."
                if plan["overlaps_with"]:
                    msg += " Warning: overlaps with " + ", ".join(
                        plan["overlaps_with"]) + "."
                self.reply(render({}, message=msg))
            elif self.path == "/delete":
                sp.delete_plan(int(get("id")))
                self.reply(render({}, message="Plan deleted."))
            else:
                self.send_error(404)
        except ValueError as exc:
            self.reply(render({}, error=str(exc)))

    def reply(self, page):
        body = page.encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


def seed_if_empty():
    if not sp.load_plans():
        for name, cidr, zone, purpose in SEED:
            sp.add_plan(name, cidr, zone, purpose)


if __name__ == "__main__":
    seed_if_empty()
    print(f"GUI running at http://127.0.0.1:{PORT}  (Ctrl+C to stop)")
    HTTPServer(("127.0.0.1", PORT), Handler).serve_forever()
