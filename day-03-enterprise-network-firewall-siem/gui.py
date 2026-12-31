#!/usr/bin/env python3
"""Advanced GUI: enterprise network architecture, firewall tester + SIEM dashboard.
Run: python3 gui.py  ->  http://127.0.0.1:8003
"""
import html, sys
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.parse import parse_qs
sys.path.insert(0, str(Path(__file__).parent / "src"))
from network_sim import ZONES, Firewall, SCENARIOS, detect, load_rules, run_scenario

PORT = 8003
FW = Firewall()
# seed with all scenarios so the SIEM dashboard is alive on first open
for _name in SCENARIOS:
    run_scenario(_name, FW)

CSS = """
*{box-sizing:border-box}body{margin:0;font-family:'Segoe UI',Arial,sans-serif;background:linear-gradient(135deg,#eef2f7,#e8f4f4);color:#12233f}
header{background:linear-gradient(90deg,#0a1f3a,#123a6d 60%,#0f766e);color:#fff;padding:32px 40px;box-shadow:0 6px 24px rgba(10,31,58,.35)}
header h1{margin:0;font-size:32px}header p{margin:6px 0 0;opacity:.9}
main{max-width:1180px;margin:-24px auto 40px;padding:0 20px}
.stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:16px;margin-bottom:20px}
.stat{background:#fff;border-radius:16px;padding:20px;box-shadow:0 8px 24px rgba(18,35,63,.12);border-top:6px solid #123a6d}
.stat b{font-size:32px;display:block}.stat span{color:#5b6b82;font-weight:600}
.card{background:rgba(255,255,255,.97);border-radius:18px;padding:24px;margin-bottom:20px;box-shadow:0 10px 30px rgba(18,35,63,.13)}
h3{margin-top:0;color:#0a1f3a}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:12px}
input,select{width:100%;padding:12px;border:1.5px solid #cfd9e6;border-radius:10px;background:#fbfdff}
label{font-size:13px;font-weight:700;color:#40536e}
button{background:linear-gradient(90deg,#0f766e,#14b8a6);color:#fff;border:0;padding:13px 26px;border-radius:11px;font-weight:700;cursor:pointer;box-shadow:0 6px 16px rgba(15,118,110,.32)}
table{width:100%;border-collapse:collapse}th{background:#0a1f3a;color:#fff;padding:12px;text-align:left;font-size:13px}
td{padding:11px 12px;border-bottom:1px solid #e7edf4;font-size:14px}tr:hover td{background:#eef6f6}
.badge{padding:5px 12px;border-radius:999px;font-weight:800;font-size:12px}
.allow{color:#067647;background:#dcfae6}.deny{color:#b42318;background:#fde8e5}
.crit{color:#b42318;background:#fde8e5}.high{color:#b54708;background:#fef0e0}.med{color:#8a6d00;background:#fff3bf}
.zone{display:inline-block;margin:4px;padding:10px 14px;border-radius:12px;background:#eef6f6;border:1.5px solid #bfe3dd;font-size:13px}
footer{text-align:center;color:#6b7b90;padding-bottom:30px;font-size:13px}
"""

def render(result=""):
    alerts = detect(FW.events)
    allowed = sum(1 for e in FW.events if e.action == "allow")
    denied = sum(1 for e in FW.events if e.action == "deny")
    zones = "".join(f"<span class='zone'><b>{html.escape(k)}</b><br>VLAN {v['vlan'] or '-'} · {v['network']}<br>{v['trust']}</span>"
                    for k, v in ZONES.items())
    rules = "".join(f"<tr><td>{r.id}</td><td><b>{html.escape(r.name)}</b></td><td>{r.src_zone} → {r.dst_zone}</td>"
                    f"<td>{r.protocol}/{r.dst_port}</td><td><span class='badge {r.action}'>{r.action.upper()}</span></td>"
                    f"<td>{html.escape(r.description)}</td></tr>" for r in load_rules())
    ev_rows = "".join(f"<tr><td>{e.time[11:]}</td><td>{e.src_ip}<br><small>{e.src_zone}</small></td>"
                      f"<td>{e.dst_ip}:{e.dst_port}<br><small>{e.dst_zone}</small></td>"
                      f"<td><span class='badge {e.action}'>{e.action.upper()}</span></td><td>{html.escape(e.rule)}</td></tr>"
                      for e in reversed(FW.events[-25:]))
    def lvl_class(l): return "crit" if l >= 12 else "high" if l >= 10 else "med"
    alert_rows = "".join(f"<tr><td>{a.rule_id}</td><td><span class='badge {lvl_class(a.level)}'>Level {a.level}</span></td>"
                         f"<td><b>{html.escape(a.title)}</b><br><small>{html.escape(a.description)}</small></td>"
                         f"<td>{html.escape(a.mitre)}</td><td>{a.src_ip}</td><td>{a.count}</td></tr>" for a in alerts)
    scenario_btns = "".join(f"<form method='post' action='/scenario' style='display:inline'>"
                            f"<input type='hidden' name='name' value='{n}'><button type='submit'>▶ {n}</button></form> "
                            for n in SCENARIOS)
    return f"""<!DOCTYPE html><html><head><meta charset="utf-8">
<title>Nexora Enterprise Network — Firewall &amp; Wazuh SIEM</title><style>{CSS}</style></head><body>
<header><h1>🏢 Nexora Technologies — Enterprise Network</h1>
<p>Packet Tracer architecture · Cisco ASA firewall policy · Wazuh SIEM monitoring (SOC VLAN 80)</p></header>
<main>
<section class="stats">
<div class="stat"><b>{len(ZONES)-1}</b><span>Security Zones / VLANs</span></div>
<div class="stat" style="border-top-color:#067647"><b style="color:#067647">{allowed}</b><span>Allowed flows</span></div>
<div class="stat" style="border-top-color:#b42318"><b style="color:#b42318">{denied}</b><span>Denied flows</span></div>
<div class="stat" style="border-top-color:#b54708"><b style="color:#b54708">{len(alerts)}</b><span>SIEM alerts</span></div>
</section>
<section class="card"><h3>🗺️ Network Architecture — Zones &amp; VLANs</h3>{zones}
<p><small>Internet → ASA Firewall → DMZ (web) / Core Switch → IT · HR · Finance · Sales · Servers · Guest WiFi · Management · SOC (Wazuh). Full build guide: <b>docs/packet-tracer-build-guide.md</b></small></p></section>
<section class="card"><h3>🧪 Test the Firewall</h3>{result}
<form method="post" action="/test"><div class="grid">
<label>Source IP<input name="src" value="10.10.70.33" required></label>
<label>Destination IP<input name="dst" value="10.10.30.12" required></label>
<label>Protocol<select name="protocol"><option>TCP</option><option>UDP</option></select></label>
<label>Destination port<input name="port" type="number" value="445" required></label>
</div><br><button type="submit">Send packet through firewall</button></form>
<br><h3>▶ Run traffic scenarios</h3>{scenario_btns}</section>
<section class="card"><h3>🚨 Wazuh SIEM Alerts</h3>
<table><tr><th>Rule</th><th>Severity</th><th>Alert</th><th>MITRE ATT&amp;CK</th><th>Source</th><th>Count</th></tr>{alert_rows}</table></section>
<section class="card"><h3>📜 Firewall Events (syslog to Wazuh)</h3>
<table><tr><th>Time</th><th>Source</th><th>Destination</th><th>Action</th><th>Rule</th></tr>{ev_rows}</table></section>
<section class="card"><h3>🔥 Firewall Ruleset (first-match, implicit deny)</h3>
<table><tr><th>#</th><th>Rule</th><th>Flow</th><th>Service</th><th>Action</th><th>Purpose</th></tr>{rules}</table></section>
</main><footer>Daily Cyber Projects · Day 03 · Enterprise Network Architecture + Firewall + Wazuh SIEM</footer>
</body></html>"""

class Handler(BaseHTTPRequestHandler):
    def _send(self, body):
        data = body.encode()
        self.send_response(200); self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data))); self.end_headers(); self.wfile.write(data)
    def do_GET(self):
        self._send(render())
    def do_POST(self):
        form = parse_qs(self.rfile.read(int(self.headers.get("Content-Length", 0))).decode())
        get = lambda k: form.get(k, [""])[0].strip()
        result = ""
        try:
            if self.path == "/scenario":
                run_scenario(get("name"), FW)
                result = f"<p><b>Scenario '{html.escape(get('name'))}' executed.</b> See events and SIEM alerts below.</p>"
            else:
                ev = FW.evaluate(get("src"), get("dst"), get("protocol") or "TCP", int(get("port") or 443))
                result = (f"<p>Packet <b>{ev.src_ip} ({ev.src_zone}) → {ev.dst_ip}:{ev.dst_port} ({ev.dst_zone})</b> "
                          f"was <span class='badge {ev.action}'>{ev.action.upper()}</span> by rule <b>{html.escape(ev.rule)}</b>.</p>")
        except Exception as exc:
            result = f"<p><b>Error:</b> {html.escape(str(exc))}</p>"
        self._send(render(result))
    def log_message(self, *args):
        pass

if __name__ == "__main__":
    print(f"GUI running at http://127.0.0.1:{PORT}  (Ctrl+C to stop)")
    HTTPServer(("127.0.0.1", PORT), Handler).serve_forever()
