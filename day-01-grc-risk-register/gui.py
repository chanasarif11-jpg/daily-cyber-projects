#!/usr/bin/env python3
"""Advanced web GUI for the GRC Risk Register (Python standard library only).

Run:  python3 gui.py
Then open http://127.0.0.1:8000 in your browser.
Features: dashboard stats, add/delete risks, live search, level filter, CSV export.
"""
import csv, html, io
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlparse
from risk_register import Risk, load, save

DATA_FILE = "risks.json"
LEVELS = {
    "Critical": ("#b42318", "#fde8e5"),
    "High":     ("#b54708", "#fef0e0"),
    "Medium":   ("#8a6d00", "#fff3bf"),
    "Low":      ("#067647", "#dcfae6"),
}

CSS = """
*{box-sizing:border-box} body{margin:0;font-family:'Segoe UI',Arial,sans-serif;background:linear-gradient(135deg,#eef2f7,#e8f4f4);color:#12233f;min-height:100vh}
header{background:linear-gradient(90deg,#0a1f3a,#123a6d 60%,#0f766e);color:#fff;padding:34px 40px;box-shadow:0 6px 24px rgba(11,35,64,.35)}
header h1{margin:0;font-size:34px;letter-spacing:.5px} header p{margin:6px 0 0;opacity:.88}
main{max-width:1180px;margin:-26px auto 40px;padding:0 20px}
.stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:16px;margin-bottom:20px}
.stat{background:#fff;border-radius:16px;padding:20px;box-shadow:0 8px 24px rgba(18,35,63,.12);border-top:6px solid #123a6d}
.stat b{font-size:34px;display:block}.stat span{color:#5b6b82;font-weight:600}
.card{background:rgba(255,255,255,.96);border-radius:18px;padding:24px;margin-bottom:20px;box-shadow:0 10px 30px rgba(18,35,63,.13)}
h3{margin-top:0;color:#0b2340}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(190px,1fr));gap:12px}
input,select{width:100%;padding:12px;border:1.5px solid #cfd9e6;border-radius:10px;font-size:14px;background:#fbfdff}
input:focus,select:focus{outline:none;border-color:#0f766e;box-shadow:0 0 0 3px rgba(15,118,110,.18)}
label{font-size:13px;font-weight:700;color:#40536e}
button{background:linear-gradient(90deg,#0f766e,#14b8a6);color:#fff;border:0;padding:13px 28px;border-radius:11px;cursor:pointer;font-size:15px;font-weight:700;box-shadow:0 6px 16px rgba(15,118,110,.32)}
button:hover{filter:brightness(1.08)} .del{background:#fde8e5;color:#b42318;box-shadow:none;padding:7px 13px;font-size:13px}
.toolbar{display:flex;gap:12px;flex-wrap:wrap;margin-bottom:14px}.toolbar input,.toolbar select{width:auto;flex:1;min-width:180px}
a.btn{background:#0b2340;color:#fff;text-decoration:none;padding:12px 20px;border-radius:11px;font-weight:700}
table{width:100%;border-collapse:collapse;overflow:hidden;border-radius:12px}
th{background:#0b2340;color:#fff;padding:13px;text-align:left;font-size:13px;letter-spacing:.4px}
td{padding:12px 13px;border-bottom:1px solid #e7edf4;font-size:14px} tr:hover td{background:#eef6f6}
.badge{padding:5px 12px;border-radius:999px;font-weight:800;font-size:12px}
.score{font-size:17px;font-weight:900;color:#0b2340}
footer{text-align:center;color:#6b7b90;padding:10px 0 30px;font-size:13px}
"""

JS = """
function filterRows(){
  const q=document.getElementById('search').value.toLowerCase();
  const lvl=document.getElementById('levelFilter').value;
  document.querySelectorAll('#risks tbody tr').forEach(tr=>{
    const show=tr.textContent.toLowerCase().includes(q)&&(!lvl||tr.dataset.level===lvl);
    tr.style.display=show?'':'none';
  });
}
"""

def render(risks):
    counts = {k: sum(1 for r in risks if r.level == k) for k in LEVELS}
    stats = f"<div class='stat'><b>{len(risks)}</b><span>Total Risks</span></div>" + "".join(
        f"<div class='stat' style='border-top-color:{LEVELS[k][0]}'><b style='color:{LEVELS[k][0]}'>{v}</b><span>{k}</span></div>"
        for k, v in counts.items())
    rows = ""
    for r in sorted(risks, key=lambda x: -x.score):
        fg, bg = LEVELS[r.level]
        rows += (f"<tr data-level='{r.level}'><td>{r.id}</td><td><b>{html.escape(r.title)}</b></td>"
                 f"<td>{html.escape(r.asset)}</td><td>{html.escape(r.threat)}</td>"
                 f"<td>{r.likelihood} × {r.impact}</td><td class='score'>{r.score}</td>"
                 f"<td><span class='badge' style='color:{fg};background:{bg}'>{r.level}</span></td>"
                 f"<td>{html.escape(r.owner)}</td><td>{html.escape(r.control)}</td>"
                 f"<td>{html.escape(r.framework)}</td>"
                 f"<td><form method='post' action='/delete'><input type='hidden' name='id' value='{r.id}'>"
                 f"<button class='del' type='submit'>Delete</button></form></td></tr>")
    if not rows:
        rows = "<tr><td colspan='11'>No risks yet. Add your first risk above.</td></tr>"
    options = "".join(f"<option>{i}</option>" for i in range(1, 6))
    level_options = "".join(f"<option>{k}</option>" for k in LEVELS)
    return f"""<!DOCTYPE html><html><head><meta charset="utf-8"><title>GRC Risk Register</title>
<style>{CSS}</style></head><body>
<header><h1>🛡️ GRC Risk Register</h1>
<p>Governance · Risk · Compliance — ISO/IEC 27001 &amp; NIST CSF aligned</p></header>
<main>
<section class="stats">{stats}</section>
<section class="card"><h3>➕ Add a New Risk</h3>
<form method="post" action="/add"><div class="grid">
<label>Risk title<input name="title" placeholder="Weak passwords" required></label>
<label>Asset<input name="asset" placeholder="VPN" required></label>
<label>Threat<input name="threat" placeholder="Credential stuffing" required></label>
<label>Likelihood (1-5)<select name="likelihood">{options}</select></label>
<label>Impact (1-5)<select name="impact">{options}</select></label>
<label>Owner<input name="owner" placeholder="IT Team"></label>
<label>Control<input name="control" placeholder="Enforce MFA"></label>
<label>Framework<input name="framework" placeholder="ISO 27001 A.5.17"></label>
</div><br><button type="submit">Add Risk</button></form></section>
<section class="card"><h3>📋 Risk Register</h3>
<div class="toolbar">
<input id="search" placeholder="🔍 Search risks, assets, owners..." oninput="filterRows()">
<select id="levelFilter" onchange="filterRows()"><option value="">All levels</option>{level_options}</select>
<a class="btn" href="/export">⬇ Export CSV</a></div>
<table id="risks"><thead><tr><th>#</th><th>Title</th><th>Asset</th><th>Threat</th><th>L × I</th>
<th>Score</th><th>Level</th><th>Owner</th><th>Control</th><th>Framework</th><th></th></tr></thead>
<tbody>{rows}</tbody></table></section>
</main><footer>Daily Cyber Projects · Day 01 · GRC Risk Register</footer>
<script>{JS}</script></body></html>"""

class Handler(BaseHTTPRequestHandler):
    def _send(self, body, content_type="text/html; charset=utf-8", extra=None):
        data = body.encode() if isinstance(body, str) else body
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers(); self.wfile.write(data)

    def do_GET(self):
        path = urlparse(self.path).path
        if path == "/export":
            out = io.StringIO(); w = csv.writer(out)
            w.writerow(["id","title","asset","threat","likelihood","impact","score","level","owner","control","framework"])
            for r in load(DATA_FILE):
                w.writerow([r.id,r.title,r.asset,r.threat,r.likelihood,r.impact,r.score,r.level,r.owner,r.control,r.framework])
            self._send(out.getvalue(), "text/csv", {"Content-Disposition": "attachment; filename=risks.csv"})
        else:
            self._send(render(load(DATA_FILE)))

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        form = parse_qs(self.rfile.read(length).decode())
        get = lambda k: form.get(k, [""])[0].strip()
        risks = load(DATA_FILE)
        if self.path == "/delete":
            risks = [r for r in risks if str(r.id) != get("id")]
        else:
            risks.append(Risk(
                id=max((r.id for r in risks), default=0) + 1,
                title=get("title"), asset=get("asset"), threat=get("threat"),
                likelihood=int(get("likelihood") or 1), impact=int(get("impact") or 1),
                owner=get("owner"), control=get("control"), framework=get("framework")))
        save(DATA_FILE, risks)
        self.send_response(303); self.send_header("Location", "/"); self.end_headers()

    def log_message(self, *args):
        pass

if __name__ == "__main__":
    print("GRC Risk Register GUI running at http://127.0.0.1:8000  (Ctrl+C to stop)")
    HTTPServer(("127.0.0.1", 8000), Handler).serve_forever()
