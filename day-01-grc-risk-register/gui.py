#!/usr/bin/env python3
"""Web GUI for the GRC Risk Register (Python standard library only).

Run:  python3 gui.py
Then open http://127.0.0.1:8000 in your browser.
"""
import html
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs
from risk_register import Risk, load, save

DATA_FILE = "risks.json"
LEVEL_COLORS = {"Critical": "#c0392b", "High": "#e67e22", "Medium": "#d4ac0d", "Low": "#27ae60"}

def render(risks):
    rows = ""
    for r in sorted(risks, key=lambda x: -x.score):
        color = LEVEL_COLORS[r.level]
        rows += (f"<tr><td>{r.id}</td><td>{html.escape(r.title)}</td><td>{html.escape(r.asset)}</td>"
                 f"<td>{html.escape(r.threat)}</td><td>{r.likelihood}</td><td>{r.impact}</td>"
                 f"<td><b>{r.score}</b></td><td style='color:{color}'><b>{r.level}</b></td>"
                 f"<td>{html.escape(r.owner)}</td><td>{html.escape(r.control)}</td>"
                 f"<td>{html.escape(r.framework)}</td></tr>")
    if not rows:
        rows = "<tr><td colspan='11'>No risks yet. Add your first risk above.</td></tr>"
    counts = {k: sum(1 for r in risks if r.level == k) for k in LEVEL_COLORS}
    summary = " &nbsp;|&nbsp; ".join(
        f"<span style='color:{LEVEL_COLORS[k]}'><b>{k}: {v}</b></span>" for k, v in counts.items())
    return f"""<!DOCTYPE html>
<html><head><meta charset="utf-8"><title>GRC Risk Register</title>
<style>
body{{font-family:Arial,sans-serif;margin:30px;background:#f4f6f9;color:#0b2340}}
h1{{color:#0b2340}} .card{{background:#fff;padding:20px;border-radius:10px;margin-bottom:20px;box-shadow:0 2px 6px #ccc}}
input,select{{padding:8px;margin:4px;border:1px solid #bbb;border-radius:6px}}
button{{background:#1f7a8c;color:#fff;border:0;padding:10px 22px;border-radius:6px;cursor:pointer;font-size:15px}}
table{{width:100%;border-collapse:collapse;background:#fff}}
th{{background:#0b2340;color:#fff;padding:10px;text-align:left}} td{{padding:9px;border-bottom:1px solid #e5e8eb}}
</style></head><body>
<h1>🛡️ GRC Risk Register</h1>
<div class="card"><h3>Add a risk</h3>
<form method="post" action="/add">
<input name="title" placeholder="Risk title" required>
<input name="asset" placeholder="Asset" required>
<input name="threat" placeholder="Threat" required>
<label>Likelihood <select name="likelihood">{''.join(f'<option>{i}</option>' for i in range(1,6))}</select></label>
<label>Impact <select name="impact">{''.join(f'<option>{i}</option>' for i in range(1,6))}</select></label>
<input name="owner" placeholder="Owner">
<input name="control" placeholder="Control">
<input name="framework" placeholder="Framework (e.g. ISO 27001 A.5.17)">
<button type="submit">Add Risk</button>
</form></div>
<div class="card"><p>{summary}</p>
<table><tr><th>#</th><th>Title</th><th>Asset</th><th>Threat</th><th>L</th><th>I</th><th>Score</th><th>Level</th><th>Owner</th><th>Control</th><th>Framework</th></tr>
{rows}</table></div>
</body></html>"""

class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        body = render(load(DATA_FILE)).encode()
        self.send_response(200); self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        form = parse_qs(self.rfile.read(length).decode())
        get = lambda k: form.get(k, [""])[0].strip()
        risks = load(DATA_FILE)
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
