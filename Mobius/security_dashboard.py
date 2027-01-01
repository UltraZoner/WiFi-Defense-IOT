#!/usr/bin/env python3
"""
IoT Wi-Fi Defense -- Security Dashboard (M10)
----------------------------------------------
A lightweight web dashboard that pulls events from TWO layers and evaluates
THREE alert rules (one statistical), for the M10 milestone.

Layer 1 (platform / access-control): tails Mobius's own console log for
    [acp] deny ... and [purge_sweep] ... lines.
Layer 2 (device / telemetry): polls each AE's latest telemetry contentInstance
    (and, if present, an "events" container carrying disconnect_count etc.)
    directly from Mobius over mTLS, the same way mobius_browser.py does.

Alert rules:
    1. ACP deny spike       -- repeated 4103s in a short window
    2. Device disconnect    -- disconnect_count increased since last poll
    3. Statistical anomaly  -- latest telemetry reading's z-score vs a
                                rolling window exceeds --z-thresh

Usage:
    node mobius.js | tee ~/mobius.log          # in its own terminal, first
    python3 security_dashboard.py \
        --cse https://10.32.212.186:7579/Mobius \
        --origin Cdashboard01 \
        --cafile ~/wifi-defense-certs/ca.crt \
        --certfile ~/wifi-defense-certs/esp32-node-01.crt \
        --keyfile ~/wifi-defense-certs/esp32-node-01.key \
        --mobius-log ~/mobius.log

Then open http://localhost:8089
Requires only the Python standard library.
"""
import argparse
import json
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
import webbrowser
from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ARGS = None
CTX = None

# rolling per-device, per-field numeric windows for the statistical rule
WINDOWS = {}          # {(device, field): deque[float]}
LAST_DISCONNECT = {}  # {device: last-seen disconnect_count}
LAST_LOG_SIZE = 0     # byte offset already scanned in the log file


def build_ssl_context(cafile, certfile, keyfile):
    ctx = ssl.create_default_context(cafile=cafile) if cafile else ssl.create_default_context()
    if certfile:
        ctx.load_cert_chain(certfile=certfile, keyfile=keyfile)
    return ctx


def m2m_get(url, origin, timeout=8):
    req = urllib.request.Request(url, headers={
        "Accept": "application/json",
        "X-M2M-RI": "dash-" + uuid.uuid4().hex[:10],
        "X-M2M-Origin": origin,
    })
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=CTX) as r:
            return r.status, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()
    except Exception as e:
        return 599, json.dumps({"error": str(e)}).encode()


def split_cse(cse):
    p = urllib.parse.urlparse(cse.strip())
    return f"{p.scheme or 'https'}://{p.netloc}", p.path.strip("/") or "Mobius"


def res_url(host, path):
    return f"{host}/{urllib.parse.quote(path.strip('/'), safe='/~-_.')}"


def num(v):
    if isinstance(v, (int, float)):
        return float(v)
    if isinstance(v, str):
        try:
            return float(v)
        except ValueError:
            return None
    return None


def fetch_latest(host, root, device, container, origin):
    """GET .../<device>/<container>/la and return (status, parsed-content-obj-or-None, con-raw)."""
    status, body = m2m_get(res_url(host, f"{root}/{device}/{container}/la"), origin)
    if status >= 300:
        return status, None, None
    try:
        d = json.loads(body or b"{}")
        obj = next(iter(d.values())) if isinstance(d, dict) and d else {}
    except (ValueError, StopIteration):
        return status, None, None
    con = obj.get("con") if isinstance(obj, dict) else None
    con_parsed = con
    if isinstance(con, str):
        try:
            con_parsed = json.loads(con)
        except ValueError:
            con_parsed = con
    return status, obj, con_parsed


def scan_log_tail(path, max_lines=400):
    """Read up to the last max_lines of the Mobius log, return (deny_count, purge_count, recent[])."""
    if not path:
        return 0, 0, []
    try:
        with open(path, "r", errors="replace") as f:
            lines = f.readlines()[-max_lines:]
    except OSError:
        return 0, 0, []
    deny = sum(1 for l in lines if "[acp] deny" in l)
    purge = sum(1 for l in lines if "[purge_sweep]" in l and "ri=" in l)
    recent = [l.rstrip("\n") for l in lines if ("[acp] deny" in l or "[purge_sweep]" in l and "ri=" in l)][-12:]
    return deny, purge, recent


def evaluate(host, root):
    now = time.time()
    devices = ARGS.devices.split(",")
    alerts = []

    # --- Layer 1: platform / access-control (Mobius log tail) ---
    deny_count, purge_count, recent_log = scan_log_tail(ARGS.mobius_log, ARGS.log_window_lines)
    if deny_count >= ARGS.deny_threshold:
        alerts.append({
            "severity": "high", "layer": "platform", "rule": "ACP deny spike",
            "message": f"{deny_count} access-control denials in the last {ARGS.log_window_lines} log lines "
                       f"-- possible brute-force or unauthorized-origin probing."
        })

    # --- Layer 2: device / telemetry ---
    layer2 = {}
    for device in devices:
        device = device.strip()
        if not device:
            continue
        status, obj, con = fetch_latest(host, root, device, "telemetry", ARGS.origin)
        entry = {"status": status, "con": con, "ct": obj.get("ct") if obj else None, "fields": {}}

        # disconnect_count, wherever it shows up (events container, or folded into telemetry con)
        dc = None
        if isinstance(con, dict) and ARGS.disconnect_field in con:
            dc = num(con[ARGS.disconnect_field])
        else:
            ev_status, ev_obj, ev_con = fetch_latest(host, root, device, ARGS.events_container, ARGS.origin)
            if ev_status < 300 and isinstance(ev_con, dict):
                dc = num(ev_con.get(ARGS.disconnect_field))
                entry["events_con"] = ev_con

        if dc is not None:
            entry["fields"][ARGS.disconnect_field] = dc
            prev = LAST_DISCONNECT.get(device)
            if prev is not None and dc > prev:
                alerts.append({
                    "severity": "medium", "layer": "device", "rule": "Device disconnect",
                    "message": f"{device}: disconnect_count rose {prev:.0f} -> {dc:.0f} "
                               f"-- possible deauth attack or Wi-Fi instability."
                })
            LAST_DISCONNECT[device] = dc

        # numeric fields for the statistical rule
        numeric_items = {}
        if isinstance(con, dict):
            for k, v in con.items():
                n = num(v)
                if n is not None and k != ARGS.disconnect_field:
                    numeric_items[k] = n
        elif num(con) is not None:
            numeric_items["value"] = num(con)

        for field, val in numeric_items.items():
            entry["fields"][field] = val
            key = (device, field)
            win = WINDOWS.setdefault(key, deque(maxlen=ARGS.window))
            if len(win) >= max(5, ARGS.window // 2):
                mean = sum(win) / len(win)
                var = sum((x - mean) ** 2 for x in win) / len(win)
                std = var ** 0.5
                if std > 0:
                    z = (val - mean) / std
                    entry.setdefault("zscores", {})[field] = round(z, 2)
                    if abs(z) >= ARGS.z_thresh:
                        alerts.append({
                            "severity": "high", "layer": "device", "rule": "Statistical anomaly",
                            "message": f"{device}.{field}: value {val:g} is {z:+.2f}\u03c3 from the rolling "
                                       f"mean ({mean:.2f}) -- possible spoofed or tampered reading."
                        })
            win.append(val)

        layer2[device] = entry

    return {
        "ts": now,
        "layer1": {"deny_count": deny_count, "purge_count": purge_count, "recent": recent_log,
                   "log_available": bool(ARGS.mobius_log)},
        "layer2": layer2,
        "alerts": alerts,
    }


PAGE = """<!doctype html><html><head><meta charset="utf-8">
<title>Security Dashboard</title>
<style>
:root{--bg:#0e1420;--card:#161e2e;--line:#273349;--fg:#e7ecf5;--mut:#8a97ad;
--ok:#3ddc84;--warn:#f5c04b;--bad:#f25c54;color-scheme:dark light}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);
font:14px/1.5 system-ui,sans-serif;padding:20px}
h1{font-size:18px;margin:0 0 4px}.sub{color:var(--mut);margin-bottom:18px;font-size:12px}
.grid{display:grid;grid-template-columns:1fr 1fr;gap:16px}
@media(max-width:860px){.grid{grid-template-columns:1fr}}
.card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:14px}
.card h2{font-size:13px;text-transform:uppercase;letter-spacing:.04em;color:var(--mut);margin:0 0 10px}
.alert{border-radius:8px;padding:8px 10px;margin-bottom:8px;font-size:13px;border-left:4px solid}
.alert.high{background:#2a1418;border-color:var(--bad)}
.alert.medium{background:#2a2414;border-color:var(--warn)}
.tag{display:inline-block;font-size:10px;padding:1px 6px;border-radius:4px;margin-right:6px;
background:#0003;color:var(--mut)}
.empty{color:var(--mut);font-style:italic}
table{width:100%;border-collapse:collapse;font-size:12.5px}
td{padding:4px 6px;border-bottom:1px solid var(--line)}
.k{color:var(--mut)}.v{text-align:right;font-variant-numeric:tabular-nums}
pre{white-space:pre-wrap;word-break:break-all;background:#0003;padding:8px;border-radius:6px;
font-size:11px;max-height:220px;overflow:auto;margin:0}
.dev{margin-bottom:14px}.dev h3{font-size:13px;margin:0 0 6px}
.badge{font-size:11px;padding:2px 6px;border-radius:5px}
.badge.up{background:#133;color:var(--ok)}.badge.down{background:#311;color:var(--bad)}
</style></head><body>
<h1>Security Dashboard &middot; M10</h1>
<div class="sub" id="meta">loading...</div>
<div class="grid">
  <div class="card"><h2>Alerts</h2><div id="alerts"><div class="empty">none yet</div></div></div>
  <div class="card"><h2>Layer 1 &middot; Platform / Access Control (Mobius log)</h2><div id="layer1"></div></div>
</div>
<div class="card" style="margin-top:16px"><h2>Layer 2 &middot; Device / Telemetry</h2><div id="layer2"></div></div>
<script>
async function poll(){
  let j; try{j = await (await fetch('/api/state')).json()}catch(e){return}
  document.getElementById('meta').textContent =
    'updated ' + new Date(j.ts*1000).toLocaleTimeString();
  const a = document.getElementById('alerts');
  a.innerHTML = j.alerts.length ? '' : '<div class="empty">none right now</div>';
  for(const al of j.alerts.slice().reverse()){
    const d=document.createElement('div');d.className='alert '+al.severity;
    d.innerHTML = '<span class="tag">'+al.layer+'</span><span class="tag">'+al.rule+'</span>'+al.message;
    a.appendChild(d);
  }
  const l1 = document.getElementById('layer1'); l1.innerHTML='';
  if(!j.layer1.log_available){
    l1.innerHTML = '<div class="empty">No --mobius-log given: run `node mobius.js | tee ~/mobius.log` and restart the dashboard with --mobius-log ~/mobius.log</div>';
  } else {
    const t=document.createElement('table');
    t.innerHTML = '<tr><td class="k">ACP denies (recent window)</td><td class="v">'+j.layer1.deny_count+'</td></tr>'+
                  '<tr><td class="k">Purge sweeps (recent window)</td><td class="v">'+j.layer1.purge_count+'</td></tr>';
    l1.appendChild(t);
    const pre=document.createElement('pre'); pre.textContent = j.layer1.recent.join('\\n') || '(none in window)';
    l1.appendChild(pre);
  }
  const l2 = document.getElementById('layer2'); l2.innerHTML='';
  for(const [dev, e] of Object.entries(j.layer2)){
    const box=document.createElement('div'); box.className='dev';
    const ok = e.status < 300;
    box.innerHTML = '<h3>'+dev+' &nbsp;<span class="badge '+(ok?'up':'down')+'">HTTP '+e.status+'</span></h3>';
    const t=document.createElement('table');
    for(const [k,v] of Object.entries(e.fields||{})){
      const z = e.zscores && e.zscores[k]!==undefined ? '  (z='+e.zscores[k]+')' : '';
      t.innerHTML += '<tr><td class="k">'+k+'</td><td class="v">'+v+z+'</td></tr>';
    }
    box.appendChild(t);
    l2.appendChild(box);
  }
}
poll(); setInterval(poll, """ + "{interval}" + """ * 1000);
</script></body></html>"""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *a):
        pass

    def _send(self, code, body, ctype):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urllib.parse.urlparse(self.path)
        if u.path in ("/", "/index.html"):
            html = PAGE.replace("{interval}", str(ARGS.interval))
            return self._send(200, html.encode(), "text/html; charset=utf-8")
        if u.path == "/api/state":
            host, root = split_cse(ARGS.cse)
            state = evaluate(host, root)
            return self._send(200, json.dumps(state).encode(), "application/json")
        self._send(404, b"not found", "text/plain")


def main():
    global ARGS, CTX
    ap = argparse.ArgumentParser(description="M10 security dashboard: 2 event layers, 3 alert rules")
    ap.add_argument("--cse", default="https://10.32.212.186:7579/Mobius")
    ap.add_argument("--origin", default="Cdashboard01",
                     help="X-M2M-Origin to use -- should be the read-only viewer role, not a device origin")
    ap.add_argument("--devices", default="esp32-node-01,simulated-node-02",
                     help="comma-separated AE names to poll for telemetry")
    ap.add_argument("--events-container", default="events",
                     help="container name under each device that carries disconnect_count, if separate from telemetry")
    ap.add_argument("--disconnect-field", default="disconnect_count")
    ap.add_argument("--mobius-log", default=None,
                     help="path to Mobius's console output (run: node mobius.js | tee <path>)")
    ap.add_argument("--log-window-lines", type=int, default=400)
    ap.add_argument("--deny-threshold", type=int, default=3,
                     help="ACP denies within the log window that trigger an alert")
    ap.add_argument("--window", type=int, default=20, help="rolling sample window per numeric field")
    ap.add_argument("--z-thresh", type=float, default=2.5, help="|z-score| that triggers the statistical alert")
    ap.add_argument("--interval", type=int, default=5, help="seconds between dashboard polls")
    ap.add_argument("--port", type=int, default=8089)
    ap.add_argument("--cafile", default="/home/kali/wifi-defense-certs/ca.crt")
    ap.add_argument("--certfile", default="/home/kali/wifi-defense-certs/esp32-node-01.crt")
    ap.add_argument("--keyfile", default="/home/kali/wifi-defense-certs/esp32-node-01.key")
    ap.add_argument("--no-open", action="store_true")
    ARGS = ap.parse_args()
    CTX = build_ssl_context(ARGS.cafile, ARGS.certfile, ARGS.keyfile)
    srv = ThreadingHTTPServer(("127.0.0.1", ARGS.port), Handler)
    url = f"http://localhost:{ARGS.port}"
    print(f"Security Dashboard running at {url}  (CSE: {ARGS.cse}, log: {ARGS.mobius_log or 'none'})")
    if not ARGS.no_open:
        webbrowser.open(url)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")


if __name__ == "__main__":
    main()
