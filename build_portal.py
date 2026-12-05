#!/usr/bin/env python3
import json
from pathlib import Path

inv = json.loads(Path("examples/sample_inventory_v7.json").read_text())
aud = json.loads(Path("examples/sample_security_audit.json").read_text())
meta = inv.get("execution_metadata", {})
devices = [d for d in inv.get("network_discovery", {}).get("devices", []) if d.get("identification_status") == "Assessed"]

dev_rows = "".join(f"<tr><td>{d['ip_address']}</td><td>{d.get('mac_address')}</td><td>{d.get('mac_vendor') or d.get('vendor_source')}</td><td>{d.get('device_type')}</td></tr>" for d in devices)
find_rows = "".join(f"<tr><td><b>{f['severity']}</b></td><td>{f['ip_address']} ({f['port']}/{f['service']})</td><td>{f['finding']} — <i>{f['remediation']}</i></td></tr>" for f in aud.get("findings", []))

html = f"""<!DOCTYPE html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>XYZ Cloud Agency — SMB IT Center</title>
<style>body{{font-family:system-ui;background:#0f172a;color:#f8fafc;max-width:960px;margin:auto;padding:1.5rem}}
.card{{background:#1e293b;padding:1.2rem;border-radius:10px;margin-bottom:1.2rem}}table{{width:100%;border-collapse:collapse}}
th,td{{padding:.6rem;border-bottom:1px solid #334155;text-align:left}}button{{background:#38bdf8;border:none;padding:.6rem 1rem;border-radius:6px;font-weight:700;cursor:pointer}}</style></head>
<body><h1>XYZ Cloud Agency — SMB IT Telemetry & Security Center</h1>
<p>Target: <b>{meta.get('target_network')}</b> | Observable Devices: <b>{len(devices)}</b> | Security Findings: <b>{aud.get('total_findings')}</b></p>
<div class="card"><h2>1. Observable LAN Inventory (MVP 1 &amp; 4)</h2><table><tr><th>IP</th><th>MAC</th><th>Vendor</th><th>Classification</th></tr>{dev_rows}</table>
<p><small>Scope Note: Reflects devices with observable network evidence only; silent or firewalled hosts may not appear.</small></p></div>
<div class="card"><h2>2. Security Posture Findings (MVP 3)</h2><table><tr><th>Severity</th><th>Service</th><th>Finding &amp; Action</th></tr>{find_rows}</table></div>
<div class="card"><h2>3. SMB Staff Security Readiness Quiz (MVP 5)</h2>
<p><b>Q1:</b> Why is unencrypted HTTP (Port 80) a Medium risk?<br><label><input type="radio" name="q1" value="1"> Credentials can be intercepted on the LAN</label><br><label><input type="radio" name="q1" value="0"> It blocks internet access</label></p>
<p><b>Q2:</b> What does a locally administered MAC bit indicate?<br><label><input type="radio" name="q2" value="1"> Privacy MAC randomization on a modern client</label><br><label><input type="radio" name="q2" value="0"> A broken network card</label></p>
<p><b>Q3:</b> How should SSH (Port 22) be secured on a cloud VM?<br><label><input type="radio" name="q3" value="1"> SSH keys + firewall restricted to trusted admin IPs</label><br><label><input type="radio" name="q3" value="0"> Open 0.0.0.0/0 with a password</label></p>
<button onclick="let s=0;for(let i=1;i<=3;i++){{let a=document.querySelector('input[name=q'+i+']:checked');if(a&&a.value==='1')s++;}}document.getElementById('r').textContent='Score: '+s+'/3';">Submit Quiz</button>
<p id="r" style="font-weight:700;color:#4ade80"></p></div></body></html>"""
Path("portal_index.html").write_text(html)
print("✔️ Built portal_index.html")
