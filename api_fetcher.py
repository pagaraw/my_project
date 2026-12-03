import urllib.request
import json
from datetime import datetime

print("=========================================")
print("🌐 EXECUTING INTERACTIVE DATA SCRAPER")
print("=========================================\n")

ENDPOINTS = [
    ("https://ipapi.co", "org"),
    ("https://ipwho.is", "connection"),
]

headers = {'User-Agent': 'Mozilla/5.0'}
data = None
org = "Unknown"

try:
    print("Querying secure external API endpoint protocols...")
    for url, org_key in ENDPOINTS:
        try:
            req = urllib.request.Request(url, headers=headers)
            with urllib.request.urlopen(req, timeout=8) as response:
                parsed = json.loads(response.read().decode())
                if parsed.get("ip"):
                    data = parsed
                    if org_key == "connection" and isinstance(parsed.get("connection"), dict):
                        org = parsed["connection"].get("isp", "Unknown")
                    else:
                        org = parsed.get(org_key, "Unknown")
                    break
        except Exception:
            continue

    if not data:
        raise RuntimeError("All geolocation endpoints failed or rate-limited.")

    ip = data.get("ip", "Unknown")
    city = data.get("city", "Unknown")
    region = data.get("region", "Unknown")

    print(f"✔️ Extracted Public IP : {ip}")
    print(f"✔️ Detected Location   : {city}, {region}")
    print(f"✔️ Infrastructure ISP  : {org}")

    with open("network_metadata.txt", "w") as f:
        f.write("=== PUBLIC INFRASTRUCTURE METADATA ===\n")
        f.write(f"Timestamp Logged : {datetime.now()}\n")
        f.write(f"Public IP Address: {ip}\n")
        f.write(f"Node Location    : {city}, {region}\n")
        f.write(f"Network Provider : {org}\n")
    print("\nMetrics cleanly exported to: network_metadata.txt")

except Exception as e:
    print(f"❌ API Query Interrupted: {e}")

print("\n=========================================")
