#!/usr/bin/env python3
"""
NETWORK INVENTORY V7
Authorized Network Discovery, Multi-Signal Device Intelligence & Reporting
"""

import argparse
import csv
import ipaddress
import json
import re
import socket
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path

import network_inventory_v5 as v5

SCRIPT_DIRECTORY = Path(__file__).resolve().parent
DEFAULT_JSON_OUTPUT = SCRIPT_DIRECTORY / "network_inventory_v7.json"
VENDOR_DATABASE_FILE = SCRIPT_DIRECTORY / "ieee_oui.csv"

MAX_WORKERS = 16
DNS_TIMEOUT = 2.0
TCP_TIMEOUT = 0.35

TOP_TCP_PORTS = {22: "SSH", 53: "DNS", 80: "HTTP", 443: "HTTPS", 445: "SMB"}


def load_vendor_database():
    vendors = {}
    if not VENDOR_DATABASE_FILE.exists():
        return vendors, "Database file not found"
    try:
        with VENDOR_DATABASE_FILE.open(mode="r", encoding="utf-8-sig", newline="") as file:
            reader = csv.DictReader(file)
            for row in reader:
                if row.get("Registry") != "MA-L":
                    continue
                assignment = (row.get("Assignment") or "").strip().upper()
                organization = (row.get("Organization Name") or "").strip()
                if re.fullmatch(r"[0-9A-F]{6}", assignment) and organization:
                    vendors[assignment] = organization
        return vendors, "Available"
    except (OSError, csv.Error, UnicodeError) as error:
        return {}, f"Database loading error: {error}"


def identify_mac_vendor(mac_address, vendors):
    if not mac_address or not isinstance(mac_address, str):
        return None, "No MAC address", "No MAC address available"
    normalized_mac = re.sub(r"[^0-9A-Fa-f]", "", mac_address).upper()
    if not re.fullmatch(r"[0-9A-F]{12}", normalized_mac):
        return None, "Invalid MAC address", "Invalid MAC format"
    first_octet = int(normalized_mac[0:2], 16)
    if first_octet & 1:
        return None, "Multicast MAC address", "Multicast address skipped"
    if first_octet & 2:
        return None, "Locally administered MAC", "Manufacturer lookup skipped"
    oui = normalized_mac[:6]
    vendor = vendors.get(oui)
    if vendor:
        return vendor, "IEEE MA-L database", "Found"
    return None, "IEEE MA-L database", "OUI not found"


def lookup_reverse_dns(ip_address):
    try:
        result = subprocess.run(
            ["getent", "hosts", ip_address],
            capture_output=True, text=True, timeout=DNS_TIMEOUT, check=False,
        )
        if result.returncode != 0 or not result.stdout.strip():
            return {"hostname": None, "status": "No reverse DNS record"}
        fields = result.stdout.strip().split()
        if len(fields) < 2:
            return {"hostname": None, "status": "Unexpected DNS response"}
        return {"hostname": fields[1].rstrip("."), "status": "Found"}
    except subprocess.TimeoutExpired:
        return {"hostname": None, "status": "Lookup timed out"}
    except FileNotFoundError:
        return {"hostname": None, "status": "getent command unavailable"}
    except OSError as error:
        return {"hostname": None, "status": f"Lookup error: {error}"}


def scan_top_tcp_ports(ip_address):
    open_services = []
    for port, service in TOP_TCP_PORTS.items():
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                sock.settimeout(TCP_TIMEOUT)
                if sock.connect_ex((ip_address, port)) == 0:
                    open_services.append({"port": port, "service": service})
        except OSError:
            continue
    return open_services


def classify_device_v7(device, gateway_ip=None):
    try:
        ip_addr = str(device.get("ip_address") or "")
        hostname = str(device.get("hostname") or "").lower()
        vendor = str(device.get("mac_vendor") or "").lower()
        vendor_source = str(device.get("vendor_source") or "")
        open_ports = {item["port"] for item in (device.get("open_tcp_services") or []) if isinstance(item, dict)}

        evidence = []
        is_gateway = bool(gateway_ip and ip_addr == gateway_ip)
        if is_gateway:
            evidence.append(f"Matches default gateway IP ({gateway_ip})")
        if vendor:
            evidence.append(f"IEEE OUI manufacturer: {device.get('mac_vendor')}")
        if hostname:
            evidence.append(f"Reverse DNS hostname: {device.get('hostname')}")
        if open_ports:
            evidence.append(f"Open TCP ports: {sorted(open_ports)}")

        if is_gateway or any(k in vendor for k in ["commscope", "arris", "cisco", "ubiquiti", "netgear", "tp-link", "asus"]):
            return {
                "device_type": "Network Gateway / Router / Modem",
                "classification_confidence": "High" if (is_gateway or vendor) else "Medium",
                "classification_source": "Gateway + IEEE OUI" if (is_gateway and vendor) else ("Default Gateway IP" if is_gateway else "IEEE OUI Vendor"),
                "classification_evidence": evidence,
            }
        if any(k in vendor for k in ["comcast", "cox", "charter"]):
            return {
                "device_type": "ISP Gateway / Extender / Set-Top Box",
                "classification_confidence": "Medium-High",
                "classification_source": "IEEE OUI Vendor",
                "classification_evidence": evidence,
            }
        if any(k in vendor for k in ["ezurio", "laird", "espressif", "raspberry", "murata", "intel corporate", "sonos", "roku"]):
            return {
                "device_type": "Embedded / IoT Wireless Device",
                "classification_confidence": "Medium",
                "classification_source": "IEEE OUI Vendor",
                "classification_evidence": evidence,
            }
        if re.search(r"printer|print|laserjet|deskjet|officejet|epson|brother|canon", hostname):
            return {
                "device_type": "Network Printer",
                "classification_confidence": "High",
                "classification_source": "Reverse DNS Hostname",
                "classification_evidence": evidence,
            }
        if re.search(r"\bnas\b|synology|qnap|storage", hostname):
            return {
                "device_type": "Network Storage (NAS)",
                "classification_confidence": "High",
                "classification_source": "Reverse DNS Hostname",
                "classification_evidence": evidence,
            }
        if vendor_source == "Locally administered MAC":
            evidence.append("MAC second hex nibble sets locally administered bit (randomized private address)")
            return {
                "device_type": "Mobile / Modern Client (Private/Randomized MAC)",
                "classification_confidence": "Medium",
                "classification_source": "MAC Locally Administered Bit",
                "classification_evidence": evidence,
            }
        if 445 in open_ports or re.search(r"desktop|laptop|workstation", hostname) or any(k in vendor for k in ["dell", "hewlett", "lenovo", "apple", "microsoft"]):
            return {
                "device_type": "Workstation / Personal Computer",
                "classification_confidence": "Medium",
                "classification_source": "TCP Port / OUI / Hostname",
                "classification_evidence": evidence,
            }
        if 22 in open_ports:
            return {
                "device_type": "Linux / SSH Host",
                "classification_confidence": "Medium",
                "classification_source": "TCP Port 22 (SSH)",
                "classification_evidence": evidence,
            }
        return {
            "device_type": "Unknown",
            "classification_confidence": "None",
            "classification_source": "Insufficient evidence",
            "classification_evidence": evidence,
        }
    except Exception as error:
        return {
            "device_type": "Unknown",
            "classification_confidence": "None",
            "classification_source": f"Classification fallback error: {error}",
            "classification_evidence": [],
        }


def identify_devices(inventory, enable_ports=True):
    devices = inventory.get("network_discovery", {}).get("devices", [])
    gw_info = inventory.get("default_gateway") or {}
    gateway_ip = gw_info.get("gateway_ip") or gw_info.get("ip_address")

    vendors, database_status = load_vendor_database()
    candidates = [d for d in devices if d.get("responding_to_icmp") is True or d.get("mac_address")]

    dns_results = {}
    port_results = {}

    with ThreadPoolExecutor(max_workers=MAX_WORKERS) as executor:
        dns_futures = {executor.submit(lookup_reverse_dns, d["ip_address"]): d["ip_address"] for d in candidates}
        for future in as_completed(dns_futures):
            ip = dns_futures[future]
            try:
                dns_results[ip] = future.result()
            except Exception as err:
                dns_results[ip] = {"hostname": None, "status": f"Error: {err}"}

        if enable_ports:
            port_futures = {executor.submit(scan_top_tcp_ports, d["ip_address"]): d["ip_address"] for d in candidates}
            for future in as_completed(port_futures):
                ip = port_futures[future]
                try:
                    port_results[ip] = future.result()
                except Exception:
                    port_results[ip] = []

    hostname_count = vendor_count = classified_count = insufficient_count = 0
    classification_counts = {}
    candidate_ips = {d["ip_address"] for d in candidates}

    for device in devices:
        ip = device["ip_address"]
        if ip not in candidate_ips:
            device.update({
                "identification_status": "Not assessed",
                "hostname": None, "hostname_source": None, "hostname_lookup_status": "Not attempted",
                "mac_vendor": None, "vendor_source": None, "vendor_lookup_status": "Not attempted",
                "open_tcp_services": [],
                "device_type": None, "classification_status": "Not assessed",
                "classification_confidence": "Not assessed",
                "classification_source": "Device not selected for identification",
                "classification_evidence": [],
            })
            continue

        device["identification_status"] = "Assessed"
        dns_res = dns_results.get(ip, {"hostname": None, "status": "No lookup result"})
        hostname = dns_res["hostname"]
        if hostname:
            hostname_count += 1
        device["hostname"] = hostname
        device["hostname_source"] = "Reverse DNS" if hostname else None
        device["hostname_lookup_status"] = dns_res["status"]

        vendor, vendor_source, vendor_status = identify_mac_vendor(device.get("mac_address"), vendors)
        if vendor:
            vendor_count += 1
        device["mac_vendor"] = vendor
        device["vendor_source"] = vendor_source
        device["vendor_lookup_status"] = vendor_status
        device["open_tcp_services"] = port_results.get(ip, []) if enable_ports else []

        classification = classify_device_v7(device, gateway_ip=gateway_ip)
        device.update(classification)

        if classification["device_type"] == "Unknown":
            device["classification_status"] = "Insufficient evidence"
            insufficient_count += 1
        else:
            device["classification_status"] = "Classified"
            classified_count += 1

        dtype = classification["device_type"]
        classification_counts[dtype] = classification_counts.get(dtype, 0) + 1

    inventory["device_identification"] = {
        "identification_method": [
            "ICMP discovery evidence",
            "MAC address & locally administered bit analysis",
            "Reverse DNS hostname lookup",
            "IEEE MA-L manufacturer lookup",
            "Optional Top-5 TCP service probe (22, 53, 80, 443, 445)" if enable_ports else "TCP port probe disabled",
            "Multi-signal evidence classification",
        ],
        "total_devices": len(devices),
        "devices_assessed": len(candidates),
        "devices_not_assessed": len(devices) - len(candidates),
        "reverse_dns": {"method": "getent hosts", "devices_with_hostnames": hostname_count, "devices_without_hostnames": len(candidates) - hostname_count},
        "mac_vendor_identification": {"database": "IEEE MA-L", "database_file": VENDOR_DATABASE_FILE.name, "database_status": database_status, "records_loaded": len(vendors), "manufacturers_identified": vendor_count},
        "device_classification": {"method": "Multi-signal evidence correlation", "devices_classified": classified_count, "devices_with_insufficient_evidence": insufficient_count, "devices_not_assessed": len(devices) - len(candidates), "device_type_counts": classification_counts},
    }
    return inventory


def display_inventory(inventory):
    meta = inventory.get("execution_metadata", {})
    discovery = inventory.get("network_discovery", {})
    identification = inventory.get("device_identification", {})
    devices = discovery.get("devices", [])

    print("\n" + "=" * 65)
    print("NETWORK INVENTORY V7 — DISCOVERY & CLASSIFICATION SUMMARY")
    print("=" * 65)
    print(f"Timestamp (UTC)      : {meta.get('timestamp_utc')}")
    print(f"Target Network       : {meta.get('target_network')}")
    print(f"Execution Duration   : {meta.get('execution_seconds')}s")
    print(f"TCP Port Probe       : {'Enabled (Top 5)' if meta.get('tcp_port_probe_enabled') else 'Disabled'}")
    print("-" * 65)
    print(f"Addresses Scanned    : {discovery.get('addresses_tested', len(devices))}")
    print(f"Observable Devices   : {identification.get('devices_assessed', 0)}")
    print(f"Classified Devices   : {identification.get('device_classification', {}).get('devices_classified', 0)}")
    print(f"Unclassified Devices : {identification.get('device_classification', {}).get('devices_with_insufficient_evidence', 0)}")
    print("-" * 65)

    for dev in devices:
        if dev.get("identification_status") != "Assessed":
            continue
        services = ", ".join(f"{s['port']}/{s['service']}" for s in dev.get("open_tcp_services", [])) or "None detected"
        print(f"IP Address     : {dev.get('ip_address')}")
        print(f"  MAC / Vendor : {dev.get('mac_address') or 'None'} ({dev.get('mac_vendor') or dev.get('vendor_source')})")
        print(f"  Hostname     : {dev.get('hostname') or 'None'} [{dev.get('hostname_lookup_status')}]")
        print(f"  Open Ports   : {services}")
        print(f"  Device Type  : {dev.get('device_type')} ({dev.get('classification_confidence')})")
        print(f"  Source       : {dev.get('classification_source')}")
        print("-" * 65)

    print("CLASSIFICATION COUNTS:")
    for dtype, count in identification.get("device_classification", {}).get("device_type_counts", {}).items():
        print(f"  - {dtype}: {count}")
    print("\nSCOPE NOTE: Reports only devices with observable network evidence;")
    print("silent, firewalled, or isolated hosts may not appear.")
    print("=" * 65)


def main():
    parser = argparse.ArgumentParser(description="Network Inventory V7 — Authorized LAN Discovery & Classification")
    parser.add_argument("-t", "--target", type=str, default=None, help="Target IPv4 CIDR subnet (e.g., 10.0.0.0/24).")
    parser.add_argument("--no-ports", action="store_true", help="Disable Top-5 TCP port probe.")
    parser.add_argument("-o", "--output", type=Path, default=DEFAULT_JSON_OUTPUT, help="Output JSON file path.")
    args = parser.parse_args()

    start_time = time.perf_counter()
    if args.target:
        try:
            v5.DISCOVERY_NETWORK = str(ipaddress.ip_network(args.target, strict=False))
        except ValueError as err:
            print(f"Error: Invalid target network '{args.target}': {err}", file=sys.stderr)
            sys.exit(1)

    print("=" * 65)
    print("NETWORK INVENTORY V7 — AUTHORIZED NETWORK DISCOVERY")
    print("=" * 65)

    inventory = v5.collect_network_inventory()
    inventory["schema_version"] = "7.0"
    inventory = identify_devices(inventory, enable_ports=not args.no_ports)

    elapsed = round(time.perf_counter() - start_time, 2)
    target_used = inventory.get("network_discovery", {}).get("target_network") or getattr(v5, "DISCOVERY_NETWORK", "Auto-detected")
    inventory["execution_metadata"] = {
        "tool_version": "7.0",
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "target_network": target_used,
        "execution_seconds": elapsed,
        "tcp_port_probe_enabled": not args.no_ports,
        "scope_limitation": "Reflects only devices with observable network evidence; silent, firewalled, or segmented hosts may not appear.",
    }

    display_inventory(inventory)
    try:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        with args.output.open(mode="w", encoding="utf-8") as file:
            json.dump(inventory, file, indent=4)
        print(f"JSON export successful: {args.output}")
    except OSError as error:
        print(f"Error: JSON export failed: {error}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
