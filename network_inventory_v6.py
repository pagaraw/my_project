import csv
import json
import re
import subprocess

from pathlib import Path
from concurrent.futures import ThreadPoolExecutor, as_completed

import network_inventory_v5 as v5


# ============================================================
# NETWORK INVENTORY V6
# Device identification and evidence-based classification
# ============================================================

SCRIPT_DIRECTORY = Path(__file__).resolve().parent
JSON_OUTPUT_FILE = SCRIPT_DIRECTORY / "network_inventory_v6.json"
VENDOR_DATABASE_FILE = SCRIPT_DIRECTORY / "ieee_oui.csv"

MAX_DNS_WORKERS = 16
DNS_TIMEOUT = 3


# ============================================================
# 1. LOAD IEEE MAC VENDOR DATABASE
# ============================================================

def load_vendor_database():
    vendors = {}

    if not VENDOR_DATABASE_FILE.exists():
        return vendors, "Database file not found"

    try:
        with VENDOR_DATABASE_FILE.open(
            mode="r",
            encoding="utf-8-sig",
            newline=""
        ) as file:

            reader = csv.DictReader(file)

            for row in reader:
                if row.get("Registry") != "MA-L":
                    continue

                assignment = (
                    row.get("Assignment", "")
                    .strip()
                    .upper()
                )

                organization = (
                    row.get("Organization Name", "")
                    .strip()
                )

                if (
                    re.fullmatch(r"[0-9A-F]{6}", assignment)
                    and organization
                ):
                    vendors[assignment] = organization

        return vendors, "Available"

    except (OSError, csv.Error, UnicodeError) as error:
        return {}, f"Database loading error: {error}"


# ============================================================
# 2. IDENTIFY MAC ADDRESS MANUFACTURER
# ============================================================

def identify_mac_vendor(mac_address, vendors):

    if not mac_address:
        return None, "No MAC address", "No MAC address available"

    normalized_mac = re.sub(
        r"[^0-9A-Fa-f]",
        "",
        mac_address
    ).upper()

    if not re.fullmatch(r"[0-9A-F]{12}", normalized_mac):
        return None, "Invalid MAC address", "Invalid MAC format"

    first_octet = int(normalized_mac[0:2], 16)

    # Multicast MAC addresses do not identify an individual
    # network interface manufacturer.
    if first_octet & 1:
        return None, "Multicast MAC address", "Multicast address skipped"

    # Locally administered MAC addresses may be randomized
    # or assigned locally rather than by the manufacturer.
    if first_octet & 2:
        return (
            None,
            "Locally administered MAC",
            "Manufacturer lookup skipped"
        )

    oui = normalized_mac[:6]
    vendor = vendors.get(oui)

    if vendor:
        return vendor, "IEEE MA-L database", "Found"

    return None, "IEEE MA-L database", "OUI not found"


# ============================================================
# 3. REVERSE DNS LOOKUP
# ============================================================

def lookup_reverse_dns(ip_address):

    try:
        result = subprocess.run(
            ["getent", "hosts", ip_address],
            capture_output=True,
            text=True,
            timeout=DNS_TIMEOUT,
            check=False
        )

        if result.returncode != 0 or not result.stdout.strip():
            return {
                "hostname": None,
                "status": "No reverse DNS record"
            }

        fields = result.stdout.strip().split()

        if len(fields) < 2:
            return {
                "hostname": None,
                "status": "Unexpected DNS response"
            }

        return {
            "hostname": fields[1].rstrip("."),
            "status": "Found"
        }

    except subprocess.TimeoutExpired:
        return {
            "hostname": None,
            "status": "Lookup timed out"
        }

    except FileNotFoundError:
        return {
            "hostname": None,
            "status": "getent command unavailable"
        }

    except OSError as error:
        return {
            "hostname": None,
            "status": f"Lookup error: {error}"
        }


# ============================================================
# 4. CLASSIFY DEVICE USING HOSTNAME EVIDENCE
# ============================================================

def classify_device(hostname):

    if not hostname:
        return {
            "device_type": "Unknown",
            "classification_confidence": "None",
            "classification_source": "Insufficient evidence",
            "classification_evidence": []
        }

    name = hostname.lower()

    patterns = [
        ("Network Gateway / Router", r"router|gateway"),
        ("Firewall", r"firewall"),
        ("Network Switch", r"switch"),
        (
            "Wireless Access Point",
            r"access[-_ ]?point|wireless[-_ ]?ap|\bwap\b"
        ),
        (
            "Printer",
            r"printer|print|laserjet|deskjet|officejet"
        ),
        (
            "Network Storage",
            r"\bnas\b|synology|qnap|storage"
        ),
        (
            "Network Camera",
            r"camera|cam[-_]|ipc[-_]"
        ),
        (
            "Computer",
            r"desktop|laptop|workstation|computer"
        )
    ]

    for device_type, pattern in patterns:

        if re.search(pattern, name):

            return {
                "device_type": device_type,
                "classification_confidence": "Medium",
                "classification_source": "Reverse DNS hostname pattern",
                "classification_evidence": [
                    "Reverse DNS hostname contains a device-type indicator"
                ]
            }

    return {
        "device_type": "Unknown",
        "classification_confidence": "None",
        "classification_source": "No recognized hostname pattern",
        "classification_evidence": [
            "Hostname discovered, but it does not establish device type"
        ]
    }


# ============================================================
# 5. IDENTIFY QUALIFYING DEVICES
# ============================================================

def identify_devices(inventory):

    devices = inventory["network_discovery"]["devices"]

    vendors, database_status = load_vendor_database()

    # Only devices with observable discovery evidence are assessed.
    candidates = [
        device for device in devices
        if (
            device.get("responding_to_icmp") is True
            or device.get("mac_address")
        )
    ]

    # --------------------------------------------------------
    # Reverse DNS lookups for qualifying devices
    # --------------------------------------------------------

    dns_results = {}

    with ThreadPoolExecutor(max_workers=MAX_DNS_WORKERS) as executor:

        futures = {
            executor.submit(
                lookup_reverse_dns,
                device["ip_address"]
            ): device["ip_address"]
            for device in candidates
        }

        for future in as_completed(futures):

            ip_address = futures[future]

            try:
                dns_results[ip_address] = future.result()

            except Exception as error:
                dns_results[ip_address] = {
                    "hostname": None,
                    "status": f"Unexpected lookup error: {error}"
                }

    # --------------------------------------------------------
    # Identification counters
    # --------------------------------------------------------

    hostname_count = 0
    vendor_count = 0
    classified_count = 0
    insufficient_evidence_count = 0

    classification_counts = {}

    candidate_ips = {
        device["ip_address"]
        for device in candidates
    }

    # --------------------------------------------------------
    # Attach identification results to all device records
    # --------------------------------------------------------

    for device in devices:

        ip_address = device["ip_address"]

        if ip_address not in candidate_ips:

            # No qualifying discovery evidence.
            # Do not pretend this device was examined.

            device.update({
                "identification_status": "Not assessed",
                "hostname": None,
                "hostname_source": None,
                "hostname_lookup_status": "Not attempted",
                "mac_vendor": None,
                "vendor_source": None,
                "vendor_lookup_status": "Not attempted",
                "device_type": None,
                "classification_status": "Not assessed",
                "classification_confidence": "Not assessed",
                "classification_source": "Device not selected for identification",
                "classification_evidence": []
            })

            continue

        # ----------------------------------------------------
        # This device qualifies for identification.
        # ----------------------------------------------------

        device["identification_status"] = "Assessed"

        dns_result = dns_results.get(
            ip_address,
            {
                "hostname": None,
                "status": "No lookup result"
            }
        )

        hostname = dns_result["hostname"]

        if hostname:
            hostname_count += 1

        device["hostname"] = hostname
        device["hostname_source"] = (
            "Reverse DNS" if hostname else None
        )
        device["hostname_lookup_status"] = dns_result["status"]

        # ----------------------------------------------------
        # MAC vendor identification
        # ----------------------------------------------------

        vendor, vendor_source, vendor_status = identify_mac_vendor(
            device.get("mac_address"),
            vendors
        )

        if vendor:
            vendor_count += 1

        device["mac_vendor"] = vendor
        device["vendor_source"] = vendor_source
        device["vendor_lookup_status"] = vendor_status

        # ----------------------------------------------------
        # Device classification
        # ----------------------------------------------------

        classification = classify_device(hostname)

        device.update(classification)

        if classification["device_type"] == "Unknown":

            device["classification_status"] = "Insufficient evidence"
            insufficient_evidence_count += 1

        else:

            device["classification_status"] = "Classified"
            classified_count += 1

        device_type = classification["device_type"]

        classification_counts[device_type] = (
            classification_counts.get(device_type, 0) + 1
        )

    # --------------------------------------------------------
    # Identification summary
    # --------------------------------------------------------

    inventory["device_identification"] = {

        "identification_method": [
            "ICMP discovery evidence",
            "MAC address availability",
            "Reverse DNS hostname lookup",
            "IEEE MA-L manufacturer lookup",
            "Hostname-based device classification"
        ],

        "total_devices": len(devices),

        "devices_assessed": len(candidates),

        "devices_not_assessed": len(devices) - len(candidates),

        "reverse_dns": {
            "method": "getent hosts",
            "devices_with_hostnames": hostname_count,
            "devices_without_hostnames": len(candidates) - hostname_count
        },

        "mac_vendor_identification": {
            "database": "IEEE MA-L",
            "database_file": VENDOR_DATABASE_FILE.name,
            "database_status": database_status,
            "records_loaded": len(vendors),
            "manufacturers_identified": vendor_count,
            "vendor_not_used_for_device_classification": True
        },

        "device_classification": {
            "method": "Reverse DNS hostname pattern matching",
            "devices_classified": classified_count,
            "devices_with_insufficient_evidence": insufficient_evidence_count,
            "devices_not_assessed": len(devices) - len(candidates),
            "device_type_counts": classification_counts
        }
    }

    return inventory


# ============================================================
# 6. DISPLAY INVENTORY REPORT
# ============================================================

def display_inventory(inventory):

    discovery = inventory["network_discovery"]
    identification = inventory["device_identification"]

    print()
    print("=" * 65)
    print("NETWORK INVENTORY V6")
    print("DEVICE IDENTIFICATION AND CLASSIFICATION")
    print("=" * 65)

    print()
    print("NETWORK DISCOVERY SUMMARY")
    print("-" * 65)

    print(f"Target network: {discovery['target_network']}")
    print(f"Addresses scanned: {discovery['total_addresses_scanned']}")
    print(f"ICMP responders: {discovery['responding_devices']}")
    print(f"Devices with MAC addresses: {discovery['devices_with_mac_addresses']}")

    print()
    print("IDENTIFICATION SUMMARY")
    print("-" * 65)

    print(f"Total device records: {identification['total_devices']}")
    print(f"Devices assessed: {identification['devices_assessed']}")
    print(f"Devices not assessed: {identification['devices_not_assessed']}")

    print(
        "Hostnames discovered: "
        f"{identification['reverse_dns']['devices_with_hostnames']}"
    )

    vendor_info = identification["mac_vendor_identification"]

    print(
        "IEEE database status: "
        f"{vendor_info['database_status']}"
    )

    print(
        "IEEE records loaded: "
        f"{vendor_info['records_loaded']}"
    )

    print(
        "Manufacturers identified: "
        f"{vendor_info['manufacturers_identified']}"
    )

    classification = identification["device_classification"]

    print(
        "Devices classified: "
        f"{classification['devices_classified']}"
    )

    print(
        "Insufficient classification evidence: "
        f"{classification['devices_with_insufficient_evidence']}"
    )

    print()
    print("DEVICE IDENTIFICATION DETAILS")
    print("-" * 65)

    for device in discovery["devices"]:

        if device["identification_status"] != "Assessed":
            continue

        print()
        print(f"IP address: {device['ip_address']}")
        print(f"Identification: {device['identification_status']}")
        print(f"ICMP responding: {device['responding_to_icmp']}")
        print(f"MAC address: {device.get('mac_address')}")
        print(f"Hostname: {device.get('hostname')}")
        print(f"Hostname lookup: {device['hostname_lookup_status']}")
        print(f"MAC manufacturer: {device.get('mac_vendor')}")
        print(f"Vendor lookup: {device['vendor_lookup_status']}")
        print(f"Device type: {device.get('device_type')}")
        print(f"Classification status: {device['classification_status']}")
        print(
            "Classification confidence: "
            f"{device['classification_confidence']}"
        )
        print(
            "Classification source: "
            f"{device['classification_source']}"
        )

        if device["classification_evidence"]:
            print(
                "Classification evidence: "
                + "; ".join(device["classification_evidence"])
            )

    print()
    print("CLASSIFICATION COUNTS")
    print("-" * 65)

    for device_type, count in classification["device_type_counts"].items():
        print(f"{device_type}: {count}")

    print()
    print("=" * 65)


# ============================================================
# 7. EXPORT JSON INVENTORY
# ============================================================

def export_inventory(inventory):

    try:
        with JSON_OUTPUT_FILE.open(
            mode="w",
            encoding="utf-8"
        ) as file:

            json.dump(
                inventory,
                file,
                indent=4
            )

        print(f"JSON export successful: {JSON_OUTPUT_FILE}")

    except OSError as error:
        print(f"JSON export failed: {error}")


# ============================================================
# 8. MAIN PROGRAM
# ============================================================

def main():

    print("=" * 65)
    print("NETWORK INVENTORY V6")
    print("AUTHORIZED NETWORK DISCOVERY")
    print("=" * 65)

    print()
    print("Collecting network information...")

    # Reuse the proven V5 discovery engine.
    inventory = v5.collect_network_inventory()

    # Update schema version for V6.
    inventory["schema_version"] = "6.0"

    # Add V6 identification information.
    inventory = identify_devices(inventory)

    # Display results.
    display_inventory(inventory)

    # Export results.
    export_inventory(inventory)


if __name__ == "__main__":
    main()
