#!/usr/bin/env python3
"""
SECURITY AUDITOR V1 (MVP 3)
Evaluates observable LAN telemetry for SMB security risks and remediation guidance.
"""

import argparse
import json
from datetime import datetime, timezone
from pathlib import Path

PORT_RISK_RULES = {
    22: ("Low-Medium", "SSH Remote Access Exposed", "Ensure key-based authentication only, disable root login, and restrict source IPs."),
    53: ("Info", "DNS Resolver Service Active", "Expected on gateway/router; verify external WAN DNS recursion is disabled."),
    80: ("Medium", "Unencrypted HTTP Service Open", "Redirect HTTP (80) to HTTPS (443) or restrict admin interfaces to local management VLAN."),
    443: ("Low", "HTTPS Web Interface Active", "Verify valid TLS certificates and strong cipher suites; disable default vendor credentials."),
    445: ("High", "SMB File Sharing Exposed on LAN", "Ensure SMBv1 is disabled, require SMB signing, and restrict access via host firewall."),
}


def audit_inventory(inventory: dict) -> dict:
    devices = inventory.get("network_discovery", {}).get("devices", [])
    findings = []
    severity_counts = {"High": 0, "Medium": 0, "Low-Medium": 0, "Low": 0, "Info": 0}

    for dev in devices:
        if dev.get("identification_status") != "Assessed":
            continue
        ip = dev.get("ip_address")
        dtype = dev.get("device_type") or "Unknown"
        vendor = dev.get("mac_vendor") or dev.get("vendor_source") or "Unknown"

        for svc in dev.get("open_tcp_services", []):
            port = svc.get("port")
            if port in PORT_RISK_RULES:
                sev, title, remediation = PORT_RISK_RULES[port]
                severity_counts[sev] = severity_counts.get(sev, 0) + 1
                findings.append({
                    "ip_address": ip,
                    "device_type": dtype,
                    "vendor": vendor,
                    "port": port,
                    "service": svc.get("service"),
                    "severity": sev,
                    "finding": title,
                    "remediation": remediation,
                })

    return {
        "audit_version": "1.0-mvp3",
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "source_target": inventory.get("execution_metadata", {}).get("target_network", "Unknown"),
        "observable_devices_audited": inventory.get("device_identification", {}).get("devices_assessed", 0),
        "total_findings": len(findings),
        "severity_summary": severity_counts,
        "findings": findings,
    }


def main():
    parser = argparse.ArgumentParser(description="SMB LAN Security Posture Auditor (MVP 3)")
    parser.add_argument("-i", "--input", type=Path, default=Path("network_inventory_v7.json"), help="Input V7 JSON path")
    parser.add_argument("-o", "--output", type=Path, default=Path("examples/sample_security_audit.json"), help="Output audit JSON path")
    args = parser.parse_args()

    src = args.input if args.input.exists() else Path("examples/sample_inventory_v7.json")
    inventory = json.loads(src.read_text(encoding="utf-8"))
    report = audit_inventory(inventory)

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=4), encoding="utf-8")

    print("=" * 65)
    print("SECURITY POSTURE AUDIT REPORT (MVP 3)")
    print("=" * 65)
    print(f"Source Inventory : {src}")
    print(f"Devices Audited  : {report['observable_devices_audited']}")
    print(f"Total Findings   : {report['total_findings']}")
    for item in report["findings"]:
        print(f"  [{item['severity']}] {item['ip_address']} ({item['port']}/{item['service']}) - {item['finding']}")
        print(f"     -> Action: {item['remediation']}")
    print("=" * 65)
    print(f"Audit JSON saved: {args.output}")


if __name__ == "__main__":
    main()
