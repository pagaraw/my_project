# Authorized Network Discovery & IT Telemetry Center (`my_project`)

A lightweight, Python-based local network discovery, device intelligence, and telemetry pipeline built for authorized SOHO/SMB network assessments.

## Features (MVP 1 — `network_inventory_v7.py`)
- **Concurrent LAN Discovery:** Scans target IPv4 CIDR subnets using ICMP echo, Linux neighbor tables, and Windows ARP fallback integration.
- **Multi-Signal Device Intelligence:** Combines IEEE MA-L OUI manufacturer lookups (`40,554+` records), locally administered (randomized) MAC bit detection, reverse DNS (`getent hosts`), and a fast Top-5 TCP service probe (`22/SSH`, `53/DNS`, `80/HTTP`, `443/HTTPS`, `445/SMB`).
- **Defensive Error Handling:** Gracefully handles missing OUI files, DNS timeouts, malformed MAC addresses, and unreachable hosts while guaranteeing valid JSON output.
- **CLI Operability:** Configurable via command-line flags with no source code edits required.

## Usage
```bash
# Scan auto-detected local subnet with Top-5 TCP service probe
python3 network_inventory_v7.py

# Scan a specific authorized subnet and save to a custom file
python3 network_inventory_v7.py --target 10.0.0.0/24 --output examples/custom_scan.json

# Run faster discovery without TCP port probing
python3 network_inventory_v7.py --no-ports
```

## Scope & Methodology Limitation
> **Important:** This tool discovers and classifies devices for which it gathers **observable network evidence** (ICMP echo responses, ARP/neighbor cache entries, reverse DNS records, or responding TCP ports). It does **not** guarantee discovery of silent, firewalled, powered-off, or VLAN-isolated hosts on the physical network. Use only on networks you own or have explicit authorization to assess.
