import subprocess
import ipaddress
import socket
import json
import platform

from pathlib import Path
from datetime import datetime, timezone
from concurrent.futures import ThreadPoolExecutor, as_completed


# ============================================================
# NETWORK INVENTORY V5
# Network discovery, Windows MAC enrichment, and JSON export
# ============================================================


# 1. APPLICATION CONFIGURATION

SCRIPT_DIRECTORY = Path(__file__).resolve().parent

JSON_OUTPUT_FILE = SCRIPT_DIRECTORY / "network_inventory_v5.json"

DNS_TEST_HOSTNAME = "google.com"

DISCOVERY_NETWORK = "10.0.0.0/24"

MAX_WORKERS = 32

POWERSHELL_EXECUTABLE = "powershell.exe"


# 2. EXECUTE LINUX COMMANDS

def run_command(command, timeout=5):

    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False
        )

        if result.returncode == 0:
            return result.stdout.strip()

        return ""

    except (OSError, subprocess.TimeoutExpired):
        return ""


# 3. COLLECT SYSTEM INFORMATION

def get_system_information():

    return {
        "hostname": socket.gethostname(),
        "operating_system": platform.system().lower(),
        "python_version": platform.python_version(),
        "collected_at_utc": datetime.now(
            timezone.utc
        ).isoformat()
    }


# 4. COLLECT NETWORK INTERFACE INFORMATION

def get_interface_macs():

    output = run_command(["ip", "-o", "link", "show"])

    mac_addresses = {}

    for line in output.splitlines():

        fields = line.split()

        if len(fields) < 2:
            continue

        interface_name = fields[1].rstrip(":")

        if "link/ether" in fields:

            index = fields.index("link/ether")

            if index + 1 < len(fields):

                mac_addresses[interface_name] = fields[index + 1]

    return mac_addresses


def get_network_interfaces():

    output = run_command(["ip", "-o", "-4", "addr", "show"])

    mac_addresses = get_interface_macs()

    interfaces = []

    for line in output.splitlines():

        fields = line.split()

        if len(fields) < 4:
            continue

        interface_name = fields[1].rstrip(":")

        if "inet" not in fields:
            continue

        index = fields.index("inet")

        if index + 1 >= len(fields):
            continue

        try:
            interface = ipaddress.ip_interface(fields[index + 1])

            network = interface.network

            if network.prefixlen <= 30:
                usable_hosts = network.num_addresses - 2
            else:
                usable_hosts = network.num_addresses

            interfaces.append({

                "interface": interface_name,

                "ip_address": str(interface.ip),

                "prefix": interface.network.prefixlen,

                "mac_address": mac_addresses.get(
                    interface_name,
                    "Not available"
                ),

                "subnet_mask": str(network.netmask),

                "network_address": str(network.network_address),

                "broadcast_address": str(network.broadcast_address),

                "total_addresses": network.num_addresses,

                "usable_hosts": usable_hosts

            })

        except ValueError:
            continue

    return interfaces


# 5. COLLECT DEFAULT GATEWAY

def get_default_gateway():

    output = run_command(["ip", "route", "show", "default"])

    for line in output.splitlines():

        fields = line.split()

        gateway = None
        interface = None

        if "via" in fields:
            index = fields.index("via")

            if index + 1 < len(fields):
                gateway = fields[index + 1]

        if "dev" in fields:
            index = fields.index("dev")

            if index + 1 < len(fields):
                interface = fields[index + 1]

        if gateway:
            return {
                "ip_address": gateway,
                "interface": interface
            }

    return None


# 6. COLLECT DNS CONFIGURATION

def get_dns_servers():

    dns_servers = []

    try:

        with open("/etc/resolv.conf", "r") as file:

            for line in file:

                fields = line.split()

                if len(fields) >= 2 and fields[0] == "nameserver":

                    if fields[1] not in dns_servers:
                        dns_servers.append(fields[1])

    except OSError:
        pass

    return dns_servers


# 7. TEST DNS RESOLUTION

def resolve_hostname(hostname):

    addresses = []

    try:

        results = socket.getaddrinfo(
            hostname,
            None,
            type=socket.SOCK_STREAM
        )

        for result in results:

            address = result[4][0]

            if address not in addresses:
                addresses.append(address)

        return {
            "hostname": hostname,
            "addresses": addresses,
            "success": True
        }

    except socket.gaierror as error:

        return {
            "hostname": hostname,
            "addresses": [],
            "success": False,
            "error": str(error)
        }


# 8. DISCOVER DEVICES USING ICMP PING

def ping_host(ip_address):

    try:

        result = subprocess.run(
            [
                "ping",
                "-n",
                "-c", "1",
                "-W", "1",
                str(ip_address)
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=3,
            check=False
        )

        return result.returncode == 0

    except (OSError, subprocess.TimeoutExpired):
        return False


def scan_network(network_range):

    network = ipaddress.ip_network(
        network_range,
        strict=True
    )

    addresses = list(network.hosts())

    results = []

    print()
    print("NETWORK DISCOVERY")
    print("TARGET NETWORK:", network_range)
    print("ADDRESSES TO TEST:", len(addresses))
    print("MAXIMUM CONCURRENT WORKERS:", MAX_WORKERS)
    print()
    print("Scanning authorized network...")

    with ThreadPoolExecutor(
        max_workers=MAX_WORKERS
    ) as executor:

        futures = {
            executor.submit(ping_host, address): address
            for address in addresses
        }

        for future in as_completed(futures):

            address = futures[future]

            try:
                responded = future.result()

            except Exception:
                responded = False

            results.append({

                "ip_address": str(address),

                "responding_to_icmp": responded,

                "status": (
                    "Responding"
                    if responded
                    else "No ICMP response"
                ),

                "mac_address": None,

                "mac_source": None,

                "neighbor_state": None,

                "interface_alias": None

            })

    results.sort(
        key=lambda item: ipaddress.ip_address(
            item["ip_address"]
        )
    )

    return results


# 9. COLLECT AVAILABLE WSL MAC ADDRESSES

def get_neighbor_table():

    output = run_command(["ip", "neigh", "show"])

    neighbors = {}

    for line in output.splitlines():

        fields = line.split()

        if not fields:
            continue

        ip_address = fields[0]

        if "lladdr" in fields:

            index = fields.index("lladdr")

            if index + 1 < len(fields):

                neighbors[ip_address] = fields[index + 1]

    return neighbors


def enrich_device_inventory(devices):

    neighbors = get_neighbor_table()

    for device in devices:

        mac_address = neighbors.get(device["ip_address"])

        if mac_address:

            device["mac_address"] = mac_address

            device["mac_source"] = "WSL neighbor table"

    return devices


# 10. COLLECT WINDOWS NEIGHBOR TABLE

def normalize_neighbor_state(state):

    state_names = {
        "0": "Incomplete",
        "1": "Unreachable",
        "2": "Delay",
        "3": "Probe",
        "4": "Stale",
        "5": "Reachable",
        "6": "Permanent"
    }

    if state is None:
        return None

    state_text = str(state).strip()

    if state_text in state_names:
        return state_names[state_text]

    return state_text.capitalize()


def get_windows_neighbor_table():

    powershell_command = (
        'Get-NetNeighbor -AddressFamily IPv4 | '
        'Where-Object { '
        '$_.LinkLayerAddress -and '
        '$_.LinkLayerAddress -ne "00-00-00-00-00-00" '
        '} | '
        'Select-Object IPAddress,LinkLayerAddress,State,InterfaceAlias | '
        'ConvertTo-Json -Compress'
    )

    try:

        result = subprocess.run(
            [
                POWERSHELL_EXECUTABLE,
                "-NoProfile",
                "-Command",
                powershell_command
            ],
            capture_output=True,
            text=True,
            timeout=15,
            check=False
        )

        if result.returncode != 0:

            error_message = result.stderr.strip()

            return {}, error_message or "PowerShell command failed"

        if not result.stdout.strip():
            return {}, None

        entries = json.loads(result.stdout)

        if isinstance(entries, dict):
            entries = [entries]

        if not isinstance(entries, list):
            return {}, "Unexpected PowerShell JSON structure"

        network = ipaddress.ip_network(
            DISCOVERY_NETWORK,
            strict=True
        )

        neighbors = {}

        for entry in entries:

            if not isinstance(entry, dict):
                continue

            try:

                ip_address = ipaddress.ip_address(
                    entry["IPAddress"]
                )

                if ip_address not in network:
                    continue

            except (KeyError, ValueError, TypeError):
                continue

            mac_address = str(
                entry.get("LinkLayerAddress", "")
            ).strip().replace("-", ":").lower()

            if not mac_address:
                continue

            if mac_address == "00:00:00:00:00:00":
                continue

            neighbors[str(ip_address)] = {

                "mac_address": mac_address,

                "neighbor_state": normalize_neighbor_state(
                    entry.get("State")
                ),

                "interface_alias": entry.get("InterfaceAlias")

            }

        return neighbors, None

    except subprocess.TimeoutExpired:

        return {}, "PowerShell command timed out"

    except FileNotFoundError:

        return {}, "powershell.exe was not found"

    except (OSError, json.JSONDecodeError) as error:

        return {}, str(error)


# 11. ENRICH DEVICES USING WINDOWS NEIGHBOR DATA


def get_windows_arp_fallback():
    try:
        result = subprocess.run(
            ["arp.exe", "-a"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False
        )
        if result.returncode != 0 or not result.stdout:
            return {}
        network = ipaddress.ip_network(DISCOVERY_NETWORK, strict=True)
        neighbors = {}
        for line in result.stdout.splitlines():
            parts = line.split()
            if len(parts) < 3:
                continue
            try:
                ip_obj = ipaddress.ip_address(parts[0])
                if ip_obj not in network:
                    continue
            except ValueError:
                continue
            mac = parts[1].strip().replace("-", ":").lower()
            if len(mac) == 17 and mac != "ff:ff:ff:ff:ff:ff" and mac != "00:00:00:00:00:00":
                neighbors[str(ip_obj)] = {
                    "mac_address": mac,
                    "neighbor_state": parts[2].capitalize(),
                    "interface_alias": "Windows ARP Cache"
                }
        return neighbors
    except Exception:
        return {}


def enrich_with_windows_neighbors(devices):

    neighbors, error = get_windows_neighbor_table()
    if not neighbors:
        neighbors = get_windows_arp_fallback()
        if neighbors:
            error = None

    matched_devices = 0

    for device in devices:

        neighbor = neighbors.get(device["ip_address"])

        if not neighbor:
            continue

        device["mac_address"] = neighbor["mac_address"]

        device["mac_source"] = "Windows neighbor table"

        device["neighbor_state"] = neighbor["neighbor_state"]

        device["interface_alias"] = neighbor["interface_alias"]

        matched_devices += 1

    return devices, {
        "collection_successful": error is None,
        "error": error,
        "entries_in_target_network": len(neighbors),
        "matched_devices": matched_devices
    }


# 12. COLLECT COMPLETE INVENTORY

def collect_network_inventory():

    print()
    print("Collecting network information...")

    system = get_system_information()

    interfaces = get_network_interfaces()

    gateway = get_default_gateway()

    dns_servers = get_dns_servers()

    dns_resolution = resolve_hostname(DNS_TEST_HOSTNAME)

    devices = scan_network(DISCOVERY_NETWORK)

    devices = enrich_device_inventory(devices)

    devices, windows_collection = enrich_with_windows_neighbors(
        devices
    )

    responding = sum(
        1 for device in devices
        if device["responding_to_icmp"]
    )

    mac_addresses_found = sum(
        1 for device in devices
        if device["mac_address"]
    )

    neighbor_state_counts = {}

    for device in devices:

        state = device["neighbor_state"]

        if state:

            neighbor_state_counts[state] = (
                neighbor_state_counts.get(state, 0) + 1
            )

    inventory = {

        "schema_version": "5.0",

        "system": system,

        "interfaces": interfaces,

        "default_gateway": gateway,

        "dns_servers": dns_servers,

        "dns_resolution": dns_resolution,

        "network_discovery": {

            "target_network": DISCOVERY_NETWORK,

            "discovery_method": "ICMP ping",

            "total_addresses_scanned": len(devices),

            "responding_devices": responding,

            "nonresponding_addresses": len(devices) - responding,

            "devices_with_mac_addresses": mac_addresses_found,

            "windows_neighbor_collection": windows_collection,

            "neighbor_state_counts": neighbor_state_counts,

            "devices": devices

        }

    }

    return inventory


# 13. EXPORT INVENTORY TO JSON

def export_inventory(inventory):

    try:

        with open(
            JSON_OUTPUT_FILE,
            "w",
            encoding="utf-8"
        ) as file:

            json.dump(
                inventory,
                file,
                indent=4
            )

        print()
        print("JSON EXPORT SUCCESSFUL")
        print("FILE:", JSON_OUTPUT_FILE)

        return True

    except OSError as error:

        print("JSON EXPORT FAILED:", error)

        return False


# 14. DISPLAY INVENTORY

def display_inventory(inventory):

    print()
    print("=" * 60)
    print("NETWORK INVENTORY V5")
    print("=" * 60)

    system = inventory["system"]

    print()
    print("SYSTEM INFORMATION")
    print("HOSTNAME:", system["hostname"])
    print("OPERATING SYSTEM:", system["operating_system"])
    print("PYTHON VERSION:", system["python_version"])
    print("COLLECTED AT UTC:", system["collected_at_utc"])

    print()
    print("NETWORK INTERFACES")

    for interface in inventory["interfaces"]:

        print()
        print("INTERFACE:", interface["interface"])
        print("IP ADDRESS:", interface["ip_address"])
        print("PREFIX:", interface["prefix"])
        print("MAC ADDRESS:", interface["mac_address"])
        print("SUBNET MASK:", interface["subnet_mask"])
        print("NETWORK ADDRESS:", interface["network_address"])
        print("BROADCAST ADDRESS:", interface["broadcast_address"])
        print("TOTAL ADDRESSES:", interface["total_addresses"])
        print("USABLE HOSTS:", interface["usable_hosts"])

    print()
    print("DEFAULT GATEWAY")

    gateway = inventory["default_gateway"]

    if gateway:
        print("GATEWAY IP:", gateway["ip_address"])
        print("INTERFACE:", gateway["interface"])
    else:
        print("Gateway unavailable")

    print()
    print("DNS CONFIGURATION")

    for server in inventory["dns_servers"]:
        print("DNS SERVER:", server)

    print()
    print("DNS RESOLUTION")

    resolution = inventory["dns_resolution"]

    print("HOSTNAME:", resolution["hostname"])

    for address in resolution["addresses"]:
        print("IP ADDRESS:", address)

    discovery = inventory["network_discovery"]

    print()
    print("=" * 60)
    print("NETWORK DISCOVERY RESULTS")
    print("=" * 60)

    print("TARGET NETWORK:", discovery["target_network"])
    print("ADDRESSES SCANNED:", discovery["total_addresses_scanned"])
    print("RESPONDING TO ICMP:", discovery["responding_devices"])
    print("NO ICMP RESPONSE:", discovery["nonresponding_addresses"])
    print("DEVICES WITH MAC ADDRESSES:", discovery["devices_with_mac_addresses"])

    windows = discovery["windows_neighbor_collection"]

    print()
    print("WINDOWS NEIGHBOR TABLE")
    print(
        "COLLECTION:",
        "Successful" if windows["collection_successful"] else "Failed"
    )
    print("ENTRIES IN TARGET NETWORK:", windows["entries_in_target_network"])
    print("MATCHED DEVICES:", windows["matched_devices"])

    if windows["error"]:
        print("COLLECTION ERROR:", windows["error"])

    print()
    print("NEIGHBOR STATES")

    if discovery["neighbor_state_counts"]:

        for state, count in discovery["neighbor_state_counts"].items():
            print(state + ":", count)

    else:
        print("No neighbor states available")

    print()
    print("DISCOVERED DEVICE INVENTORY")

    for device in discovery["devices"]:

        if (
            device["responding_to_icmp"]
            or device["mac_address"]
        ):

            print()
            print("IP ADDRESS:", device["ip_address"])
            print("ICMP STATUS:", device["status"])
            print(
                "MAC ADDRESS:",
                device["mac_address"] or "Not available"
            )
            print(
                "MAC SOURCE:",
                device["mac_source"] or "Not available"
            )
            print(
                "NEIGHBOR STATE:",
                device["neighbor_state"] or "Not available"
            )
            print(
                "WINDOWS INTERFACE:",
                device["interface_alias"] or "Not available"
            )

    print()
    print("=" * 60)
    print("END OF NETWORK INVENTORY V5")
    print("=" * 60)


# 15. MAIN APPLICATION

def main():

    print()
    print("NETWORK INVENTORY V5")
    print("AUTHORIZED NETWORK DISCOVERY")
    print()

    inventory = collect_network_inventory()

    display_inventory(inventory)

    export_inventory(inventory)


if __name__ == "__main__":
    main()
