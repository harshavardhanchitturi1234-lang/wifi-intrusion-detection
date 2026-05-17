"""
Device Scanner Module — WiFi Intrusion Detection System.

Scans ALL local network interfaces for connected devices.
Features:
  - Detects ALL interfaces (WiFi, Hotspot, Ethernet)
  - Ping sweep populates ARP cache before reading
  - Cross-platform support (Windows / Linux / macOS)
  - Threaded parallel scanning for speed
  - Safe subprocess calls (no shell=True)
"""
import subprocess
import re
import platform
import socket
import concurrent.futures
from backend.logger import logger
from config.settings import SCAN_THREADS, PING_TIMEOUT


def get_all_interfaces():
    """
    Detect ALL active network interfaces with their IPs and subnet prefixes.
    On Windows, parses ipconfig output to find every IPv4 address.
    This ensures hotspot interfaces (192.168.137.x) are discovered too.
    """
    interfaces = []
    system = platform.system().lower()

    try:
        if system == "windows":
            result = subprocess.run(
                ["ipconfig"],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=10
            )
            # Find all IPv4 addresses from ipconfig output
            for line in result.stdout.splitlines():
                if "IPv4" in line or "IPv4 Address" in line:
                    match = re.search(r":\s*(\d+\.\d+\.\d+\.\d+)", line)
                    if match:
                        ip = match.group(1)
                        if ip.startswith("127."):
                            continue
                        parts = ip.split(".")
                        subnet = ".".join(parts[:3]) + "."
                        interfaces.append({"ip": ip, "subnet": subnet})
        else:
            # Linux / macOS
            try:
                result = subprocess.run(
                    ["ip", "-4", "addr", "show"],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    timeout=10
                )
                output = result.stdout
            except FileNotFoundError:
                result = subprocess.run(
                    ["ifconfig"],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    timeout=10
                )
                output = result.stdout

            matches = re.findall(r"inet\s+(\d+\.\d+\.\d+\.\d+)", output)
            for ip in matches:
                if ip.startswith("127."):
                    continue
                parts = ip.split(".")
                subnet = ".".join(parts[:3]) + "."
                interfaces.append({"ip": ip, "subnet": subnet})

    except Exception as e:
        logger.error(f"Failed to enumerate interfaces: {e}")

    # Fallback: socket method
    if not interfaces:
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect(("8.8.8.8", 80))
            ip = s.getsockname()[0]
            s.close()
            parts = ip.split(".")
            subnet = ".".join(parts[:3]) + "."
            interfaces.append({"ip": ip, "subnet": subnet})
        except Exception:
            pass

    return interfaces


def ping_host(ip):
    """Ping a single host to force ARP cache population."""
    try:
        system = platform.system().lower()
        if system == "windows":
            cmd = ["ping", "-n", "1", "-w", str(PING_TIMEOUT * 1000), ip]
        else:
            cmd = ["ping", "-c", "1", "-W", str(PING_TIMEOUT), ip]

        subprocess.run(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=PING_TIMEOUT + 2
        )
    except Exception:
        pass


def ping_sweep(subnet_prefix):
    """
    Ping sweep the entire /24 subnet to populate the ARP cache.
    This is CRITICAL — without it, devices won't appear in ARP table.
    """
    logger.info(f"Ping sweeping {subnet_prefix}0/24 ...")
    ips = [f"{subnet_prefix}{i}" for i in range(1, 255)]

    with concurrent.futures.ThreadPoolExecutor(max_workers=SCAN_THREADS) as executor:
        executor.map(ping_host, ips)

    logger.info(f"Ping sweep complete for {subnet_prefix}0/24")


def get_arp_entries():
    """
    Read the system ARP table and return all valid entries.
    Filters out broadcast MACs and invalid entries.
    """
    entries = []
    try:
        result = subprocess.run(
            ["arp", "-a"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=10
        )

        # Match IP + MAC patterns (handles both - and : separators)
        pattern = r"(\d+\.\d+\.\d+\.\d+)\s+([\da-fA-F]{2}[:\-][\da-fA-F]{2}[:\-][\da-fA-F]{2}[:\-][\da-fA-F]{2}[:\-][\da-fA-F]{2}[:\-][\da-fA-F]{2})"
        matches = re.findall(pattern, result.stdout)

        for ip, mac in matches:
            mac_clean = mac.lower().replace(":", "-")
            # Skip broadcast MAC
            if mac_clean == "ff-ff-ff-ff-ff-ff":
                continue
            # Skip multicast MACs (01-xx-xx-xx-xx-xx)
            if mac_clean.startswith("01-"):
                continue
            entries.append({"ip": ip, "mac": mac_clean})

    except Exception as e:
        logger.error(f"Failed to read ARP table: {e}")

    return entries


def scan_devices():
    """
    Full network scan across ALL interfaces.

    Steps:
      1. Enumerate all network interfaces (WiFi, hotspot, ethernet)
      2. Ping sweep each /24 subnet to populate ARP cache
      3. Read ARP table for all discovered entries
      4. Filter to our subnets, exclude own IPs, deduplicate
      5. Return list of active devices [{"ip": ..., "mac": ...}]
    """
    interfaces = get_all_interfaces()
    if not interfaces:
        logger.error("No active network interfaces found.")
        return []

    subnets = set()
    my_ips = set()

    for iface in interfaces:
        subnets.add(iface["subnet"])
        my_ips.add(iface["ip"])
        logger.info(f"Interface detected: {iface['ip']} (subnet: {iface['subnet']}*)")

    # Ping sweep ALL subnets to populate ARP
    for subnet in subnets:
        ping_sweep(subnet)

    # Read ARP table after ping sweep
    arp_entries = get_arp_entries()
    logger.debug(f"ARP table contains {len(arp_entries)} valid entries")

    # Filter, deduplicate, and build device list
    devices = []
    seen_macs = set()

    for entry in arp_entries:
        ip = entry["ip"]
        mac = entry["mac"]

        # Must be on one of our subnets
        ip_prefix = ".".join(ip.split(".")[:3]) + "."
        if ip_prefix not in subnets:
            continue

        # Skip our own machine's IPs
        if ip in my_ips:
            continue

        # Skip duplicate MACs
        if mac in seen_macs:
            continue
        seen_macs.add(mac)

        devices.append({"ip": ip, "mac": mac})

    print(f"[DEBUG] Detected devices: {devices}")
    logger.info(f"Scan complete: {len(devices)} active device(s) found")
    return devices