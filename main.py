"""
WiFi Shield — CLI Entry Point.

For the web dashboard, run: python frontend/app.py
This file provides a simple CLI interface for quick testing.
"""
import sys
import os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from backend.device_scanner import scan_devices
from backend.authorization_manager import is_authorized, add_device
from backend.block_manager import block_device, is_blocked
from backend.email_alert import send_intrusion_alert
from backend.logger import logger


def main():
    logger.info("=" * 50)
    logger.info("WiFi Shield — CLI Mode")
    logger.info("=" * 50)

    devices = scan_devices()

    if not devices:
        logger.info("No devices found on the network.")
        return

    print(f"\n{'═' * 40}")
    print(f"  Connected Devices: {len(devices)}")
    print(f"{'═' * 40}\n")

    for device in devices:
        ip = device["ip"]
        mac = device["mac"]

        print(f"  IP:  {ip}")
        print(f"  MAC: {mac}")

        if is_blocked(mac):
            print("  Status: 🚫 BLOCKED\n")
            continue

        if is_authorized(mac):
            print("  Status: ✅ Authorized\n")
        else:
            print("  Status: ⚠ UNAUTHORIZED")
            send_intrusion_alert(mac, ip)

            choice = input("  [1] Allow  [2] Block  [3] Ignore: ").strip()

            if choice == "1":
                add_device(mac)
                print("  → Device authorized\n")
            elif choice == "2":
                block_device(mac)
                print("  → Device blocked\n")
            else:
                print("  → Device ignored\n")


if __name__ == "__main__":
    main()