"""
Block Manager — WiFi Intrusion Detection System.

Manages the list of blocked devices.
Stores device MACs in data/blocked_devices.json.
"""
import json
import os
from backend.logger import logger
from config.settings import BLOCKED_DEVICES_FILE

# Ensure data directory exists
os.makedirs(os.path.dirname(BLOCKED_DEVICES_FILE), exist_ok=True)


def load_blocked_devices():
    """Load the list of blocked MAC addresses from JSON file."""
    try:
        if os.path.exists(BLOCKED_DEVICES_FILE):
            with open(BLOCKED_DEVICES_FILE, "r") as f:
                return json.load(f)
        return []
    except (json.JSONDecodeError, IOError) as e:
        logger.error(f"Error loading blocked devices: {e}")
        return []


def save_blocked_devices(devices):
    """Save the list of blocked MAC addresses to JSON file."""
    try:
        with open(BLOCKED_DEVICES_FILE, "w") as f:
            json.dump(devices, f, indent=4)
        logger.debug(f"Saved {len(devices)} blocked device(s)")
    except IOError as e:
        logger.error(f"Error saving blocked devices: {e}")


def block_device(mac):
    """Add a device to the blocked list."""
    mac = mac.lower()
    devices = load_blocked_devices()

    if mac not in [d.lower() for d in devices]:
        devices.append(mac)
        save_blocked_devices(devices)
        logger.info(f"BLOCKED: Device {mac} added to block list")
    else:
        logger.warning(f"Device {mac} is already blocked")


def unblock_device(mac):
    """Remove a device from the blocked list."""
    mac = mac.lower()
    devices = load_blocked_devices()
    devices_lower = [d.lower() for d in devices]

    if mac in devices_lower:
        idx = devices_lower.index(mac)
        devices.pop(idx)
        save_blocked_devices(devices)
        logger.info(f"UNBLOCKED: Device {mac} removed from block list")
    else:
        logger.warning(f"Device {mac} not found in block list")


def is_blocked(mac):
    """Check if a MAC address is in the blocked list."""
    devices = load_blocked_devices()
    return mac.lower() in [d.lower() for d in devices]