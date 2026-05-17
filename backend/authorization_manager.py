"""
Authorization Manager — WiFi Intrusion Detection System.

Manages the list of authorized (allowed) devices.
Stores device MACs in data/allowed_devices.json.
No device limit — any number of devices can be authorized.
"""
import json
import os
from backend.logger import logger
from config.settings import ALLOWED_DEVICES_FILE

# Ensure data directory exists
os.makedirs(os.path.dirname(ALLOWED_DEVICES_FILE), exist_ok=True)


def load_allowed_devices():
    """Load the list of authorized MAC addresses from JSON file."""
    try:
        if os.path.exists(ALLOWED_DEVICES_FILE):
            with open(ALLOWED_DEVICES_FILE, "r") as f:
                devices = json.load(f)
                return devices
        return []
    except (json.JSONDecodeError, IOError) as e:
        logger.error(f"Error loading allowed devices: {e}")
        return []


def save_allowed_devices(devices):
    """Save the list of authorized MAC addresses to JSON file."""
    try:
        with open(ALLOWED_DEVICES_FILE, "w") as f:
            json.dump(devices, f, indent=4)
        logger.debug(f"Saved {len(devices)} allowed device(s)")
    except IOError as e:
        logger.error(f"Error saving allowed devices: {e}")


def is_authorized(mac):
    """Check if a MAC address is in the authorized list."""
    devices = load_allowed_devices()
    return mac.lower() in [d.lower() for d in devices]


def add_device(mac):
    """
    Add a device to the authorized list.
    No device limit — unlimited devices can be authorized.
    """
    mac = mac.lower()
    devices = load_allowed_devices()

    if mac not in [d.lower() for d in devices]:
        devices.append(mac)
        save_allowed_devices(devices)
        logger.info(f"AUTHORIZED: Device {mac} added to allowed list")
    else:
        logger.warning(f"Device {mac} is already authorized")


def remove_device(mac):
    """Remove a device from the authorized list."""
    mac = mac.lower()
    devices = load_allowed_devices()
    devices_lower = [d.lower() for d in devices]

    if mac in devices_lower:
        idx = devices_lower.index(mac)
        devices.pop(idx)
        save_allowed_devices(devices)
        logger.info(f"DE-AUTHORIZED: Device {mac} removed from allowed list")
    else:
        logger.warning(f"Device {mac} not found in authorized list")