"""
Intrusion Detector Module — WiFi Intrusion Detection System.
Core detection logic is now handled in frontend/app.py classify_devices().
This module is kept for potential future standalone use.
"""
from backend.device_scanner import scan_devices
from backend.authorization_manager import is_authorized
from backend.block_manager import is_blocked
from backend.email_alert import send_intrusion_alert
from backend.logger import logger


def detect_intrusions():
    """
    Scan network and identify unauthorized devices.
    Returns list of unauthorized devices and sends alerts.
    """
    devices = scan_devices()
    unauthorized = []

    for device in devices:
        mac = device["mac"]
        ip = device["ip"]

        if is_blocked(mac):
            continue

        if not is_authorized(mac):
            unauthorized.append(device)
            send_intrusion_alert(mac, ip)
            logger.warning(f"INTRUSION: Unauthorized device {mac} ({ip})")

    return unauthorized
