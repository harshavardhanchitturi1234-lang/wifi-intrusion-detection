"""
Email Alert Module — WiFi Shield.

Sends email alerts when unauthorized devices are detected.
Features:
  - In-memory tracking to prevent spam
  - When device disappears, alert is cleared
  - Reconnecting device triggers a NEW alert
  - Credentials from .env (never hardcoded)
"""
import smtplib
import os
import threading
from datetime import datetime
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from backend.logger import logger
from config.settings import EMAIL_USER, EMAIL_PASS, EMAIL_RECEIVER

# ── In-memory alert tracking ──────────────────────────────────
# This set tracks which MACs have been alerted in the CURRENT session.
# When a device disappears from the network, it's removed from this set.
# If the device reconnects, it will be treated as NEW → email sent again.
_alerted_macs = set()
_alert_lock = threading.Lock()


def has_been_alerted(mac):
    """Check if an alert has already been sent for this MAC (in-memory)."""
    with _alert_lock:
        return mac.lower() in _alerted_macs


def mark_as_alerted(mac):
    """Mark a MAC as alerted (in-memory)."""
    with _alert_lock:
        _alerted_macs.add(mac.lower())


def clear_alert(mac):
    """Clear the alert flag for a device (e.g., when allowed or blocked)."""
    with _alert_lock:
        _alerted_macs.discard(mac.lower())


def cleanup_disappeared_devices(current_online_macs):
    """
    Remove alert flags for devices that are NO LONGER online.
    This means if they reconnect later, a new email will be sent.
    
    Args:
        current_online_macs: set of MAC addresses currently seen on network
    """
    with _alert_lock:
        # Find MACs that were alerted but are no longer online
        disappeared = _alerted_macs.copy() - current_online_macs
        for mac in disappeared:
            logger.debug(f"Device {mac} disappeared — clearing alert flag")
            _alerted_macs.discard(mac)


def send_intrusion_alert(mac, ip):
    """
    Send an email alert for an unauthorized device.
    
    Rules:
    - Only sends if device has NOT been alerted yet (in-memory check)
    - When device disappears and reconnects → treated as NEW → email sent
    - No spam: same device online continuously = only 1 email
    """
    mac = mac.lower()

    # Already alerted for this connection session? Skip.
    if has_been_alerted(mac):
        logger.debug(f"Alert already sent for {mac}, skipping")
        return False

    # Validate email config
    if not EMAIL_USER or not EMAIL_PASS:
        logger.error("Email credentials not configured. Set EMAIL_USER and EMAIL_PASS in .env")
        mark_as_alerted(mac)
        return False

    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    subject = "⚠ WiFi Intrusion Detected — Unauthorized Device"
    body = f"""
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
  ⚠  WIFI INTRUSION ALERT
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

An unauthorized device has connected to your network.

  📍 IP Address:   {ip}
  🔗 MAC Address:  {mac}
  🕐 Detected at:  {timestamp}

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
Action Required: Open the WiFi Shield Dashboard to Allow or Block this device.
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
"""

    msg = MIMEMultipart()
    msg["Subject"] = subject
    msg["From"] = EMAIL_USER
    msg["To"] = EMAIL_RECEIVER
    msg.attach(MIMEText(body, "plain"))

    try:
        server = smtplib.SMTP("smtp.gmail.com", 587)
        server.starttls()
        server.login(EMAIL_USER, EMAIL_PASS)
        server.sendmail(EMAIL_USER, EMAIL_RECEIVER, msg.as_string())
        server.quit()

        mark_as_alerted(mac)
        logger.info(f"EMAIL SENT: Intrusion alert for {mac} ({ip}) at {timestamp}")
        return True

    except Exception as e:
        logger.error(f"EMAIL FAILED for {mac}: {e}")
        return False