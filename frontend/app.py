"""
Flask Web Application — WiFi Shield.

Routes:
  /             → Dashboard
  /manage       → Device Management page
  /api/devices  → JSON endpoint for AJAX auto-refresh
  /api/scan     → Trigger a manual scan
  /action       → POST endpoint for device actions
"""
import sys
import os
import threading
import time
from datetime import datetime

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from flask import Flask, render_template, request, redirect, jsonify
from backend.device_scanner import scan_devices
from backend.authorization_manager import is_authorized, add_device, remove_device
from backend.block_manager import load_blocked_devices, block_device, unblock_device, is_blocked
from backend.email_alert import send_intrusion_alert, clear_alert, cleanup_disappeared_devices
from backend.logger import logger
from config.settings import AUTO_REFRESH_INTERVAL

app = Flask(__name__)

# ── Global scan state ──────────────────────────────────────────────
_scan_cache = {
    "authorized": [],
    "unauthorized": [],
    "blocked": [],
    "intrusion": False,
    "total": 0,
    "last_scan": None,
    "scanning": False
}
_scan_lock = threading.Lock()


def classify_devices():
    """
    Scan network and classify devices. FRESH scan every time.
    Only currently-online devices are shown. Disconnected devices
    are automatically removed.
    """
    # Get FRESH device list from scanner
    devices = scan_devices()
    logger.info(f"Scanned {len(devices)} device(s)")

    authorized_devices = []
    unauthorized_devices = []
    blocked_devices = []
    intrusion = False

    # Current scan MACs — used to clean up stale alerts
    current_macs = set()

    # Classify ONLY currently online devices
    for d in devices:
        mac = d["mac"]
        ip = d["ip"]
        current_macs.add(mac.lower())

        if is_blocked(mac):
            d["status"] = "Blocked"
            blocked_devices.append(d)
            continue

        if is_authorized(mac):
            d["status"] = "Authorized"
            authorized_devices.append(d)
        else:
            d["status"] = "Unauthorized"
            unauthorized_devices.append(d)
            intrusion = True
            # Send email alert (dedup handled inside)
            send_intrusion_alert(mac, ip)

    # Clean up alerts for devices that have disconnected
    # So if they reconnect later, a NEW email is sent
    cleanup_disappeared_devices(current_macs)

    return {
        "authorized": authorized_devices,
        "unauthorized": unauthorized_devices,
        "blocked": blocked_devices,
        "intrusion": intrusion,
        "total": len(devices)
    }


def background_scan():
    """Run a scan and cache the results."""
    global _scan_cache
    with _scan_lock:
        _scan_cache["scanning"] = True

    try:
        data = classify_devices()
        data["last_scan"] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        data["scanning"] = False
        with _scan_lock:
            _scan_cache = data
    except Exception as e:
        logger.error(f"Background scan failed: {e}")
        with _scan_lock:
            _scan_cache["scanning"] = False


def auto_scan_loop():
    """Continuously scan in background at configured interval."""
    while True:
        background_scan()
        time.sleep(AUTO_REFRESH_INTERVAL)


# ── Routes ──────────────────────────────────────────────────────────

@app.route("/")
def index():
    return render_template("dashboard.html")


@app.route("/manage")
def manage():
    return render_template("manage.html")


@app.route("/api/devices")
def api_devices():
    with _scan_lock:
        return jsonify(_scan_cache)


@app.route("/api/scan", methods=["POST"])
def api_scan():
    thread = threading.Thread(target=background_scan, daemon=True)
    thread.start()
    return jsonify({"status": "scan_started"})


@app.route("/action", methods=["POST"])
def take_action():
    mac = request.form.get("mac", "").strip().lower()
    action = request.form.get("action", "").strip()
    is_ajax = request.headers.get("X-Requested-With") == "XMLHttpRequest"

    if not mac:
        if is_ajax:
            return jsonify({"status": "error", "message": "Empty MAC"})
        return redirect("/")

    if action == "allow":
        add_device(mac)
        if is_blocked(mac):
            unblock_device(mac)
        clear_alert(mac)
        logger.info(f"ACTION: Allowed device {mac}")

    elif action == "block":
        block_device(mac)
        if is_authorized(mac):
            remove_device(mac)
        clear_alert(mac)
        logger.info(f"ACTION: Blocked device {mac}")

    elif action == "remove_auth":
        remove_device(mac)
        logger.info(f"ACTION: Removed authorization for {mac}")

    elif action == "remove_block":
        unblock_device(mac)
        clear_alert(mac)
        logger.info(f"ACTION: Unblocked device {mac}")

    # Trigger rescan after action
    thread = threading.Thread(target=background_scan, daemon=True)
    thread.start()

    if is_ajax:
        return jsonify({"status": "ok", "action": action, "mac": mac})
    return redirect("/")


if __name__ == "__main__":
    logger.info("=" * 50)
    logger.info("WiFi Shield — Starting Dashboard")
    logger.info("=" * 50)

    scan_thread = threading.Thread(target=auto_scan_loop, daemon=True)
    scan_thread.start()

    init_thread = threading.Thread(target=background_scan, daemon=True)
    init_thread.start()

    app.run(debug=True, host="0.0.0.0", port=5000, use_reloader=False)