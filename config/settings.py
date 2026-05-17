"""
Configuration settings for WiFi Intrusion Detection System.
Loads sensitive credentials from .env file instead of hardcoding.
"""
import os
from dotenv import load_dotenv

# Load environment variables from .env file
load_dotenv(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), '.env'))

# Email configuration (from .env — never hardcoded)
EMAIL_USER = os.getenv("EMAIL_USER", "")
EMAIL_PASS = os.getenv("EMAIL_PASS", "")
EMAIL_RECEIVER = os.getenv("EMAIL_RECEIVER", "")

# Scan settings
SCAN_THREADS = 50          # Threads for parallel ping sweep (higher = faster)
PING_TIMEOUT = 1           # Seconds to wait for each ping response
AUTO_REFRESH_INTERVAL = 5  # Dashboard auto-refresh interval in seconds

# File paths
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATA_DIR = os.path.join(BASE_DIR, "data")
ALLOWED_DEVICES_FILE = os.path.join(DATA_DIR, "allowed_devices.json")
BLOCKED_DEVICES_FILE = os.path.join(DATA_DIR, "blocked_devices.json")
ALERTED_DEVICES_FILE = os.path.join(DATA_DIR, "alerted_devices.json")
LOG_FILE = os.path.join(DATA_DIR, "events.log")