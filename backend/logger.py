"""
Centralized logging module for WiFi Intrusion Detection System.
Logs all events (connections, alerts, blocking, errors) to data/events.log.
"""
import logging
import os
from config.settings import LOG_FILE

# Ensure data directory exists
os.makedirs(os.path.dirname(LOG_FILE), exist_ok=True)

# Configure the logger
logger = logging.getLogger("wifi_ids")
logger.setLevel(logging.DEBUG)

# File handler — logs everything to file
file_handler = logging.FileHandler(LOG_FILE, encoding="utf-8")
file_handler.setLevel(logging.DEBUG)
file_formatter = logging.Formatter(
    "%(asctime)s | %(levelname)-8s | %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S"
)
file_handler.setFormatter(file_formatter)

# Console handler — logs INFO and above to terminal
console_handler = logging.StreamHandler()
console_handler.setLevel(logging.INFO)
console_formatter = logging.Formatter("%(levelname)s: %(message)s")
console_handler.setFormatter(console_formatter)

# Add handlers (avoid duplicates on re-import)
if not logger.handlers:
    logger.addHandler(file_handler)
    logger.addHandler(console_handler)
