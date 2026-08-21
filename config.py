"""
Configuration for the Honeypot Security Monitoring Tool.

SAFETY: This tool simulates a vulnerable SSH server for defensive security
research. Never deploy on production or home networks without isolation.
"""

import os
from pathlib import Path

# Load .env file if present (optional — never required for operation)
try:
    from dotenv import load_dotenv
    load_dotenv(Path(__file__).resolve().parent / ".env")
except ImportError:
    pass


# Base paths
BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"
DATA_DIR.mkdir(exist_ok=True)

# SSH honeypot settings
SSH_HOST = os.getenv("HONEYPOT_SSH_HOST", "0.0.0.0")
SSH_PORT = int(os.getenv("HONEYPOT_SSH_PORT", "2222"))
SSH_BANNER = os.getenv(
    "HONEYPOT_SSH_BANNER",
    "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6",
)

# Database
DATABASE_PATH = os.getenv(
    "HONEYPOT_DATABASE_PATH",
    str(DATA_DIR / "honeypot.db"),
)

# Logging
LOG_DIR = BASE_DIR / "logs"
LOG_DIR.mkdir(exist_ok=True)
LOG_FILE = os.getenv("HONEYPOT_LOG_FILE", str(LOG_DIR / "honeypot.log"))
LOG_MAX_BYTES = int(os.getenv("HONEYPOT_LOG_MAX_BYTES", str(5 * 1024 * 1024)))
LOG_BACKUP_COUNT = int(os.getenv("HONEYPOT_LOG_BACKUP_COUNT", "3"))
LOG_LEVEL = os.getenv("HONEYPOT_LOG_LEVEL", "INFO")

# GeoIP (MaxMind GeoLite2-City)
GEOIP_DATABASE_PATH = os.getenv(
    "HONEYPOT_GEOIP_PATH",
    str(DATA_DIR / "GeoLite2-City.mmdb"),
)

# Alert thresholds
ALERT_ATTEMPT_THRESHOLD = int(os.getenv("HONEYPOT_ALERT_THRESHOLD", "5"))
ALERT_WINDOW_MINUTES = int(os.getenv("HONEYPOT_ALERT_WINDOW_MINUTES", "10"))

# Telegram notifications
TELEGRAM_BOT_TOKEN = os.getenv("TELEGRAM_BOT_TOKEN", "")
TELEGRAM_CHAT_ID = os.getenv("TELEGRAM_CHAT_ID", "")

# Flask dashboard
DASHBOARD_HOST = os.getenv("HONEYPOT_DASHBOARD_HOST", "0.0.0.0")
DASHBOARD_PORT = int(os.getenv("HONEYPOT_DASHBOARD_PORT", "5000"))
DASHBOARD_REFRESH_SECONDS = int(os.getenv("HONEYPOT_DASHBOARD_REFRESH", "30"))
DASHBOARD_PASSWORD = os.getenv("HONEYPOT_DASHBOARD_PASSWORD", "")

# Fake shell persona (hardcoded — never reflects real system)
FAKE_HOSTNAME = os.getenv("HONEYPOT_FAKE_HOSTNAME", "prod-web-01")
FAKE_USER = os.getenv("HONEYPOT_FAKE_USER", "ubuntu")
