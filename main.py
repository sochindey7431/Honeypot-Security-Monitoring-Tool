"""
Honeypot Security Monitoring Tool — entry point.

Starts the fake SSH server and Flask dashboard concurrently.

SAFETY: Run only in an isolated VM, Docker container, or cloud sandbox.
Never expose this on a production or home network with real data at risk.
"""

import signal
import sys
import threading
from pathlib import Path

# Ensure honeypot package root is on sys.path
sys.path.insert(0, str(Path(__file__).resolve().parent))

import config
from database import Database
from logger import setup_logging
from ssh_server import SSHHoneypot

logger = setup_logging("honeypot")


def main() -> None:
    logger.info("=" * 60)
    logger.info("Honeypot Security Monitoring Tool starting")
    logger.info("SSH port: %d | Dashboard port: %d", config.SSH_PORT, config.DASHBOARD_PORT)
    logger.info("Database: %s", config.DATABASE_PATH)
    logger.info("=" * 60)

    db = Database()
    ssh_honeypot = SSHHoneypot(db)

    # Start dashboard in background thread
    from dashboard.app import run_dashboard

    dashboard_thread = threading.Thread(target=run_dashboard, daemon=True)
    dashboard_thread.start()

    def shutdown(signum, frame):
        logger.info("Shutdown signal received")
        ssh_honeypot.stop()
        sys.exit(0)

    signal.signal(signal.SIGINT, shutdown)
    signal.signal(signal.SIGTERM, shutdown)

    try:
        ssh_honeypot.start()
    except KeyboardInterrupt:
        shutdown(None, None)


if __name__ == "__main__":
    main()
