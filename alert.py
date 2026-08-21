"""
Telegram alerting for suspicious honeypot activity.

Uses the Telegram Bot HTTP API via requests (no extra SDK required).
"""

import threading
from datetime import datetime, timezone

import requests

import config
from database import Database
from logger import setup_logging

logger = setup_logging("honeypot.alert")

# Prevent duplicate alerts for the same IP within the alert window
_recent_alerts: dict[str, datetime] = {}
_alert_lock = threading.Lock()


def _send_telegram_message(text: str) -> bool:
    if not config.TELEGRAM_BOT_TOKEN or not config.TELEGRAM_CHAT_ID:
        logger.debug("Telegram credentials not configured; alert skipped")
        return False

    url = f"https://api.telegram.org/bot{config.TELEGRAM_BOT_TOKEN}/sendMessage"
    payload = {
        "chat_id": config.TELEGRAM_CHAT_ID,
        "text": text,
        "parse_mode": "HTML",
        "disable_web_page_preview": True,
    }

    try:
        response = requests.post(url, json=payload, timeout=10)
        response.raise_for_status()
        logger.info("Telegram alert sent successfully")
        return True
    except requests.RequestException as exc:
        logger.error("Failed to send Telegram alert: %s", exc)
        return False


def _should_alert(ip_address: str) -> bool:
    """Debounce alerts per IP within the configured window."""
    now = datetime.now(timezone.utc)
    with _alert_lock:
        last = _recent_alerts.get(ip_address)
        if last and (now - last).total_seconds() < config.ALERT_WINDOW_MINUTES * 60:
            return False
        _recent_alerts[ip_address] = now
        return True


def check_and_alert(
    db: Database,
    ip_address: str,
    username: str,
    password: str,
    country: str | None = None,
    city: str | None = None,
) -> None:
    """
    Check if an IP exceeds the attempt threshold and send a Telegram alert.

    Called after each successful (fake) login attempt is logged.
    """
    count = db.count_recent_attempts_by_ip(
        ip_address,
        config.ALERT_WINDOW_MINUTES,
    )

    if count < config.ALERT_ATTEMPT_THRESHOLD:
        return

    if not _should_alert(ip_address):
        return

    location = ", ".join(filter(None, [city, country])) or "Unknown"
    message = (
        "<b>Honeypot Alert</b>\n"
        f"IP: <code>{ip_address}</code>\n"
        f"Location: {location}\n"
        f"Attempts (last {config.ALERT_WINDOW_MINUTES} min): <b>{count}</b>\n"
        f"Latest credentials: <code>{username}</code> / <code>{password}</code>\n"
        f"Threshold: {config.ALERT_ATTEMPT_THRESHOLD} attempts"
    )

    db.log_alert(ip_address, count, message)
    logger.warning(
        "Suspicious activity from %s: %d attempts in %d minutes",
        ip_address,
        count,
        config.ALERT_WINDOW_MINUTES,
    )
    _send_telegram_message(message)
