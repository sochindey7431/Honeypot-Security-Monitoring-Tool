"""
Rotating file logger for the honeypot service.

Complements SQLite storage with human-readable operational logs.
"""

import logging
from logging.handlers import RotatingFileHandler

import config


_ROOT_LOGGER = "honeypot"


def setup_logging(name: str = _ROOT_LOGGER) -> logging.Logger:
    """Configure and return a namespaced logger under the shared honeypot root."""
    root = logging.getLogger(_ROOT_LOGGER)
    if not root.handlers:
        root.setLevel(getattr(logging, config.LOG_LEVEL.upper(), logging.INFO))

        formatter = logging.Formatter(
            "%(asctime)s | %(levelname)-8s | %(name)s | %(message)s",
            datefmt="%Y-%m-%d %H:%M:%S",
        )

        file_handler = RotatingFileHandler(
            config.LOG_FILE,
            maxBytes=config.LOG_MAX_BYTES,
            backupCount=config.LOG_BACKUP_COUNT,
            encoding="utf-8",
        )
        file_handler.setFormatter(formatter)
        root.addHandler(file_handler)

        console_handler = logging.StreamHandler()
        console_handler.setFormatter(formatter)
        root.addHandler(console_handler)

    return logging.getLogger(name)
