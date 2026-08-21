"""
IP geolocation via MaxMind GeoLite2.

Requires GeoLite2-City.mmdb (download from MaxMind; see README).
"""

from typing import Any

import config
from logger import setup_logging

logger = setup_logging("honeypot.geo")

_reader = None
_reader_failed = False


def _get_reader():
    """Lazy-load the GeoIP database reader."""
    global _reader, _reader_failed

    if _reader_failed:
        return None
    if _reader is not None:
        return _reader

    try:
        import geoip2.database

        _reader = geoip2.database.Reader(config.GEOIP_DATABASE_PATH)
        logger.info("GeoIP database loaded: %s", config.GEOIP_DATABASE_PATH)
    except Exception as exc:
        _reader_failed = True
        logger.warning(
            "GeoIP lookup disabled — could not load %s: %s",
            config.GEOIP_DATABASE_PATH,
            exc,
        )
        _reader = None

    return _reader


def lookup_ip(ip_address: str) -> dict[str, Any]:
    """
    Resolve an IP address to country and city.

    Returns {'country': ..., 'city': ...} with None values when unavailable.
    """
    reader = _get_reader()
    if reader is None:
        return {"country": None, "city": None}

    try:
        response = reader.city(ip_address)
        country = response.country.name
        city = response.city.name
        return {"country": country, "city": city}
    except Exception as exc:
        logger.debug("GeoIP lookup failed for %s: %s", ip_address, exc)
        return {"country": None, "city": None}
