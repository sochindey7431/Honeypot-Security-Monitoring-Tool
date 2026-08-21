"""
Flask web dashboard for honeypot telemetry.

Runs on a separate port from the SSH honeypot (default 5000).
New endpoints: /api/alerts, /api/timeline, /api/heatmap, /api/session-stats
"""

import sys
from pathlib import Path

# Allow imports from parent honeypot package
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from flask import Flask, jsonify, render_template

import config
from database import Database
from logger import setup_logging

logger = setup_logging("honeypot.dashboard")

db = Database()
app = Flask(__name__)


@app.route("/")
def index():
    return render_template(
        "index.html",
        refresh_seconds=config.DASHBOARD_REFRESH_SECONDS,
    )


# ── Core stats ─────────────────────────────────────────────────────────────────

@app.route("/api/stats")
def api_stats():
    return jsonify(db.get_stats())


@app.route("/api/recent")
def api_recent():
    return jsonify(db.get_recent_attempts(limit=50))


# ── Top-N charts ───────────────────────────────────────────────────────────────

@app.route("/api/usernames")
def api_usernames():
    return jsonify(db.get_top_usernames(limit=10))


@app.route("/api/passwords")
def api_passwords():
    return jsonify(db.get_top_passwords(limit=10))


@app.route("/api/ips")
def api_ips():
    return jsonify(db.get_top_ips(limit=10))


@app.route("/api/countries")
def api_countries():
    return jsonify(db.get_top_countries(limit=10))


# ── Geo & commands ─────────────────────────────────────────────────────────────

@app.route("/api/geo")
def api_geo():
    return jsonify(db.get_geo_locations())


@app.route("/api/commands")
def api_commands():
    return jsonify(db.get_recent_commands(limit=30))


# ── Alerts ─────────────────────────────────────────────────────────────────────

@app.route("/api/alerts")
def api_alerts():
    return jsonify(db.get_recent_alerts(limit=20))


# ── Timeline & heatmap ─────────────────────────────────────────────────────────

@app.route("/api/timeline")
def api_timeline():
    return jsonify(db.get_hourly_timeline(hours=24))


@app.route("/api/heatmap")
def api_heatmap():
    return jsonify(db.get_attack_heatmap())


@app.route("/api/session-stats")
def api_session_stats():
    return jsonify(db.get_session_stats())


# ── Runner ─────────────────────────────────────────────────────────────────────

def run_dashboard() -> None:
    logger.info(
        "Dashboard listening on http://%s:%d",
        config.DASHBOARD_HOST,
        config.DASHBOARD_PORT,
    )
    app.run(
        host=config.DASHBOARD_HOST,
        port=config.DASHBOARD_PORT,
        debug=False,
        use_reloader=False,
        threaded=True,
    )


if __name__ == "__main__":
    run_dashboard()
