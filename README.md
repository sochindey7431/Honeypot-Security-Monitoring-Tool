# Honeypot Security Monitoring Tool

A **defensive security research** Python project that simulates a fake vulnerable SSH server to detect, log, and analyze unauthorized access attempts.

---

## ⚠️ CRITICAL SAFETY WARNING

**Read this before running anything.**

| Rule | Why |
|------|-----|
| **Run ONLY in an isolated VM, Docker container, or cloud sandbox** | This tool intentionally accepts all login attempts and exposes a fake shell |
| **NEVER deploy on a production server** | Attackers will connect; any misconfiguration could leak data |
| **NEVER run on your home network** | Your LAN devices could be scanned or targeted |
| **NEVER execute real system commands** | The fake shell uses hardcoded responses only — keep it that way |
| **Restrict dashboard access** | Port 5000 shows captured credentials in plain text |

This tool is for **cybersecurity research, education, and threat intelligence** — not for providing real system access.

---

## How It Works

```
Attacker ──► Fake SSH (port 2222) ──► Accept any credentials
                    │
                    ├──► Log IP, username, password, geo ──► SQLite
                    ├──► Fake interactive shell (no real execution)
                    ├──► Alert if >5 attempts / 10 min ──► Telegram
                    └──► Rotating log file

Analyst ──► Flask Dashboard (port 5000) ──► Charts & tables
```

1. **SSH Honeypot** — Listens on port 2222, presents a realistic OpenSSH banner, accepts **any** username/password as "successful."
2. **Fake Shell** — Drops attackers into a simulated Linux environment with canned responses for `whoami`, `ls`, `cat`, `uname`, `ps`, etc. **No subprocess calls. Ever.**
3. **Logging** — Every login and command is stored in SQLite plus a rotating log file.
4. **GeoIP** — Resolves attacker IPs to country/city via MaxMind GeoLite2 (optional).
5. **Alerts** — Sends Telegram notifications when an IP exceeds 5 login attempts in 10 minutes.
6. **Dashboard** — Flask web UI with stats, charts (Chart.js), and live tables. Auto-refreshes every 30 seconds.

---

## Why Paramiko (Not Raw Sockets)?

Real SSH clients (OpenSSH, PuTTY, WinSCP) speak the full **SSH-2 protocol**: key exchange, encryption, channel multiplexing, PTY negotiation. Implementing this with raw sockets would require reimplementing a complex cryptographic protocol.

**Paramiko** provides a proven `ServerInterface` that handles the protocol correctly. We control authentication (always succeed) and the shell session (always fake). This is the reliable choice for a honeypot that real SSH clients can connect to.

---

## Project Structure

```
honeypot/
├── main.py              # Entry point (SSH + dashboard)
├── ssh_server.py        # Paramiko fake SSH server
├── fake_shell.py        # Simulated shell (hardcoded responses only)
├── logger.py            # Rotating file logger
├── database.py          # SQLite persistence
├── geo_lookup.py        # MaxMind GeoIP lookup
├── alert.py             # Telegram alerting
├── config.py            # All settings (env vars)
├── dashboard/
│   ├── app.py           # Flask API + routes
│   └── templates/
│       └── index.html   # Dashboard UI (Chart.js)
├── data/                # SQLite DB + GeoIP database
├── logs/                # Rotating log files
├── requirements.txt
├── Dockerfile
├── docker-compose.yml
└── README.md
```

---

## Quick Start (Local)

### 1. Prerequisites

- Python 3.11+
- pip

### 2. Install Dependencies

```bash
cd honeypot
python -m venv venv

# Windows
venv\Scripts\activate

# Linux/macOS
source venv/bin/activate

pip install -r requirements.txt
```

### 3. (Optional) GeoIP Database

Download **GeoLite2-City.mmdb** from [MaxMind](https://dev.maxmind.com/geoip/geolite2-free-geolocation-data) (free account required) and place it at:

```
honeypot/data/GeoLite2-City.mmdb
```

Geo lookup is gracefully disabled if the file is missing.

### 4. (Optional) Telegram Alerts

```bash
# Windows PowerShell
$env:TELEGRAM_BOT_TOKEN = "your-bot-token"
$env:TELEGRAM_CHAT_ID = "your-chat-id"

# Linux/macOS
export TELEGRAM_BOT_TOKEN="your-bot-token"
export TELEGRAM_CHAT_ID="your-chat-id"
```

Create a bot via [@BotFather](https://t.me/BotFather) and get your chat ID from [@userinfobot](https://t.me/userinfobot).

### 5. Run

```bash
python main.py
```

- **SSH honeypot:** `localhost:2222`
- **Dashboard:** http://localhost:5000

### 6. Test the Honeypot

```bash
# Connect with any credentials
ssh -p 2222 admin@localhost
# Password: anything

# Try commands in the fake shell
whoami
ls
cat notes.txt
uname -a
ps aux
exit
```

Check the dashboard at http://localhost:5000 — your attempt should appear within 30 seconds.

---

## Docker Deployment (Recommended)

Docker provides network and filesystem isolation. **Still use a dedicated cloud VPS or lab VM — not your home machine.**

```bash
cd honeypot

# Optional: configure Telegram
cp .env.example .env
# Edit .env with your tokens

docker compose up --build -d
```

| Service | URL |
|---------|-----|
| SSH honeypot | `your-server-ip:2222` |
| Dashboard | `http://your-server-ip:5000` |

Place `GeoLite2-City.mmdb` in the `data/` volume or mount it:

```yaml
volumes:
  - ./data/GeoLite2-City.mmdb:/app/data/GeoLite2-City.mmdb:ro
```

---

## Configuration

All settings are in `config.py` and can be overridden via environment variables:

| Variable | Default | Description |
|----------|---------|-------------|
| `HONEYPOT_SSH_PORT` | `2222` | Fake SSH listen port |
| `HONEYPOT_DASHBOARD_PORT` | `5000` | Flask dashboard port |
| `HONEYPOT_DATABASE_PATH` | `./data/honeypot.db` | SQLite file path |
| `HONEYPOT_GEOIP_PATH` | `./data/GeoLite2-City.mmdb` | MaxMind database |
| `HONEYPOT_ALERT_THRESHOLD` | `5` | Attempts before alert |
| `HONEYPOT_ALERT_WINDOW_MINUTES` | `10` | Rolling window for alerts |
| `TELEGRAM_BOT_TOKEN` | — | Telegram bot API token |
| `TELEGRAM_CHAT_ID` | — | Telegram chat ID for alerts |
| `HONEYPOT_LOG_FILE` | `./logs/honeypot.log` | Rotating log path |
| `HONEYPOT_DASHBOARD_REFRESH` | `30` | Dashboard auto-refresh (seconds) |

---

## Dashboard Features

- **Stats cards** — Attempts today, all-time, unique IPs, commands logged
- **Bar charts** — Top usernames, passwords, attacker IPs, countries
- **Recent attempts table** — IP, credentials, geolocation, timestamp
- **Recent commands table** — Every command typed in the fake shell
- **Geo table** — IP → country/city mapping with attempt counts
- **Auto-refresh** — Every 30 seconds (configurable)

---

## Fake Shell Commands

The simulated shell responds to common reconnaissance commands with realistic but **entirely fake** output:

| Command | Behavior |
|---------|----------|
| `whoami`, `id`, `pwd` | Returns fake user/paths |
| `ls`, `cat`, `cd` | Navigates fake filesystem |
| `uname -a`, `hostname` | Fake Ubuntu system info |
| `ps`, `ps aux` | Fake process list |
| `ifconfig`, `ip addr` | Fake network interfaces |
| `wget`, `curl` | Fake download/network output |
| `sudo`, `su` | "Not in sudoers" message |
| `exit`, `logout`, `quit` | Ends session |

Any unknown command returns `command not found`. **No real execution occurs.**

---

## Database Schema

**login_attempts** — `session_id`, `ip_address`, `username`, `password`, `country`, `city`, `timestamp`

**commands** — `session_id`, `ip_address`, `command`, `timestamp`

**alerts** — `ip_address`, `attempt_count`, `message`, `timestamp`

---

## Legal & Ethical Use

- Use only on systems and networks you own or have **explicit written authorization** to monitor.
- Captured credentials may belong to real people — handle logs responsibly and securely.
- Comply with local laws regarding network monitoring, data collection, and privacy.
- This tool is provided for **educational and defensive research** purposes.

---

## Troubleshooting

| Issue | Fix |
|-------|-----|
| `Address already in use` on 2222 | Another service uses the port; change `HONEYPOT_SSH_PORT` |
| Geo shows "Unknown" | Download GeoLite2-City.mmdb to `data/` |
| No Telegram alerts | Set `TELEGRAM_BOT_TOKEN` and `TELEGRAM_CHAT_ID`; check bot permissions |
| SSH client hangs | Ensure paramiko/cryptography installed; check firewall allows 2222 |
| Dashboard empty | Connect via SSH first to generate data |

---

## License

MIT — use responsibly.
