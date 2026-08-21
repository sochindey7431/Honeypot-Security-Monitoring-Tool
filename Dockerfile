FROM python:3.11-slim

LABEL description="Honeypot Security Monitoring Tool — isolated defensive research only"

WORKDIR /app

# Non-root user for defense in depth (honeypot still binds low ports via compose mapping)
RUN useradd --create-home --shell /bin/bash honeypot

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

RUN mkdir -p /app/data /app/logs && chown -R honeypot:honeypot /app

USER honeypot

EXPOSE 2222 5000

ENV HONEYPOT_SSH_HOST=0.0.0.0 \
    HONEYPOT_SSH_PORT=2222 \
    HONEYPOT_DASHBOARD_HOST=0.0.0.0 \
    HONEYPOT_DASHBOARD_PORT=5000 \
    HONEYPOT_DATABASE_PATH=/app/data/honeypot.db \
    HONEYPOT_GEOIP_PATH=/app/data/GeoLite2-City.mmdb \
    HONEYPOT_LOG_FILE=/app/logs/honeypot.log

CMD ["python", "main.py"]
