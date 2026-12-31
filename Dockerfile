FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

RUN apt-get update \
    && apt-get upgrade -y --no-install-recommends \
    && apt-get install -y --no-install-recommends tzdata ca-certificates \
    && rm -rf /var/lib/apt/lists/*

COPY fleet_ai /app/fleet_ai

RUN mkdir -p /data

HEALTHCHECK --interval=60s --timeout=5s --start-period=15s --retries=3 \
  CMD ["python3", "-c", "import pathlib, time; p=pathlib.Path('/data/heartbeat'); assert p.exists() and (time.time() - p.stat().st_mtime) < 120"]

CMD ["python3", "-m", "fleet_ai.main", "--daemon"]
