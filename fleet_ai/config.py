"""Environment-driven configuration for Homelab Fleet AI."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path


def _env_int(name: str, default: int) -> int:
    raw = os.getenv(name, "").strip()
    if not raw:
        return default
    try:
        return int(raw)
    except ValueError:
        return default


def _env_float(name: str, default: float) -> float:
    raw = os.getenv(name, "").strip()
    if not raw:
        return default
    try:
        return float(raw)
    except ValueError:
        return default


def _env_bool(name: str, default: bool) -> bool:
    raw = os.getenv(name, "").strip().lower()
    if not raw:
        return default
    return raw in ("1", "true", "yes", "on")


def _parse_wud_targets(spec: str) -> list[dict[str, str]]:
    targets: list[dict[str, str]] = []
    default_user = os.getenv("WUD_USER", "admin").strip()
    default_pass = os.getenv("WUD_PASSWORD", "").strip()
    for part in spec.split(","):
        part = part.strip()
        if not part or "=" not in part:
            continue
        host, url = part.split("=", 1)
        host = host.strip()
        url = url.strip().rstrip("/")
        key = host.upper().replace("-", "_")
        user = os.getenv(f"WUD_{key}_USER", default_user).strip()
        password = os.getenv(f"WUD_{key}_PASSWORD", default_pass).strip()
        targets.append({"host": host, "url": url, "user": user, "password": password})
    return targets


def _parse_kv_pairs(spec: str) -> list[tuple[str, str]]:
    pairs: list[tuple[str, str]] = []
    for part in spec.split(","):
        part = part.strip()
        if not part or "=" not in part:
            continue
        k, v = part.split("=", 1)
        if k.strip() and v.strip():
            pairs.append((k.strip(), v.strip()))
    return pairs


@dataclass
class Config:
    tz: str = field(default_factory=lambda: os.getenv("TZ", "Europe/London"))
    instance_name: str = field(default_factory=lambda: os.getenv("INSTANCE_NAME", "homelab"))
    daily_schedule_time: str = field(default_factory=lambda: os.getenv("DAILY_SCHEDULE_TIME", "07:30"))
    weekly_security_schedule: str = field(default_factory=lambda: os.getenv("WEEKLY_SECURITY_SCHEDULE", "mon 08:30"))
    weekly_wiki_drift_schedule: str = field(default_factory=lambda: os.getenv("WEEKLY_WIKI_DRIFT_SCHEDULE", "sun 20:00"))
    data_dir: Path = field(default_factory=lambda: Path(os.getenv("DATA_DIR", "/data")))

    expected_hosts: list[str] = field(
        default_factory=lambda: [
            h.strip()
            for h in os.getenv("EXPECTED_HOSTS", "server1").split(",")
            if h.strip()
        ]
    )
    fleet_context: str = field(default_factory=lambda: os.getenv("FLEET_CONTEXT", "").strip())
    drive_host_hints: list[tuple[str, str]] = field(
        default_factory=lambda: _parse_kv_pairs(os.getenv("DRIVE_HOST_HINTS", ""))
    )

    # Telemetry endpoints
    prometheus_url: str = field(
        default_factory=lambda: os.getenv("PROMETHEUS_URL", "http://127.0.0.1:9090").rstrip("/")
    )
    loki_url: str = field(
        default_factory=lambda: os.getenv("LOKI_URL", "http://127.0.0.1:3100").rstrip("/")
    )
    scrutiny_url: str = field(
        default_factory=lambda: os.getenv("SCRUTINY_URL", "").rstrip("/")
    )
    uptime_kuma_url: str = field(
        default_factory=lambda: os.getenv("UPTIME_KUMA_URL", "").rstrip("/")
    )
    uptime_kuma_slug: str = field(default_factory=lambda: os.getenv("UPTIME_KUMA_SLUG", "status"))
    wud_targets: list[dict[str, str]] = field(
        default_factory=lambda: _parse_wud_targets(os.getenv("WUD_TARGETS", ""))
    )

    # Phase 2: Live ntfy Alert Explainer + AdGuard Home DNS correlation
    ntfy_enabled: bool = field(default_factory=lambda: _env_bool("NTFY_TRIAGE_ENABLED", False))
    ntfy_url: str = field(
        default_factory=lambda: os.getenv("NTFY_URL", "http://127.0.0.1:8226").rstrip("/")
    )
    ntfy_topics: list[str] = field(
        default_factory=lambda: [
            t.strip()
            for t in os.getenv("NTFY_TOPICS", "homelab,opencanary,netalertx").split(",")
            if t.strip()
        ]
    )
    ntfy_cooldown_seconds: int = field(default_factory=lambda: _env_int("NTFY_COOLDOWN_SECONDS", 600))
    ntfy_max_per_hour: int = field(default_factory=lambda: _env_int("NTFY_MAX_PER_HOUR", 12))
    adguard_url: str = field(
        default_factory=lambda: os.getenv("ADGUARD_URL", "").rstrip("/")
    )
    adguard_user: str = field(default_factory=lambda: os.getenv("ADGUARD_USER", "admin").strip())
    adguard_password: str = field(default_factory=lambda: os.getenv("ADGUARD_PASSWORD", "").strip())

    # Phase 3: BookStack Wiki API & Report Archiving
    bookstack_url: str = field(
        default_factory=lambda: os.getenv("BOOKSTACK_URL", "").rstrip("/")
    )
    bookstack_token_id: str = field(default_factory=lambda: os.getenv("BOOKSTACK_API_TOKEN_ID", "").strip())
    bookstack_token_secret: str = field(default_factory=lambda: os.getenv("BOOKSTACK_API_TOKEN_SECRET", "").strip())
    bookstack_archive_enabled: bool = field(default_factory=lambda: _env_bool("BOOKSTACK_ARCHIVE_ENABLED", False))
    bookstack_reports_book: str = field(default_factory=lambda: os.getenv("BOOKSTACK_REPORTS_BOOK", "Fleet AI Reports"))

    # Local Ollama inference
    ollama_url: str = field(
        default_factory=lambda: os.getenv("OLLAMA_URL", "http://127.0.0.1:11434").rstrip("/")
    )
    ollama_model: str = field(default_factory=lambda: os.getenv("OLLAMA_MODEL", "gemma4:e4b-it-qat"))
    ollama_fallback_model: str = field(
        default_factory=lambda: os.getenv("OLLAMA_FALLBACK_MODEL", "llama3.1:8b-instruct-q4_K_S")
    )
    ollama_num_ctx: int = field(default_factory=lambda: _env_int("OLLAMA_NUM_CTX", 32768))
    ollama_keep_alive: str = field(default_factory=lambda: os.getenv("OLLAMA_KEEP_ALIVE", "2m"))
    ollama_timeout: int = field(default_factory=lambda: _env_int("OLLAMA_TIMEOUT", 240))

    # Email (STARTTLS SMTP)
    smtp_host: str = field(default_factory=lambda: os.getenv("SMTP_HOST", "smtp.gmail.com"))
    smtp_port: int = field(default_factory=lambda: _env_int("SMTP_PORT", 587))
    gmail_username: str = field(default_factory=lambda: os.getenv("GMAIL_USERNAME", "").strip())
    gmail_app_password: str = field(default_factory=lambda: os.getenv("GMAIL_APP_PASSWORD", "").strip())
    email_to: str = field(
        default_factory=lambda: os.getenv("EMAIL_TO", os.getenv("GMAIL_USERNAME", "")).strip()
    )
    email_from_name: str = field(default_factory=lambda: os.getenv("EMAIL_FROM_NAME", "Homelab Fleet Brief"))

    # Optional UI Links
    portal_url: str = field(default_factory=lambda: os.getenv("PORTAL_URL", "").strip())
    grafana_url: str = field(default_factory=lambda: os.getenv("GRAFANA_URL", "").strip())
    scrutiny_public_url: str = field(default_factory=lambda: os.getenv("SCRUTINY_PUBLIC_URL", "").strip())
    kuma_public_url: str = field(default_factory=lambda: os.getenv("KUMA_PUBLIC_URL", "").strip())
    netalertx_public_url: str = field(default_factory=lambda: os.getenv("NETALERTX_PUBLIC_URL", "").strip())

    # Deterministic alert thresholds
    disk_warn_pct: float = field(default_factory=lambda: _env_float("DISK_WARN_PCT", 80.0))
    disk_crit_pct: float = field(default_factory=lambda: _env_float("DISK_CRIT_PCT", 90.0))
    mem_warn_pct: float = field(default_factory=lambda: _env_float("MEM_WARN_PCT", 85.0))
    mem_crit_pct: float = field(default_factory=lambda: _env_float("MEM_CRIT_PCT", 92.0))
    temp_warn_c: float = field(default_factory=lambda: _env_float("TEMP_WARN_C", 75.0))
    temp_crit_c: float = field(default_factory=lambda: _env_float("TEMP_CRIT_C", 85.0))
    drive_temp_warn_c: float = field(default_factory=lambda: _env_float("DRIVE_TEMP_WARN_C", 55.0))
    backup_warn_days: float = field(default_factory=lambda: _env_float("BACKUP_WARN_DAYS", 8.0))
    backup_crit_days: float = field(default_factory=lambda: _env_float("BACKUP_CRIT_DAYS", 10.0))
    loki_lookback_hours: int = field(default_factory=lambda: _env_int("LOKI_LOOKBACK_HOURS", 24))

    def fleet_description(self) -> str:
        if self.fleet_context:
            return self.fleet_context
        hosts = ", ".join(self.expected_hosts) if self.expected_hosts else "homelab"
        return f"Self-hosted homelab servers: {hosts}."


def load_config() -> Config:
    return Config()
