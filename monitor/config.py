"""Settings from environment variables and the targets file.

Every secret comes from the environment (set in the Render dashboard or an
environment group), never from the repo.
"""
from __future__ import annotations

import ipaddress
import os
from dataclasses import dataclass, field
from pathlib import Path

import yaml


def _env(name: str, default: str = "") -> str:
    return os.environ.get(name, default).strip()


def _env_int(name: str, default: int) -> int:
    try:
        return int(_env(name, str(default)))
    except ValueError:
        return default


@dataclass
class Target:
    """One app the monitor watches."""

    name: str
    service_id: str = ""
    kind: str = "web"  # web | static
    urls: list[str] = field(default_factory=list)  # base URLs; resolved from Render if empty
    key_pages: list[str] = field(default_factory=lambda: ["/"])
    login_paths: list[str] = field(default_factory=list)
    owner: str = ""


@dataclass
class Settings:
    database_url: str = _env("DATABASE_URL")

    # Render API (watched workspace). Keep this key only in the monitor's workspace.
    render_api_key: str = _env("RENDER_API_KEY")
    render_owner_id: str = _env("RENDER_OWNER_ID")  # workspace id of the apps, e.g. tea-...

    # Alert channels
    slack_webhook_url: str = _env("SLACK_WEBHOOK_URL")
    teams_webhook_url: str = _env("TEAMS_WEBHOOK_URL")
    twilio_account_sid: str = _env("TWILIO_ACCOUNT_SID")
    twilio_auth_token: str = _env("TWILIO_AUTH_TOKEN")
    twilio_from: str = _env("TWILIO_FROM")
    # Zoom Phone SMS (Server-to-Server OAuth app)
    zoom_account_id: str = _env("ZOOM_ACCOUNT_ID")
    zoom_client_id: str = _env("ZOOM_CLIENT_ID")
    zoom_client_secret: str = _env("ZOOM_CLIENT_SECRET")
    zoom_sms_from: str = _env("ZOOM_SMS_FROM")  # SMS-enabled Zoom Phone number, E.164
    # zoom | twilio; empty = Zoom if its settings are present, otherwise Twilio
    sms_provider: str = _env("SMS_PROVIDER").lower()
    sms_to: list[str] = field(default_factory=lambda: [s for s in _env("SMS_TO").split(",") if s.strip()])
    smtp_host: str = _env("SMTP_HOST")
    smtp_port: int = _env_int("SMTP_PORT", 587)
    smtp_user: str = _env("SMTP_USER")
    smtp_password: str = _env("SMTP_PASSWORD")
    email_from: str = _env("EMAIL_FROM")
    email_to: list[str] = field(default_factory=lambda: [s for s in _env("EMAIL_TO").split(",") if s.strip()])

    # Dashboard and ingest
    public_url: str = _env("PUBLIC_URL").rstrip("/")
    runbook_url: str = _env("RUNBOOK_URL")
    dashboard_user: str = _env("DASHBOARD_USER", "admin")
    dashboard_password: str = _env("DASHBOARD_PASSWORD")
    ingest_token: str = _env("INGEST_TOKEN")

    # Worker
    heartbeat_url: str = _env("HEARTBEAT_URL")
    log_poll_seconds: int = _env_int("LOG_POLL_SECONDS", 60)
    probe_seconds: int = _env_int("PROBE_SECONDS", 300)
    render_watch_seconds: int = _env_int("RENDER_WATCH_SECONDS", 600)
    dedupe_minutes: int = _env_int("DEDUPE_MINUTES", 60)
    deploy_quiet_minutes: int = _env_int("DEPLOY_QUIET_MINUTES", 20)
    tls_warn_days: int = _env_int("TLS_WARN_DAYS", 14)
    retention_days: int = _env_int("RETENTION_DAYS", 90)
    digest_hour_utc: int = _env_int("DIGEST_HOUR_UTC", 7)
    allowlist: list[str] = field(default_factory=lambda: [s.strip() for s in _env("ALLOWLIST_IPS").split(",") if s.strip()])
    targets_file: str = _env("TARGETS_FILE", str(Path(__file__).resolve().parent.parent / "targets.yaml"))


settings = Settings()


def is_allowlisted(ip: str) -> bool:
    if not ip:
        return False
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    for entry in settings.allowlist:
        try:
            if addr in ipaddress.ip_network(entry, strict=False):
                return True
        except ValueError:
            continue
    return False


def load_targets(path: str | None = None) -> list[Target]:
    p = Path(path or settings.targets_file)
    if not p.exists():
        return []
    data = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
    out = []
    for item in data.get("targets", []):
        out.append(
            Target(
                name=item["name"],
                service_id=item.get("service_id", ""),
                kind=item.get("kind", "web"),
                urls=[u.rstrip("/") for u in item.get("urls", [])],
                key_pages=item.get("key_pages", ["/"]),
                login_paths=item.get("login_paths", []),
                owner=item.get("owner", ""),
            )
        )
    return out
