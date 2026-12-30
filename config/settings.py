"""Centralized application settings loaded from environment variables."""

import os
from dataclasses import dataclass
from pathlib import Path
from typing import List
from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent.parent
load_dotenv(BASE_DIR / ".env")


def _get_int(name: str, default: int) -> int:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    try:
        return int(raw.strip())
    except ValueError:
        return default


def _get_float(name: str, default: float) -> float:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    try:
        return float(raw.strip())
    except ValueError:
        return default


def _get_list(name: str, default: List[str]) -> List[str]:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    return [item.strip().lower().lstrip(".") for item in raw.split(",") if item.strip()]


@dataclass(frozen=True)
class Settings:
    """Immutable configuration container for NexTLD."""

    base_dir: Path = BASE_DIR

    # Database (MongoDB)
    mongo_uri: str = os.getenv("MONGO_URI", "mongodb://127.0.0.1:27017")
    mongo_db_name: str = os.getenv("MONGO_DB_NAME", "nextld")

    # RDAP
    rdap_timeout: int = _get_int("RDAP_TIMEOUT", 15)
    rdap_rate_limit_delay: float = _get_float("RDAP_RATE_LIMIT_DELAY", 1.5)
    rdap_bootstrap_cache_ttl: int = _get_int("RDAP_BOOTSTRAP_CACHE_TTL", 3600)

    # Discovery
    ct_log_timeout: int = _get_int("CT_LOG_TIMEOUT", 30)
    ct_max_results_per_tld: int = _get_int("CT_MAX_RESULTS_PER_TLD", 100)
    default_discovery_tlds: tuple = tuple(
        _get_list(
            "DEFAULT_DISCOVERY_TLDS",
            ["com", "org", "net", "info", "biz", "io", "dev", "app", "pk"],
        )
    )

    # Automated Scanning
    scan_interval_seconds: int = _get_int("SCAN_INTERVAL_SECONDS", 3600)
    recheck_interval_hours: int = _get_int("RECHECK_INTERVAL_HOURS", 24)
    batch_check_limit: int = _get_int("BATCH_CHECK_LIMIT", 50)

    # DNS / TLS / Security
    dns_timeout: float = _get_float("DNS_TIMEOUT", 5.0)
    tls_timeout: float = _get_float("TLS_TIMEOUT", 8.0)
    allowed_scan_domains: tuple = tuple(_get_list("ALLOWED_SCAN_DOMAINS", []))
    api_key: str = os.getenv("API_KEY", "")

    # Email Alerting
    smtp_host: str = os.getenv("SMTP_HOST", "")
    smtp_port: int = _get_int("SMTP_PORT", 587)
    smtp_user: str = os.getenv("SMTP_USER", "")
    smtp_password: str = os.getenv("SMTP_PASSWORD", "")
    alert_email_to: str = os.getenv("ALERT_EMAIL_TO", "")

    # Logging
    log_level: str = os.getenv("LOG_LEVEL", "INFO").upper()
    log_file: str = os.getenv("LOG_FILE", "logs/nextld.log")


settings = Settings()
